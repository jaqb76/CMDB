"""Agent CMDB - interfejs wiersza polecen.

  cmdb-agent enroll --server https://cmdb.firma.pl --token cmdb_ent_...
  cmdb-agent run              jednorazowe zebranie i wyslanie raportu
  cmdb-agent loop             praca ciagla (dla uslugi / zadania harmonogramu)
  cmdb-agent show             tylko zbierz i wypisz JSON (diagnostyka, bez wysylki)
  cmdb-agent status           co agent wie o sobie
"""
from __future__ import annotations

import argparse
import signal
import json
import logging
import logging.handlers
import random
import sys
import time
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .collectors import get_collector
from .collectors.common import utc_now_iso
from .config import AgentConfig, default_config_path, load_config, forget_enrollment_token
from .report import build_report, report_hash, report_size
from . import status, upgrade
from .spool import load_report, pending_reports, spool_report
from .state import AgentState, StateWriteError, load_state, save_state
from .transport import ApiError, CertificatePinError, CmdbClient, TransportError

log = logging.getLogger("cmdb_agent")


def setup_logging(config: AgentConfig) -> None:
    level = getattr(logging, config.log_level.upper(), logging.INFO)
    formatter = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")

    root = logging.getLogger()
    root.setLevel(level)
    root.handlers.clear()

    console = logging.StreamHandler(sys.stderr)
    console.setFormatter(formatter)
    root.addHandler(console)

    try:
        config.data_dir.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            config.data_dir / "agent.log", maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
    except OSError as exc:
        log.warning("nie moge pisac do dziennika w %s: %s", config.data_dir, exc)


def make_client(config: AgentConfig) -> CmdbClient:
    return CmdbClient(
        server_url=config.server_url,
        ca_bundle=config.ca_bundle,
        pin_sha256=config.pin_sha256,
        timeout=config.timeout_seconds,
        max_retries=config.max_retries,
    )


def do_enroll(config: AgentConfig, state: AgentState, client: CmdbClient) -> AgentState:
    """Wymienia firmowy token rejestracyjny na wlasne poswiadczenie maszyny."""
    if not config.enrollment_token:
        raise SystemExit(
            "brak tokenu rejestracyjnego - podaj --token albo wpisz go do pliku konfiguracyjnego"
        )

    collector = get_collector(config)

    # Mierzymy etapy osobno - gdy rejestracja sie przeciaga, z dziennika ma
    # wynikac CO trwa: odczyt danych maszyny czy polaczenie z serwerem.
    started = time.monotonic()
    machine_id = collector.machine_id()
    identity = collector.identity()
    collect_ms = int((time.monotonic() - started) * 1000)
    log.info("odczyt identyfikacji maszyny zajal %d ms", collect_ms)

    log.info("rejestruje maszyne %s (%s) w %s", identity["hostname"], machine_id, config.server_url)
    started = time.monotonic()
    response = client.post(
        "/api/v1/agents/enroll",
        token=config.enrollment_token,
        payload={
            "machine_id": machine_id,
            "identity": identity,
            "agent_version": __version__,
        },
    )

    log.info("odpowiedz serwera po %d ms", int((time.monotonic() - started) * 1000))

    state.agent_token = response["agent_token"]
    state.asset_id = response["asset_id"]
    state.tenant_slug = response.get("tenant_slug", "")
    state.machine_id = machine_id
    state.server_url = config.server_url
    state.enrolled_at = utc_now_iso()
    state.last_discovery_at = ""
    save_state(config.state_path, state)
    forget_enrollment_token(config)
    # Serwer wlasnie uniewaznil poprzednie poswiadczenie. Monitorowanie chodzi
    # osobno i wczytuje token z pliku sam, ale restart od razu podnosi je na
    # nowym zasobie zamiast przy nastepnym obrocie petli.
    from . import uslugi

    try:
        uslugi.zrestartuj_monitor()
    except Exception as exc:  # rejestracja juz sie udala - to tylko przyspieszenie
        log.warning("nie udalo sie zrestartowac monitorowania po rejestracji: %s", exc)

    status.publish(config, state)
    log.info(
        "zarejestrowano w firmie '%s' jako zasob %s; poswiadczenie zapisane w %s",
        state.tenant_slug, state.asset_id, config.state_path,
    )
    return state


def send_report(config: AgentConfig, state: AgentState, client: CmdbClient, report: dict) -> dict:
    return client.post("/api/v1/inventory", token=state.agent_token, payload=report)


def record_attempt(
    config: AgentConfig,
    state: AgentState,
    outcome: str,
    error: str = "",
    changed: bool = False,
) -> None:
    """Zapisuje wynik proby i publikuje status dla ikony w zasobniku.

    last_sync_at przesuwamy WYLACZNIE przy powodzeniu - to data, ktora
    operator czyta jako "kiedy dane w CMDB byly ostatnio aktualne".
    """
    state.last_attempt_at = utc_now_iso()
    state.last_status = outcome
    state.last_error = error[:500]
    if outcome == "ok":
        state.last_sync_at = state.last_attempt_at
        state.last_sync_changed = changed
    save_state(config.state_path, state)
    status.publish(config, state, spooled=len(pending_reports(config.spool_dir)))


def flush_spool(config: AgentConfig, state: AgentState, client: CmdbClient) -> None:
    """Probuje wyslac raporty zebrane w czasie braku lacznosci."""
    for path in pending_reports(config.spool_dir):
        report = load_report(path)
        if report is None:
            continue
        try:
            send_report(config, state, client, report)
        except (TransportError, ApiError) as exc:
            log.warning("bufor: nadal nie moge wyslac %s (%s)", path.name, exc)
            return
        path.unlink(missing_ok=True)
        log.info("bufor: wyslano zalegly raport %s", path.name)


def do_run(config: AgentConfig, state: AgentState, client: CmdbClient) -> int:
    if not state.is_enrolled:
        log.info("agent nie jest jeszcze zarejestrowany - rejestruje automatycznie")
        state = do_enroll(config, state, client)

    # Aktualizacja agenta podmienia plik programu i nie zaklada jednostek
    # systemowych, wiec maszyna, ktora dostala monitorowanie przez
    # samoaktualizacje, nigdy nie dostala jego uslugi. Domykamy to tutaj:
    # raz na przebieg inwentaryzacji, czyli maszyna naprawia sie sama w ciagu
    # godziny, bez czekania na kolejna aktualizacje i bez wizyty administratora.
    from . import uslugi
    uslugi.zapewnij_usluge_monitora(config, default_config_path())

    collector = get_collector(config)
    report = build_report(collector)

    if report["machine_id"] != state.machine_id:
        log.warning(
            "identyfikator maszyny zmienil sie (%s -> %s) - wymagana ponowna rejestracja",
            state.machine_id, report["machine_id"],
        )
        state = do_enroll(config, state, client)

    flush_spool(config, state, client)

    from .discovery import attach_discovery
    attach_discovery(config, state, report, client=client)

    try:
        response = send_report(config, state, client, report)
    except ApiError as exc:
        # Cofniety klucz nie jest zgoda na ponowna rejestracje.
        log.error("serwer odrzucil raport: %s; rejestracja wymaga dzialania administratora", exc)
        record_attempt(config, state, "error", str(exc))
        return 2
    except TransportError as exc:
        log.error("brak lacznosci z serwerem: %s - raport trafia do bufora", exc)
        spool_report(config.spool_dir, report)
        record_attempt(config, state, "offline", str(exc))
        return 3

    state.last_report_hash = report_hash(report)
    record_attempt(config, state, "ok", changed=bool(response.get("changed")))

    log.info(
        "raport wyslany (%d B, zmiana: %s), nastepny za ~%d s",
        report_size(report),
        "tak" if response.get("changed") else "nie",
        response.get("report_interval_seconds", config.report_interval_seconds),
    )
    if response.get("report_interval_seconds"):
        config.report_interval_seconds = int(response["report_interval_seconds"])
    return 0


def do_loop(config: AgentConfig, state: AgentState, client: CmdbClient) -> int:
    log.info("start w trybie ciaglym, interwal %d s", config.report_interval_seconds)
    while True:
        try:
            do_run(config, load_state(config.state_path), client)
        except CertificatePinError as exc:
            # Niezgodny odcisk to potencjalny atak MITM - nie ponawiamy w petli szybko.
            log.error("PRZERWANO: %s", exc)
            return 4
        except Exception as exc:  # agent nie moze umrzec z powodu jednego cyklu
            log.exception("nieoczekiwany blad cyklu: %s", exc)

        # Rozproszenie, zeby cala flota nie uderzala w serwer w tej samej sekundzie.
        delay = config.report_interval_seconds + random.uniform(0, config.jitter_seconds)
        log.debug("spie %.0f s", delay)
        time.sleep(delay)


def do_monitor(config: AgentConfig, state: AgentState, client: CmdbClient) -> int:
    """Ciagle monitorowanie uslug przypisanych tej maszynie.

    Osobny, dlugo zyjacy proces - i musi taki byc. Inwentaryzacja odpala sie
    z harmonogramu raz na kilka godzin i konczy, a sonda dostepnosci ma
    chodzic co minute; jedno w drugim zmiescic sie nie da.

    Cele i ich odstepy przychodza z serwera przy kazdym pobraniu polityki,
    wiec zmiana w panelu dziala tu bez ruszania czegokolwiek na maszynie.
    """
    from .monitoring import Monitor

    if not state.is_enrolled:
        log.error("agent nie jest zarejestrowany - najpierw uruchom: cmdb-agent enroll")
        return 1

    monitor = Monitor(
        client, state,
        sciezka_stanu=config.data_dir / "monitoring-state.json",
        sciezka_statusu=status.monitoring_path(config),
        sciezka_poswiadczenia=config.state_path,
    )

    def zatrzymaj(_sygnal, _ramka):
        log.info("otrzymano sygnal zatrzymania - wysylam ostatnie podsumowanie")
        monitor.zatrzymaj.set()

    # Zatrzymanie uslugi ma dokonczyc raport, a nie uciac go w polowie:
    # inaczej kwadrans pomiarow przepadalby przy kazdym restarcie, a otwarta
    # awaria wygladalaby na trwajaca dalej.
    for nazwa in ("SIGTERM", "SIGINT"):
        numer = getattr(signal, nazwa, None)
        if numer is not None:
            try:
                signal.signal(numer, zatrzymaj)
            except (ValueError, OSError):
                pass  # np. uruchomienie poza glownym watkiem

    monitor.petla()
    return 0


def do_show(config: AgentConfig, output: str | None) -> int:
    report = build_report(get_collector(config))
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"raport zapisany do {output} ({report_size(report)} B)")
    else:
        print(text)
    return 0


def do_status(config: AgentConfig, state: AgentState, as_json: bool = False) -> int:
    spooled = len(pending_reports(config.spool_dir))
    snapshot = status.build_status(config, state, spooled)

    if as_json:
        print(json.dumps(asdict(snapshot), indent=2, ensure_ascii=False))
        return 0

    print(f"agent                : {__version__}")
    print(f"plik konfiguracyjny  : {default_config_path()}")
    print(f"katalog danych       : {config.data_dir}")
    print(f"serwer               : {config.server_url or '(nie ustawiono)'}")
    print(f"zarejestrowany       : {'tak' if state.is_enrolled else 'nie'}")
    if state.is_enrolled:
        print(f"firma                : {state.tenant_slug}")
        print(f"identyfikator zasobu : {state.asset_id}")
        print(f"identyfikator maszyny: {state.machine_id}")
    print()
    print(f"stan                 : {snapshot.status_label}")
    print(
        "ostatnia udana synchr: "
        f"{status.format_local(snapshot.last_sync_at)}"
        f" ({status.format_relative(snapshot.last_sync_at)})"
    )
    if snapshot.last_attempt_at and snapshot.last_attempt_at != snapshot.last_sync_at:
        print(
            "ostatnia proba       : "
            f"{status.format_local(snapshot.last_attempt_at)}"
            f" ({status.format_relative(snapshot.last_attempt_at)})"
        )
    if snapshot.last_error:
        print(f"ostatni blad         : {snapshot.last_error}")
    if snapshot.next_sync_estimate:
        print(f"nastepna okolo       : {status.format_local(snapshot.next_sync_estimate)}")
    if spooled:
        print(f"raporty w buforze    : {spooled}")
    _wypisz_monitorowanie(snapshot.monitoring)
    for warning in snapshot.warnings:
        print(f"uwaga                : {warning}")
    return 0


def _wypisz_monitorowanie(monitoring: dict) -> None:
    """Co ta maszyna sprawdza i czy w ogole sprawdza.

    Wypisujemy to takze wtedy, gdy nie ma czego wypisywac. Pusta sekcja jest
    tu odpowiedzia - bez niej "nic nie widac" znaczy naraz "nie przypisano
    celow", "usluga nie wstala" i "funkcja nie istnieje", a to sa trzy rozne
    awarie z trzema roznymi naprawami.
    """
    print()
    print(f"monitorowanie uslug  : {status.monitoring_label(monitoring)}")
    stan = monitoring.get("stan")
    if stan in ("brak", "zatrzymane"):
        # Petla milczy. Pytamy system, CZEMU - bo "nie zainstalowano" i
        # "zainstalowano, ale nie chodzi" naprawia sie zupelnie inaczej.
        from . import uslugi

        usluga = uslugi.stan_uslugi_monitora()
        print(f"usluga w systemie    : {usluga['szczegol']}")
        for linia in uslugi.podpowiedz(usluga["stan"]):
            print(f"                       {linia}")
        if stan == "brak":
            return
    if monitoring.get("ostatnia_sonda_o"):
        print(
            "ostatnia sonda       : "
            f"{status.format_local(monitoring['ostatnia_sonda_o'])}"
            f" ({status.format_relative(monitoring['ostatnia_sonda_o'])})"
        )
    if monitoring.get("ostatni_raport_o"):
        print(
            "ostatni raport       : "
            f"{status.format_local(monitoring['ostatni_raport_o'])}"
            f" ({status.format_relative(monitoring['ostatni_raport_o'])})"
        )
    if monitoring.get("pominieto"):
        print(f"wpisy w raporcie     : przyjete {monitoring.get('przyjeto', 0)}"
              f", pominiete {monitoring['pominieto']}")
    if monitoring.get("ostatni_blad"):
        print(f"blad monitorowania   : {monitoring['ostatni_blad']}")
    for klucz, nazwa in (("nutanix", "Nutanix"), ("vmware", "VMware"), ("openstack", "OpenStack"),
                          ("proxmox", "Proxmox"), ("ceph", "Ceph"), ("ome", "OME"),
                          ("netapp", "NetApp")):
        czytnik = monitoring.get(klucz) or {}
        # Kilka polaczen - wiersz na kazde; jedno (albo starszy status) - jak dotad.
        wpisy = czytnik.get("polaczenia") or [czytnik]
        for wpis in wpisy:
            if not (wpis.get("wlaczony") or wpis.get("ostatni_blad")):
                continue
            etykieta = nazwa + (f" {wpis['nazwa']}" if len(wpisy) > 1 and wpis.get("nazwa") else "")
            odczyt = wpis.get("ostatni_odczyt_o")
            print(f"{'odczyt ' + etykieta:<21}: "
                  f"{status.format_local(odczyt) + ' (' + status.format_relative(odczyt) + ')' if odczyt else '-'}")
            if wpis.get("ostatni_blad"):
                print(f"{'blad odczytu ' + etykieta:<21}: {wpis['ostatni_blad']}")

    lista = monitoring.get("lista") or []
    if not lista:
        return
    print()
    for wpis in lista:
        sonda = wpis.get("ostatnia_sonda") or {}
        if not sonda:
            opis = "jeszcze nie sprawdzana"
        elif sonda.get("dostepna"):
            opis = f"odpowiada w {sonda.get('czas_ms', 0)} ms"
            if sonda.get("kod"):
                opis += f" (HTTP {sonda['kod']})"
        else:
            # Przerwa potwierdzona i pojedyncza nieudana sonda to nie to samo:
            # ta druga zdarza sie w kazdej sieci i nie jest jeszcze awaria.
            # Rozstrzyga potwierdzenie, a nie sam fakt otwarcia przerwy - ta
            # otwiera sie juz przy pierwszym bledzie, zeby nie zgubic poczatku.
            opis = ("NIE ODPOWIADA" if sonda.get("potwierdzona_awaria")
                    else "nieudana sonda (czeka na potwierdzenie)")
            if sonda.get("blad"):
                opis += f" - {sonda['blad']}"
        nazwa = wpis.get("nazwa") or wpis.get("adres", "")
        print(f"  {nazwa}")
        print(f"      {wpis.get('protokol', '?')} {wpis.get('adres', '')}"
              f"  co {wpis.get('interwal_sekund', 0)} s")
        print(f"      {opis}")
        if sonda.get("kiedy"):
            wiersz = f"      sprawdzona {status.format_relative(sonda['kiedy'])}"
            # Liczniki zeruje kazda wysylka raportu, wiec zaraz po niej "0/0"
            # nie znaczy "nic nie sprawdzono" - lepiej nie pokazywac nic.
            if wpis.get("sond_w_okresie"):
                wiersz += (f", udanych {wpis.get('udanych_w_okresie', 0)}"
                           f"/{wpis['sond_w_okresie']} w biezacym okresie")
            print(wiersz)
        if wpis.get("przerwa_od") and sonda.get("potwierdzona_awaria"):
            print(f"      przerwa trwa od {status.format_local(wpis['przerwa_od'])}")


def do_gui(config: AgentConfig) -> int:
    """Uruchamia ikone w zasobniku. Import lokalny - wiersz polecen ma dzialac
    takze tam, gdzie nie ma bibliotek graficznych."""
    try:
        from .gui.tray_app import run_tray
    except ImportError as exc:
        log.error(
            "interfejs graficzny jest niedostepny (%s). "
            "Zainstaluj zaleznosci: pip install -r requirements-gui.txt",
            exc,
        )
        return 1
    return run_tray(config)


def do_doctor(config: AgentConfig) -> int:
    """Rozklada polaczenie na etapy i pokazuje, ktory zawodzi."""
    from .diagnose import render_report

    if not config.server_url:
        print("Nie ustawiono adresu serwera. Podaj --server albo skonfiguruj agenta.")
        return 1
    report, healthy = render_report(config.server_url, config.ca_bundle)
    print(report)
    return 0 if healthy else 3


def do_configure(config: AgentConfig, config_path: Path | None) -> int:
    """Okno konfiguracji: adres serwera i token. Wymaga uprawnien administratora,
    bo zapisuje konfiguracje w katalogu programu."""
    try:
        from .gui.settings_window import open_settings
    except ImportError as exc:
        log.error("interfejs graficzny jest niedostepny (%s)", exc)
        log.error(
            "skonfiguruj agenta z wiersza polecen: "
            "cmdb-agent --server https://... --token cmdb_ent_... enroll"
        )
        return 1
    return 0 if open_settings(config, config_path) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cmdb-agent", description="Agent inwentaryzacyjny CMDB")
    parser.add_argument("--config", type=Path, help="sciezka do pliku konfiguracyjnego")
    parser.add_argument("--server", help="adres serwera, np. https://cmdb.firma.pl")
    parser.add_argument("--token", help="firmowy token rejestracyjny")
    parser.add_argument("--ca-bundle", help="wlasny plik CA (wewnetrzne PKI)")
    parser.add_argument("--pin-sha256", help="przypiety odcisk SHA-256 certyfikatu serwera")
    parser.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    parser.add_argument("--version", action="version", version=f"cmdb-agent {__version__}")
    # Ustawiany przez agenta, ktory sam siebie uruchomil po podmianie pliku -
    # zapobiega petli sprawdzania wersji.
    parser.add_argument("--po-aktualizacji", dest="po_aktualizacji",
                        action="store_true", help=argparse.SUPPRESS)

    sub = parser.add_subparsers(dest="command", required=True)
    probe = sub.add_parser("worker-probe", help="bezpieczny test protokolu workera, bez konfiguracji i sieci")
    probe.add_argument("--nonce", required=True)
    sub.add_parser("enroll", help="rejestruje maszyne i zapisuje wlasne poswiadczenie")
    sub.add_parser("run", help="zbiera i wysyla jeden raport")
    sub.add_parser("loop", help="dziala w petli z ustawionym interwalem")
    sub.add_parser("monitor", help="monitoruje dostepnosc uslug (proces ciagly)")
    show = sub.add_parser("show", help="zbiera raport i wypisuje go bez wysylania")
    show.add_argument("--out", help="zapisz do pliku zamiast na standardowe wyjscie")
    status_cmd = sub.add_parser("status", help="pokazuje stan agenta i ostatnia synchronizacje")
    status_cmd.add_argument("--json", action="store_true", help="wypisz w formacie JSON")
    sub.add_parser("gui", help="uruchamia ikone w zasobniku systemowym")
    sub.add_parser("configure", help="otwiera okno konfiguracji (adres serwera i token)")
    sub.add_parser("doctor", help="sprawdza polaczenie z serwerem etap po etapie")
    return parser


def _argumenty_cyklu(args) -> list[str]:
    """Argumenty, ktore nowa wersja ma powtorzyc przy tym samym cyklu.

    Kolejnosc ma znaczenie: --po-aktualizacji jest opcja globalna, wiec musi
    poprzedzac nazwe polecenia. Doklejona na koncu trafia do podparsera
    polecenia "run", ktory jej nie zna, i proces konczy sie bledem
    "unrecognized arguments" - aktualizacja wychodzi wtedy poprawnie,
    ale obiecany cykl na nowej wersji cicho nie dochodzi do skutku.
    """
    argumenty: list[str] = []
    if args.config:
        argumenty += ["--config", str(args.config)]
    if args.log_level:
        argumenty += ["--log-level", args.log_level]
    argumenty.append("--po-aktualizacji")
    argumenty.append("run")
    return argumenty


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "worker-probe":
        import re
        if not re.fullmatch(r"[0-9a-f]{32}", args.nonce):
            return 2
        # Odpowiedz sondy workera jest UZGODNIENIEM Z POPRZEDNIA wersja agenta:
        # to zainstalowany agent sprawdza nia kandydata przed podmiana pliku
        # (upgrade._czy_dziala). Dolozenie tu pola sprawia, ze KAZDY juz
        # wdrozony agent odmawia aktualizacji do tej wersji - czyli psuje
        # dokladnie ten mechanizm, ktorym zmiana mialaby dojechac na maszyny.
        # Nowe mozliwosci oglaszamy wiec gdzie indziej: monitorowanie widac po
        # tym, ze agent siega po swoja polityke, a usluge zaklada instalator.
        print(json.dumps({"protocol": 1, "version": __version__, "nonce": args.nonce,
                          "commands": ["run", "enroll", "status"],
                          "discovery_control": "cmdb-policy-v1"}))
        return 0

    overrides = {
        "server_url": args.server,
        "enrollment_token": args.token,
        "ca_bundle": args.ca_bundle,
        "pin_sha256": args.pin_sha256,
        "log_level": args.log_level,
    }
    try:
        config = load_config(args.config, overrides)
    except ValueError as exc:
        # Uszkodzony plik konfiguracyjny nie moze konczyc sie sladem stosu -
        # w wersji spakowanej PyInstaller dokleja do niego jeszcze "Failed to
        # execute script", z czego nie wynika nic uzytecznego.
        logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(message)s")
        log.error("%s", exc)
        log.error(
            "popraw plik konfiguracyjny albo usun go i skonfiguruj agenta na nowo: "
            "cmdb-agent --server https://... --token cmdb_ent_... enroll"
        )
        return 1

    setup_logging(config)

    if config.config_access_denied is not None and args.command == "gui":
        # Ikona chodzi jako zwykly uzytkownik i z zalozenia nie czyta pliku
        # z tokenem - bierze publiczny status. Rada "uruchom jako
        # administrator" bylaby tu falszywym alarmem przy kazdym logowaniu.
        log.debug(
            "ikona bez dostepu do %s - tak ma byc, czyta publiczny status",
            config.config_access_denied,
        )
    elif config.config_access_denied is not None:
        log.warning(
            "brak dostepu do %s - plik zawiera token firmowy i jest zastrzezony "
            "dla SYSTEM i administratorow",
            config.config_access_denied,
        )
        log.warning(
            "dziala na ustawieniach domyslnych; aby uzyc zapisanej konfiguracji, "
            "uruchom wiersz polecen jako administrator"
        )

    if args.command == "show":
        return do_show(config, getattr(args, "out", None))

    state = load_state(config.state_path)
    if args.command == "status":
        return do_status(config, state, as_json=getattr(args, "json", False))
    if args.command == "gui":
        return do_gui(config)
    if args.command == "configure":
        return do_configure(config, args.config)
    if args.command == "doctor":
        return do_doctor(config)

    try:
        config.validate()
    except ValueError as exc:
        log.error("bledna konfiguracja: %s", exc)
        return 1

    try:
        client = make_client(config)
        if args.command == "enroll":
            do_enroll(config, state, client)
            return 0
        if args.command == "run":
            # Wersje sprawdzamy PRZED zebraniem danych, zeby raport powstal
            # juz z tej wersji, ktora ma byc na maszynie - a nie dopiero
            # w kolejnym cyklu.
            if state.is_enrolled and not args.po_aktualizacji:
                nowa = upgrade.zastosuj(config, state, client)
                if nowa:
                    # Ten proces zaraz sie przeladuje, ale monitorowanie chodzi
                    # osobno i ciagle - zostaloby na starym pliku do restartu
                    # maszyny, a przy okazji trzymaloby go przed skasowaniem.
                    from . import uslugi

                    uslugi.zrestartuj_monitor()
                    return upgrade.uruchom_ponownie(_argumenty_cyklu(args))
            return do_run(config, state, client)
        if args.command == "loop":
            return do_loop(config, state, client)
        if args.command == "monitor":
            return do_monitor(config, state, client)
    except CertificatePinError as exc:
        log.error("PRZERWANO: %s", exc)
        return 4
    except ApiError as exc:
        log.error("serwer odrzucil zadanie: %s", exc)
        return 2
    except TransportError as exc:
        log.error("brak lacznosci z serwerem: %s", exc)
        return 3
    except StateWriteError as exc:
        log.error("%s", exc)
        return 1
    except Exception as exc:  # w dzienniku agenta lepszy komunikat niz goly traceback
        log.exception("nieoczekiwany blad agenta: %s", exc)
        return 1
    return 0


def main_tray(argv: list[str] | None = None) -> int:
    """Punkt wejscia dla cmdb-agent-tray: to samo co 'cmdb-agent gui'."""
    return main([*(argv or []), "gui"])


if __name__ == "__main__":
    sys.exit(main())
