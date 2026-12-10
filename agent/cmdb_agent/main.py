"""Agent CMDB - interfejs wiersza poleceń.

  cmdb-agent enroll --server https://cmdb.firma.pl --token cmdb_ent_...
  cmdb-agent run              jednorazowe zebranie i wysłanie raportu
  cmdb-agent loop             praca ciągła (dla usługi / zadania harmonogramu)
  cmdb-agent show             tylko zbierz i wypisz JSON (diagnostyka, bez wysyłki)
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
        log.warning("nie mogę pisać do dziennika w %s: %s", config.data_dir, exc)


def make_client(config: AgentConfig) -> CmdbClient:
    return CmdbClient(
        server_url=config.server_url,
        ca_bundle=config.ca_bundle,
        pin_sha256=config.pin_sha256,
        timeout=config.timeout_seconds,
        max_retries=config.max_retries,
    )


def do_enroll(config: AgentConfig, state: AgentState, client: CmdbClient) -> AgentState:
    """Wymienia firmowy token rejestracyjny na własne poświadczenie maszyny."""
    if not config.enrollment_token:
        raise SystemExit(
            "brak tokenu rejestracyjnego - podaj --token albo wpisz go do pliku konfiguracyjnego"
        )

    collector = get_collector(config)

    # Mierzymy etapy osobno - gdy rejestracja się przeciąga, z dziennika ma
    # wynikać CO trwa: odczyt danych maszyny czy połączenie z serwerem.
    started = time.monotonic()
    machine_id = collector.machine_id()
    identity = collector.identity()
    collect_ms = int((time.monotonic() - started) * 1000)
    log.info("odczyt identyfikacji maszyny zajął %d ms", collect_ms)

    log.info("rejestruje maszynę %s (%s) w %s", identity["hostname"], machine_id, config.server_url)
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

    log.info("odpowiedź serwera po %d ms", int((time.monotonic() - started) * 1000))

    state.agent_token = response["agent_token"]
    state.asset_id = response["asset_id"]
    state.tenant_slug = response.get("tenant_slug", "")
    state.machine_id = machine_id
    state.server_url = config.server_url
    state.enrolled_at = utc_now_iso()
    state.last_discovery_at = ""
    save_state(config.state_path, state)
    forget_enrollment_token(config)

    status.publish(config, state)
    log.info(
        "zarejestrowano w firmie '%s' jako zasób %s; poświadczenie zapisane w %s",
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
    """Zapisuje wynik próby i publikuje status dla ikony w zasobniku.

    last_sync_at przesuwamy WYŁĄCZNIE przy powodzeniu - to data, która
    operator czyta jako "kiedy dane w CMDB były ostatnio aktualne".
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
    """Próbuje wysłać raporty zebrane w czasie braku łączności."""
    for path in pending_reports(config.spool_dir):
        report = load_report(path)
        if report is None:
            continue
        try:
            send_report(config, state, client, report)
        except (TransportError, ApiError) as exc:
            log.warning("bufor: nadal nie mogę wysłać %s (%s)", path.name, exc)
            return
        path.unlink(missing_ok=True)
        log.info("bufor: wysłano zaległy raport %s", path.name)


def do_run(config: AgentConfig, state: AgentState, client: CmdbClient) -> int:
    if not state.is_enrolled:
        log.info("agent nie jest jeszcze zarejestrowany - rejestruje automatycznie")
        state = do_enroll(config, state, client)

    # Aktualizacja agenta podmienia plik programu i nie zakłada jednostek
    # systemowych, więc maszyna, która dostała monitorowanie przez
    # samoaktualizacje, nigdy nie dostała jego usługi. Domykamy to tutaj:
    # raz na przebieg inwentaryzacji, czyli maszyna naprawia się sama w ciągu
    # godziny, bez czekania na kolejną aktualizację i bez wizyty administratora.
    from . import uslugi
    uslugi.zapewnij_usluge_monitora(config, default_config_path())

    collector = get_collector(config)
    report = build_report(collector)

    if report["machine_id"] != state.machine_id:
        log.warning(
            "identyfikator maszyny zmienił się (%s -> %s) - wymagana ponowna rejestracja",
            state.machine_id, report["machine_id"],
        )
        state = do_enroll(config, state, client)

    flush_spool(config, state, client)

    from .discovery import attach_discovery
    attach_discovery(config, state, report, client=client)

    try:
        response = send_report(config, state, client, report)
    except ApiError as exc:
        # Cofnięty klucz nie jest zgoda na ponowną rejestrację.
        log.error("serwer odrzucił raport: %s; rejestracja wymaga działania administratora", exc)
        record_attempt(config, state, "error", str(exc))
        return 2
    except TransportError as exc:
        log.error("brak łączności z serwerem: %s - raport trafia do bufora", exc)
        spool_report(config.spool_dir, report)
        record_attempt(config, state, "offline", str(exc))
        return 3

    state.last_report_hash = report_hash(report)
    record_attempt(config, state, "ok", changed=bool(response.get("changed")))

    log.info(
        "raport wysłany (%d B, zmiana: %s), następny za ~%d s",
        report_size(report),
        "tak" if response.get("changed") else "nie",
        response.get("report_interval_seconds", config.report_interval_seconds),
    )
    if response.get("report_interval_seconds"):
        config.report_interval_seconds = int(response["report_interval_seconds"])
    return 0


def do_loop(config: AgentConfig, state: AgentState, client: CmdbClient) -> int:
    log.info("start w trybie ciągłym, interwał %d s", config.report_interval_seconds)
    while True:
        try:
            do_run(config, load_state(config.state_path), client)
        except CertificatePinError as exc:
            # Niezgodny odcisk to potencjalny atak MITM - nie ponawiamy w pętli szybko.
            log.error("PRZERWANO: %s", exc)
            return 4
        except Exception as exc:  # agent nie może umrzeć z powodu jednego cyklu
            log.exception("nieoczekiwany błąd cyklu: %s", exc)

        # Rozproszenie, żeby cała flota nie uderzała w serwer w tej samej sekundzie.
        delay = config.report_interval_seconds + random.uniform(0, config.jitter_seconds)
        log.debug("spie %.0f s", delay)
        time.sleep(delay)


def do_monitor(config: AgentConfig, state: AgentState, client: CmdbClient) -> int:
    """Ciągle monitorowanie usług przypisanych tej maszynie.

    Osobny, długo żyjący proces - i musi taki być. Inwentaryzacja odpala się
    z harmonogramu raz na kilka godzin i kończy, a sonda dostępności ma
    chodzić co minutę; jedno w drugim zmieścić się nie da.

    Cele i ich odstępy przychodzą z serwera przy każdym pobraniu polityki,
    więc zmiana w panelu działa tu bez ruszania czegokolwiek na maszynie.
    """
    from .monitoring import Monitor

    if not state.is_enrolled:
        log.error("agent nie jest zarejestrowany - najpierw uruchom: cmdb-agent enroll")
        return 1

    monitor = Monitor(
        client, state,
        sciezka_stanu=config.data_dir / "monitoring-state.json",
        sciezka_statusu=status.monitoring_path(config),
    )

    def zatrzymaj(_sygnal, _ramka):
        log.info("otrzymano sygnał zatrzymania - wysyłam ostatnie podsumowanie")
        monitor.zatrzymaj.set()

    # Zatrzymanie usługi ma dokończyć raport, a nie uciąć go w połowie:
    # inaczej kwadrans pomiarów przepadałby przy każdym restarcie, a otwarta
    # awaria wyglądałaby na trwająca dalej.
    for nazwa in ("SIGTERM", "SIGINT"):
        numer = getattr(signal, nazwa, None)
        if numer is not None:
            try:
                signal.signal(numer, zatrzymaj)
            except (ValueError, OSError):
                pass  # np. uruchomienie poza głównym wątkiem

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
            "ostatnia próba       : "
            f"{status.format_local(snapshot.last_attempt_at)}"
            f" ({status.format_relative(snapshot.last_attempt_at)})"
        )
    if snapshot.last_error:
        print(f"ostatni błąd         : {snapshot.last_error}")
    if snapshot.next_sync_estimate:
        print(f"następna około       : {status.format_local(snapshot.next_sync_estimate)}")
    if spooled:
        print(f"raporty w buforze    : {spooled}")
    _wypisz_monitorowanie(snapshot.monitoring)
    for warning in snapshot.warnings:
        print(f"uwaga                : {warning}")
    return 0


def _wypisz_monitorowanie(monitoring: dict) -> None:
    """Co ta maszyna sprawdza i czy w ogóle sprawdza.

    Wypisujemy to także wtedy, gdy nie ma czego wypisywać. Pusta sekcja jest
    tu odpowiedzią - bez niej "nic nie widać" znaczy naraz "nie przypisano
    celów", "usługa nie wstała" i "funkcja nie istnieje", a to są trzy różne
    awarie z trzema różnymi naprawami.
    """
    print()
    print(f"monitorowanie usług  : {status.monitoring_label(monitoring)}")
    stan = monitoring.get("stan")
    if stan in ("brak", "zatrzymane"):
        # Pętla milczy. Pytamy system, CZEMU - bo "nie zainstalowano" i
        # "zainstalowano, ale nie chodzi" naprawia się zupełnie inaczej.
        from . import uslugi

        usluga = uslugi.stan_uslugi_monitora()
        print(f"usługa w systemie    : {usluga['szczegol']}")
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
        print(f"wpisy w raporcie     : przyjęte {monitoring.get('przyjeto', 0)}"
              f", pominięte {monitoring['pominieto']}")
    if monitoring.get("ostatni_blad"):
        print(f"błąd monitorowania   : {monitoring['ostatni_blad']}")
    for klucz, nazwa in (("nutanix", "Nutanix"), ("vmware", "VMware"), ("openstack", "OpenStack"),
                          ("proxmox", "Proxmox"), ("ceph", "Ceph"), ("ome", "OME"),
                          ("netapp", "NetApp")):
        czytnik = monitoring.get(klucz) or {}
        # Kilka połączeń - wiersz na każde; jedno (albo starszy status) - jak dotąd.
        wpisy = czytnik.get("polaczenia") or [czytnik]
        for wpis in wpisy:
            if not (wpis.get("wlaczony") or wpis.get("ostatni_blad")):
                continue
            etykieta = nazwa + (f" {wpis['nazwa']}" if len(wpisy) > 1 and wpis.get("nazwa") else "")
            odczyt = wpis.get("ostatni_odczyt_o")
            print(f"{'odczyt ' + etykieta:<21}: "
                  f"{status.format_local(odczyt) + ' (' + status.format_relative(odczyt) + ')' if odczyt else '-'}")
            if wpis.get("ostatni_blad"):
                print(f"{'błąd odczytu ' + etykieta:<21}: {wpis['ostatni_blad']}")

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
            # ta druga zdarza się w każdej sieci i nie jest jeszcze awaria.
            # Rozstrzyga potwierdzenie, a nie sam fakt otwarcia przerwy - ta
            # otwiera się już przy pierwszym błędzie, żeby nie zgubić początku.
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
            # Liczniki zeruje każda wysyłka raportu, więc zaraz po niej "0/0"
            # nie znaczy "nic nie sprawdzono" - lepiej nie pokazywać nic.
            if wpis.get("sond_w_okresie"):
                wiersz += (f", udanych {wpis.get('udanych_w_okresie', 0)}"
                           f"/{wpis['sond_w_okresie']} w bieżącym okresie")
            print(wiersz)
        if wpis.get("przerwa_od") and sonda.get("potwierdzona_awaria"):
            print(f"      przerwa trwa od {status.format_local(wpis['przerwa_od'])}")


def do_gui(config: AgentConfig) -> int:
    """Uruchamia ikonę w zasobniku. Import lokalny - wiersz poleceń ma działać
    także tam, gdzie nie ma bibliotek graficznych."""
    try:
        from .gui.tray_app import run_tray
    except ImportError as exc:
        log.error(
            "interfejs graficzny jest niedostępny (%s). "
            "Zainstaluj zależności: pip install -r requirements-gui.txt",
            exc,
        )
        return 1
    return run_tray(config)


def do_doctor(config: AgentConfig) -> int:
    """Rozkłada połączenie na etapy i pokazuje, który zawodzi."""
    from .diagnose import render_report

    if not config.server_url:
        print("Nie ustawiono adresu serwera. Podaj --server albo skonfiguruj agenta.")
        return 1
    report, healthy = render_report(config.server_url, config.ca_bundle)
    print(report)
    return 0 if healthy else 3


def do_configure(config: AgentConfig, config_path: Path | None) -> int:
    """Okno konfiguracji: adres serwera i token. Wymaga uprawnień administratora,
    bo zapisuje konfiguracje w katalogu programu."""
    try:
        from .gui.settings_window import open_settings
    except ImportError as exc:
        log.error("interfejs graficzny jest niedostępny (%s)", exc)
        log.error(
            "skonfiguruj agenta z wiersza poleceń: "
            "cmdb-agent --server https://... --token cmdb_ent_... enroll"
        )
        return 1
    return 0 if open_settings(config, config_path) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cmdb-agent", description="Agent inwentaryzacyjny CMDB")
    parser.add_argument("--config", type=Path, help="ścieżka do pliku konfiguracyjnego")
    parser.add_argument("--server", help="adres serwera, np. https://cmdb.firma.pl")
    parser.add_argument("--token", help="firmowy token rejestracyjny")
    parser.add_argument("--ca-bundle", help="własny plik CA (wewnętrzne PKI)")
    parser.add_argument("--pin-sha256", help="przypięty odcisk SHA-256 certyfikatu serwera")
    parser.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    parser.add_argument("--version", action="version", version=f"cmdb-agent {__version__}")
    # Ustawiany przez agenta, który sam siebie uruchomił po podmianie pliku -
    # zapobiega pętli sprawdzania wersji.
    parser.add_argument("--po-aktualizacji", dest="po_aktualizacji",
                        action="store_true", help=argparse.SUPPRESS)

    sub = parser.add_subparsers(dest="command", required=True)
    probe = sub.add_parser("worker-probe", help="bezpieczny test protokołu workera, bez konfiguracji i sieci")
    probe.add_argument("--nonce", required=True)
    sub.add_parser("enroll", help="rejestruje maszynę i zapisuje własne poświadczenie")
    sub.add_parser("run", help="zbiera i wysyła jeden raport")
    sub.add_parser("loop", help="działa w pętli z ustawionym interwałem")
    sub.add_parser("monitor", help="monitoruje dostępność usług (proces ciągły)")
    show = sub.add_parser("show", help="zbiera raport i wypisuje go bez wysyłania")
    show.add_argument("--out", help="zapisz do pliku zamiast na standardowe wyjście")
    status_cmd = sub.add_parser("status", help="pokazuje stan agenta i ostatnią synchronizację")
    status_cmd.add_argument("--json", action="store_true", help="wypisz w formacie JSON")
    sub.add_parser("gui", help="uruchamia ikonę w zasobniku systemowym")
    sub.add_parser("configure", help="otwiera okno konfiguracji (adres serwera i token)")
    sub.add_parser("doctor", help="sprawdza połączenie z serwerem etap po etapie")
    return parser


def _argumenty_cyklu(args) -> list[str]:
    """Argumenty, które nowa wersja ma powtórzyć przy tym samym cyklu.

    Kolejność ma znaczenie: --po-aktualizacji jest opcja globalna, więc musi
    poprzedzać nazwę polecenia. Doklejona na końcu trafia do podparsera
    polecenia "run", który jej nie zna, i proces kończy się błędem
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
        # Odpowiedź sondy workera jest UZGODNIENIEM Z POPRZEDNIĄ wersją agenta:
        # to zainstalowany agent sprawdza nią kandydata przed podmianą pliku
        # (upgrade._czy_dziala). Dołożenie tu pola sprawia, że KAŻDY już
        # wdrożony agent odmawia aktualizacji do tej wersji - czyli psuje
        # dokładnie ten mechanizm, którym zmiana miałaby dojechać na maszyny.
        # Nowe możliwości ogłaszamy więc gdzie indziej: monitorowanie widać po
        # tym, że agent sięga po swoją politykę, a usługę zakłada instalator.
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
        # Uszkodzony plik konfiguracyjny nie może kończyć się śladem stosu -
        # w wersji spakowanej PyInstaller dokleja do niego jeszcze "Failed to
        # execute script", z czego nie wynika nic użytecznego.
        logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(message)s")
        log.error("%s", exc)
        log.error(
            "popraw plik konfiguracyjny albo usuń go i skonfiguruj agenta na nowo: "
            "cmdb-agent --server https://... --token cmdb_ent_... enroll"
        )
        return 1

    setup_logging(config)

    if config.config_access_denied is not None:
        log.warning(
            "brak dostępu do %s - plik zawiera token firmowy i jest zastrzeżony "
            "dla SYSTEM i administratorów",
            config.config_access_denied,
        )
        log.warning(
            "działa na ustawieniach domyślnych; aby użyć zapisanej konfiguracji, "
            "uruchom wiersz poleceń jako administrator"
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
        log.error("błędna konfiguracja: %s", exc)
        return 1

    try:
        client = make_client(config)
        if args.command == "enroll":
            do_enroll(config, state, client)
            return 0
        if args.command == "run":
            # Wersje sprawdzamy PRZED zebraniem danych, żeby raport powstał
            # już z tej wersji, która ma być na maszynie - a nie dopiero
            # w kolejnym cyklu.
            if state.is_enrolled and not args.po_aktualizacji:
                nowa = upgrade.zastosuj(config, state, client)
                if nowa:
                    # Ten proces zaraz się przeładuje, ale monitorowanie chodzi
                    # osobno i ciągle - zostałoby na starym pliku do restartu
                    # maszyny, a przy okazji trzymałoby go przed skasowaniem.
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
        log.error("serwer odrzucił żądanie: %s", exc)
        return 2
    except TransportError as exc:
        log.error("brak łączności z serwerem: %s", exc)
        return 3
    except StateWriteError as exc:
        log.error("%s", exc)
        return 1
    except Exception as exc:  # w dzienniku agenta lepszy komunikat niż goły traceback
        log.exception("nieoczekiwany błąd agenta: %s", exc)
        return 1
    return 0


def main_tray(argv: list[str] | None = None) -> int:
    """Punkt wejścia dla cmdb-agent-tray: to samo co 'cmdb-agent gui'."""
    return main([*(argv or []), "gui"])


if __name__ == "__main__":
    sys.exit(main())
