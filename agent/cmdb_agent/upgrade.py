"""Samodzielna aktualizacja agenta.

Komunikacja jest jednostronna: serwer nigdy nie łączy się z maszyną. Agent
przed każdą zaplanowaną synchronizacją pyta, jaka wersja jest oczekiwana,
i jeśli różni się od jego własnej - pobiera plik po HTTPS tym samym
połączeniem, którym raportuje.

Kanał aktualizacji jest z natury zdalnym uruchamianiem kodu na każdej
maszynie, dlatego obwarowany jest czterema warunkami. Żaden nie jest
opcjonalny:

  1. adres pobierania składa agent z WŁASNEJ konfiguracji - serwer podaje
     wyłącznie numer wersji i skrót, nigdy URL-a,
  2. pobrany plik musi zgadzać się ze skrótem SHA-256 podanym przez serwer,
  3. plik musi być programem wykonywalnym dla systemu tej maszyny
     (sygnatura MZ na Windows, ELF na Linuksie),
  4. nowy plik musi dać się uruchomić - sprawdzamy to przed zatwierdzeniem
     podmiany, a gdy zawiedzie, wracamy do poprzedniej wersji.

Bez punktu 4 jedna wadliwa wersja unieruchomiłaby całą flotę bez możliwości
zdalnej naprawy - agent nie odezwałby się już nigdy.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import json
import secrets
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .proces import flagi_bez_okna, srodowisko_dla_potomka
from .transport import ApiError, CmdbClient, TransportError

log = logging.getLogger(__name__)

SCIEZKA_WERSJI = "/api/v1/agent/version"
SCIEZKA_PLIKU = "/api/v1/agent/release"
SCIEZKA_WYNIKU = "/api/v1/agent/upgrade-result"

# Górny limit pobieranego pliku - agent z interfejsem ma około 30 MB.
MAX_ROZMIAR = 128 * 1024 * 1024

ROZSZERZENIE_NOWEJ = ".nowa"
ROZSZERZENIE_STAREJ = ".stara"


# Agent jest budowany osobno dla każdego systemu. Serwer pilnuje, żeby wydać
# plik zgodny z systemem maszyny, ale sprawdzamy to także po stronie agenta -
# to on ma najwięcej do stracenia, gdyby podmienił plik na niewykonywalny.
SYGNATURY = {
    "win32": b"MZ",
    "linux": bytes.fromhex("7f") + b"ELF",
    "darwin": None,  # Mach-O ma kilka wariantów - nie zgadujemy
}


def sygnatura_systemu() -> bytes | None:
    """Oczekiwany początek pliku wykonywalnego dla bieżącego systemu."""
    for przedrostek, sygnatura in SYGNATURY.items():
        if sys.platform.startswith(przedrostek):
            return sygnatura
    return None


RODZAJ_ZRODLA = "zrodla"
SYGNATURA_GZIP = bytes([0x1F, 0x8B])
KATALOG_W_ARCHIWUM = "cmdb-agent"

# Plik-znacznik zakładany przez instalator. Bez niego agent uruchomiony
# z kopii repozytorium podmieniałby katalog ze źródłami programisty -
# aktualizacja ma dotyczyć instalacji, a nie czyjegoś katalogu roboczego.
ZNACZNIK_INSTALACJI = ".cmdb-instalacja"

# Katalog, w którym instalator zakłada agenta na Linuksie (KATALOG_PROGRAMU
# w install-agent.sh). Sam ten adres jest już dowodem instalacji: nikt nie
# trzyma tam kopii roboczej repozytorium. Znacznik pojawił się później niż
# instalator, więc maszyny postawione wcześniej go nie mają - a to nie powód,
# żeby zostawiły je bez aktualizacji.
KATALOG_INSTALACJI = Path("/opt/cmdb-agent")


class UpgradeError(Exception):
    """Aktualizacja nie doszła do skutku - agent pracuje dalej na starej wersji."""


def wlasny_plik() -> Path | None:
    """Ścieżka do działającego pliku agenta, o ile działa jako .exe."""
    if not getattr(sys, "frozen", False):
        return None
    return Path(sys.executable).resolve()


def sciezka_starej(plik: Path) -> Path:
    """Wolna nazwa dla odkładanej wersji programu.

    Windows nie pozwala USUNĄĆ pliku, z którego działa proces, ale pozwala go
    PRZEMIANOWAĆ. Stała nazwa wystarczała, dopóki poprzedniej kopii nikt nie
    trzymał. Monitorowanie chodzi jednak ciągle i z tego samego pliku, więc po
    pierwszej aktualizacji trzyma ".stara" aż do końca swojego procesu - a
    kolejna aktualizacja próbowała ten plik skasować i kończyła się odmowa
    dostępu. Każda podmiana bierze więc własną nazwę i nie kasuje niczego.
    """
    znacznik = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    podstawa = plik.name + ROZSZERZENIE_STAREJ + "-" + znacznik
    kandydat = plik.with_name(podstawa)
    numer = 0
    while kandydat.exists():
        numer += 1
        kandydat = plik.with_name(f"{podstawa}-{numer}")
    return kandydat


def posprzataj_poprzednia(plik: Path) -> None:
    """Usuwa odłożone kopie poprzednich wersji.

    Nie da się tego zrobić zaraz po podmianie, bo wtedy proces działa właśnie
    z tego pliku. Robimy to przy następnym uruchomieniu, gdy blokady już nie ma.

    Kopia nadal zajęta zostaje na kolejny raz i NIE jest błędem - to normalny
    stan między podmianą a restartem procesu, który z niej działa. Wzorzec łapie
    też stałą nazwę sprzed tej zmiany, bo takie pliki leżą już na maszynach.
    """
    for stara in sorted(plik.parent.glob(plik.name + ROZSZERZENIE_STAREJ + "*")):
        try:
            stara.unlink()
            log.debug("usunięto plik poprzedniej wersji: %s", stara.name)
        except OSError as exc:
            log.debug("nie mogę usunąć %s: %s", stara.name, exc)


def sprawdz_oferte(client: CmdbClient, token: str) -> dict | None:
    """Pyta serwer o oczekiwaną wersję. None, gdy nie ma czego robić."""
    try:
        oferta = client.get(SCIEZKA_WERSJI, token)
    except (TransportError, ApiError) as exc:
        # Brak odpowiedzi na pytanie o wersje nie może wstrzymać raportowania.
        log.warning("nie udało się sprawdzić oczekiwanej wersji agenta: %s", exc)
        return None

    if not oferta.get("available"):
        return None
    wersja = (oferta.get("version") or "").strip()
    if not wersja or wersja == __version__:
        return None
    return oferta


def _zglos(client: CmdbClient, token: str, wersja: str, status: str, detail: str = "") -> None:
    try:
        client.post(
            SCIEZKA_WYNIKU,
            token=token,
            payload={"version": wersja, "status": status, "detail": detail[:1000] or None},
        )
    except (TransportError, ApiError) as exc:
        log.warning("nie udało się zgłosić wyniku aktualizacji: %s", exc)


def _pobierz_i_sprawdz(client: CmdbClient, token: str, oferta: dict, cel: Path) -> None:
    oczekiwany = (oferta.get("sha256") or "").strip().lower()
    if len(oczekiwany) != 64:
        raise UpgradeError("serwer nie podał poprawnego skrótu SHA-256 - odmawiam podmiany")

    cel.unlink(missing_ok=True)
    faktyczny = client.download(SCIEZKA_PLIKU, token, cel, MAX_ROZMIAR)

    # Porównanie w czasie stałym - skrót pochodzi ze zdalnego źródła.
    if not hmac.compare_digest(faktyczny, oczekiwany):
        cel.unlink(missing_ok=True)
        raise UpgradeError(
            f"skrót pobranego pliku ({faktyczny[:16]}...) nie zgadza się "
            f"z podanym przez serwer ({oczekiwany[:16]}...)"
        )

    if oferta.get("kind") == RODZAJ_ZRODLA:
        # Paczka źródeł nie jest programem - sprawdzamy sygnaturę gzip,
        # a jej zawartość weryfikuje rozpakowanie.
        with cel.open("rb") as plik:
            poczatek = plik.read(2)
        if poczatek != SYGNATURA_GZIP:
            cel.unlink(missing_ok=True)
            raise UpgradeError("pobrany plik nie jest archiwum - odmawiam podmiany")
        return

    oczekiwana = sygnatura_systemu()
    if oczekiwana:
        # Plik zamykamy przed skasowaniem: na Windows nie da się usunąć
        # pliku, który jest jeszcze otwarty, więc zamiast czytelnego błędu
        # o niewłaściwym pliku wychodził PermissionError.
        with cel.open("rb") as plik:
            poczatek = plik.read(len(oczekiwana))
        if poczatek != oczekiwana:
            cel.unlink(missing_ok=True)
            raise UpgradeError(
                "pobrany plik nie jest programem dla tego systemu - odmawiam podmiany"
            )


def _czy_dziala(plik: Path, expected_version: str) -> tuple[bool, str]:
    """Health/compatibility check, NOT a trust root. Server pins tested bytes."""
    try:
        wynik = subprocess.run(
            [str(plik), "--version"],
            capture_output=True,
            timeout=60,
            creationflags=flagi_bez_okna(),
            # Bez wyczyszczenia zmiennych _PYI_* nowy plik odmawia startu,
            # bo jego bootloader widzi archiwum procesu nadrzędnego.
            env=srodowisko_dla_potomka(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"

    opis = (wynik.stdout or wynik.stderr or b"").decode("utf-8", errors="replace").strip()
    if wynik.returncode != 0 or opis != f"cmdb-agent {expected_version}":
        return False, "niezgodna wersja lub odpowiedź --version"
    if sys.platform == "win32":
        nonce = secrets.token_hex(16)
        try:
            probe = subprocess.run([str(plik), "worker-probe", "--nonce", nonce], capture_output=True,
                timeout=30, creationflags=flagi_bez_okna(), env=srodowisko_dla_potomka())
            payload = json.loads(probe.stdout)
            # Sprawdzamy to, co MUSI się zgadzać - a nie równość całego
            # słownika. Kandydat jest nowszy z założenia i wolno mu ogłosić
            # umiejętność, której ta wersja jeszcze nie zna; wymaganie
            # równości znaczyłoby, że każde rozszerzenie agenta blokuje
            # aktualizacje do siebie samego. Właściwości, na których stoi
            # bezpieczeństwo - właściwy plik, właściwa wersja, odpowiedź na
            # świeża wartość jednorazowa - sprawdzamy nadal dokładnie.
            wymagane = {"run", "enroll", "status"}
            if (probe.returncode != 0
                    or payload.get("protocol") != 1
                    or payload.get("version") != expected_version
                    or payload.get("nonce") != nonce
                    or payload.get("discovery_control") != "cmdb-policy-v1"
                    or not wymagane.issubset(set(payload.get("commands") or []))):
                return False, "brak zgodnego protokołu workera/polityki CMDB"
        except (OSError, subprocess.SubprocessError, ValueError):
            return False, "test protokołu workera nie powiódł się"
    return True, opis


def zaladuj_potrzebne_po_podmianie() -> None:
    """Wczytuje moduły, których ten proces użyje już PO podmianie pliku.

    Agent z PyInstallera doczytuje moduł z własnego pliku .exe dopiero przy
    pierwszym imporcie - i otwiera go po NAZWIE. Po podmianie pod tą nazwą
    leży już nowa wersja, więc import kończył się błędem "Error -3 while
    decompressing data: incorrect header check": zgłoszenie z maszyny, na
    której aktualizacja do 0.6.149 przerwała cykl zaraz po instalacji.
    Dotyczy to każdego modułu, także biblioteki standardowej - dlatego
    wszystko, co idzie po podmianie (restart monitorowania, ponowne
    uruchomienie), musi być w pamięci przed nią.
    """
    from . import uslugi  # noqa: F401

    if sys.platform == "win32":
        from .collectors import windows  # noqa: F401


def _podmien(biezacy: Path, nowy: Path) -> Path:
    """Podmienia plik agenta i zwraca ścieżkę kopii poprzedniej wersji.

    Windows nie pozwala nadpisać działającego programu, ale pozwala go
    PRZEMIANOWAĆ - i z tego korzystamy. Proces działa dalej z pliku pod nową
    nazwą, a w jego miejsce wchodzi nowa wersja.
    """
    zaladuj_potrzebne_po_podmianie()
    stara = sciezka_starej(biezacy)
    biezacy.rename(stara)
    try:
        nowy.rename(biezacy)
    except OSError:
        stara.rename(biezacy)  # nie udało się wstawić nowej - wracamy
        raise
    return stara


def zastosuj(config, state, client: CmdbClient) -> str | None:
    """Sprawdza i ewentualnie instaluje nową wersję.

    Zwraca numer zainstalowanej wersji albo None, gdy nic nie zrobiono.
    Żaden błąd aktualizacji nie może przerwać raportowania - to funkcja
    poboczna względem głównego zadania agenta.
    """
    biezacy = wlasny_plik()
    korzen, powod_braku = (None, None) if biezacy is not None else diagnoza_instalacji()

    if biezacy is not None:
        posprzataj_poprzednia(biezacy)

    oferta = sprawdz_oferte(client, state.agent_token)
    if oferta is None:
        return None

    # Powód, dla którego wskazanej wersji nie da się zainstalować. Zgłaszamy go
    # serwerowi zamiast po cichu nic nie robić: bez tego w panelu widać tylko,
    # że maszyna uporczywie zostaje na starej wersji, i nie wiadomo dlaczego.
    zrodla = oferta.get("kind") == RODZAJ_ZRODLA
    przeszkoda = None
    if biezacy is None and korzen is None:
        przeszkoda = powod_braku or (
            "agent nie działa z instalacji założonej instalatorem - "
            "uruchom ponownie install-agent.sh"
        )
    elif zrodla and korzen is None:
        # Podmiana katalogu plikiem wykonywalnym - albo odwrotnie - zostawiłaby
        # maszynę bez działającego agenta.
        przeszkoda = "serwer wskazuje paczkę źródeł, a agent działa z pliku wykonywalnego"
    elif not zrodla and korzen is not None:
        przeszkoda = "serwer wskazuje plik wykonywalny, a agent jest zainstalowany ze źródeł"

    if przeszkoda:
        log.warning("nie mogę zainstalować wersji %s: %s", oferta["version"], przeszkoda)
        _zglos(client, state.agent_token, oferta["version"], "odrzucona", przeszkoda)
        return None

    if korzen is not None:
        return zastosuj_zrodla(config, state, client, korzen, oferta)

    wersja = oferta["version"]
    log.info("serwer oczekuje wersji agenta %s (mam %s)", wersja, __version__)
    nowy = biezacy.with_suffix(biezacy.suffix + ROZSZERZENIE_NOWEJ)

    try:
        _pobierz_i_sprawdz(client, state.agent_token, oferta, nowy)
    except (UpgradeError, TransportError, ApiError, OSError) as exc:
        log.error("pobieranie wersji %s nie powiodło się: %s", wersja, exc)
        _zglos(client, state.agent_token, wersja, "blad", str(exc))
        nowy.unlink(missing_ok=True)
        return None

    # Validate BEFORE renaming: the live tray watches the installed path and
    # must never restart into an unverified/unsupported candidate.
    dziala, opis = _czy_dziala(nowy, wersja)
    if not dziala:
        _zglos(client, state.agent_token, wersja, "odrzucona", opis)
        nowy.unlink(missing_ok=True)
        return None

    try:
        stara = _podmien(biezacy, nowy)
    except OSError as exc:
        log.error("nie udało się podmienić pliku agenta: %s", exc)
        _zglos(client, state.agent_token, wersja, "blad", f"podmiana pliku: {exc}")
        nowy.unlink(missing_ok=True)
        return None

    dziala, opis = _czy_dziala(biezacy, wersja)
    if not dziala:
        # Wycofujemy się, zanim maszyna zostanie z niedziałającym agentem.
        log.error("nowa wersja %s nie uruchamia się (%s) - przywracam poprzednia", wersja, opis)
        try:
            biezacy.unlink(missing_ok=True)
            stara.rename(biezacy)
        except OSError as exc:
            log.critical("PRZYWRÓCENIE POPRZEDNIEJ WERSJI NIE POWIODŁO SIĘ: %s", exc)
        _zglos(client, state.agent_token, wersja, "blad", f"nowa wersja nie uruchamia się: {opis}")
        return None

    log.info("zainstalowano wersje agenta %s (%s)", wersja, opis)
    _zglos(client, state.agent_token, wersja, "ok", opis)
    return wersja


def uruchom_ponownie(argumenty: list[str]) -> int:
    """Uruchamia świeżo zainstalowaną wersję, żeby to ona wykonała ten cykl.

    Lista argumentów zawiera już znacznik --po-aktualizacji, który chroni
    przed pętlą: nowy proces nie sprawdza wersji ponownie.
    """
    plik = wlasny_plik()
    if plik is not None:
        polecenie = [str(plik), *argumenty]
    else:
        korzen = katalog_instalacji()
        if korzen is None:
            return 0
        # Instalacja ze źródeł nie ma własnego pliku wykonywalnego - nowa
        # wersje uruchamiamy tym samym interpreterem, wskazując jej katalog.
        polecenie = [sys.executable, "-m", "cmdb_agent.main", *argumenty]
    log.info("uruchamiam nową wersję agenta dla tego cyklu")
    try:
        srodowisko = srodowisko_dla_potomka()
        if plik is None:
            srodowisko["PYTHONPATH"] = str(katalog_instalacji())
        wynik = subprocess.run(
            polecenie,
            timeout=1800,
            creationflags=flagi_bez_okna(),
            env=srodowisko,
        )
        return wynik.returncode
    except (OSError, subprocess.SubprocessError) as exc:
        log.error("nie udało się uruchomić nowej wersji: %s", exc)
        return 1


# --- instalacja ze źródeł ---------------------------------------------------

def diagnoza_instalacji() -> tuple[Path | None, str | None]:
    """Katalog instalacji ze źródeł albo POWÓD, dla którego nim nie jest.

    Powód jest tu równie ważny jak ścieżka. Agent zgłasza go serwerowi, a on
    trafia do panelu - jedno zdanie "agent nie działa z instalacji założonej
    instalatorem" nie pozwalało odróżnić braku znacznika od braku prawa
    zapisu, więc z panelu nie dało się dojść, co naprawić.

    Instalacje poznajemy po pliku-znaczniku ALBO po tym, że agent leży
    w katalogu, w którym stawia go instalator. Sam znacznik nie wystarczał:
    pojawił się później niż instalator, więc maszyny postawione wcześniej
    odrzucały każdą aktualizację i nie miały jak z tego wyjść.
    """
    if getattr(sys, "frozen", False):
        return None, "agent działa z pliku wykonywalnego, nie ze źródeł"

    korzen = Path(__file__).resolve().parent.parent
    if not (korzen / ZNACZNIK_INSTALACJI).is_file():
        if korzen != KATALOG_INSTALACJI:
            return None, (
                f"katalog {korzen} nie wygląda na instalację agenta - brakuje "
                f"znacznika {ZNACZNIK_INSTALACJI}; uruchom install-agent.sh"
            )
        # Instalacja sprzed wprowadzenia znacznika. Odtwarzamy go, żeby przy
        # następnym przebiegu nie trzeba było tego ustalać ponownie.
        try:
            (korzen / ZNACZNIK_INSTALACJI).write_text(
                "odtworzony przez agenta", encoding="utf-8")
            log.info("odtworzyłem znacznik instalacji w %s", korzen)
        except OSError as exc:
            return None, f"nie mogę założyć znacznika instalacji w {korzen}: {exc}"

    if not os.access(korzen, os.W_OK):
        # Najczęstsza przyczyna nie ma nic wspólnego z prawami pliku:
        # ProtectSystem=strict w jednostce systemd montuje cały system tylko
        # do odczytu poza tym, co wymieniono w ReadWritePaths. Spod powłoki
        # katalog wygląda wtedy normalnie i diagnoza schodzi na manowce.
        return None, (
            f"katalog {korzen} jest tylko do odczytu dla usługi (uid "
            f"{getattr(os, 'geteuid', lambda: '?')()}) - dopisz go do "
            f"ReadWritePaths w jednostce cmdb-agent.service albo uruchom "
            f"ponownie install-agent.sh"
        )
    return korzen, None


def katalog_instalacji() -> Path | None:
    """Katalog instalacji ze źródeł albo None. Powód pomija - patrz wyżej."""
    korzen, powod = diagnoza_instalacji()
    if powod:
        log.debug("aktualizacja ze źródeł pominięta: %s", powod)
    return korzen


def _rozpakuj(archiwum: Path, cel: Path) -> Path:
    """Rozpakowuje paczkę i zwraca katalog z pakietem agenta."""
    cel.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archiwum, "r:gz") as tar:
        for wpis in tar:
            # Ścieżka wychodząca poza katalog docelowy pozwoliłaby nadpisać
            # dowolny plik na maszynie.
            if wpis.name.startswith("/") or ".." in Path(wpis.name).parts:
                raise UpgradeError(f"archiwum zawiera podejrzaną ścieżkę: {wpis.name}")
            if not (wpis.isfile() or wpis.isdir()):
                raise UpgradeError(f"archiwum zawiera wpis, który nie jest plikiem: {wpis.name}")
        # Filtr "data" odrzuca dowiązania, pliki urządzeń i ścieżki wychodzące
        # poza katalog. Sprawdzamy to także sami wyżej, ale niech zabezpieczenie
        # biblioteki też działa. Starsze wydania Pythona 3.9 go nie znają.
        try:
            tar.extractall(cel, filter="data")
        except TypeError:
            tar.extractall(cel)

    rozpakowany = cel / KATALOG_W_ARCHIWUM
    if not (rozpakowany / "cmdb_agent" / "__init__.py").is_file():
        raise UpgradeError("paczka nie zawiera pakietu agenta")
    return rozpakowany


def _czy_zrodla_dzialaja(korzen: Path, oczekiwana: str) -> tuple[bool, str]:
    """Uruchamia agenta z nowego katalogu i sprawdza, że zgłasza nową wersję.

    To ostatnia bariera przed podmianą. Sam fakt, że pliki się rozpakowały,
    nie znaczy jeszcze, że agent wstanie - brakujący moduł albo błąd składni
    wyszłyby dopiero przy następnym raporcie, gdy nie byłoby już do czego
    wracać.
    """
    srodowisko = srodowisko_dla_potomka()
    srodowisko["PYTHONPATH"] = str(korzen)
    try:
        wynik = subprocess.run(
            [sys.executable, "-m", "cmdb_agent.main", "--version"],
            capture_output=True,
            timeout=60,
            cwd=str(korzen),
            env=srodowisko,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"

    opis = (wynik.stdout or wynik.stderr).decode("utf-8", errors="replace").strip()
    if wynik.returncode != 0:
        return False, opis or f"kod wyjścia {wynik.returncode}"
    if oczekiwana not in opis:
        return False, f"zgłasza '{opis}', a oczekiwano wersji {oczekiwana}"
    return True, opis


def _podmien_katalog(korzen: Path, nowy: Path) -> Path:
    """Podmienia pakiet agenta, zostawiając poprzedni obok do wycofania."""
    biezacy = korzen / "cmdb_agent"
    zapasowy = korzen / f"cmdb_agent{ROZSZERZENIE_STAREJ}"

    shutil.rmtree(zapasowy, ignore_errors=True)
    biezacy.rename(zapasowy)
    try:
        shutil.move(str(nowy / "cmdb_agent"), str(biezacy))
    except OSError:
        shutil.rmtree(biezacy, ignore_errors=True)
        zapasowy.rename(biezacy)
        raise

    # Instalator i deinstalator z paczki też się przydają - pozwalają odtworzyć
    # albo usunąć usługę bez ponownego pobierania czegokolwiek. Odinstalowanie
    # musi dać się zrobić także wtedy, gdy serwer jest nieosiągalny.
    docelowy = korzen / "packaging"
    for nazwa in ("install-agent.sh", "uninstall-agent.sh"):
        zrodlowy_skrypt = nowy / "packaging" / nazwa
        if zrodlowy_skrypt.is_file():
            docelowy.mkdir(exist_ok=True)
            shutil.copy2(zrodlowy_skrypt, docelowy / nazwa)
    return zapasowy


def zastosuj_zrodla(config, state, client: CmdbClient, korzen: Path, oferta: dict) -> str | None:
    """Instaluje nową wersję agenta zainstalowanego ze źródeł."""
    wersja = oferta["version"]
    log.info("serwer oczekuje wersji agenta %s (mam %s)", wersja, __version__)

    roboczy = Path(tempfile.mkdtemp(prefix="cmdb-agent-", dir=str(korzen)))
    archiwum = roboczy / "paczka.tar.gz"
    try:
        _pobierz_i_sprawdz(client, state.agent_token, oferta, archiwum)
        rozpakowany = _rozpakuj(archiwum, roboczy / "nowa")

        dziala, opis = _czy_zrodla_dzialaja(rozpakowany, wersja)
        if not dziala:
            raise UpgradeError(f"nowa wersja nie uruchamia się: {opis}")

        zapasowy = _podmien_katalog(korzen, rozpakowany)
    except (UpgradeError, TransportError, ApiError, OSError) as exc:
        log.error("aktualizacja ze źródeł do wersji %s nie powiodła się: %s", wersja, exc)
        _zglos(client, state.agent_token, wersja, "blad", str(exc))
        shutil.rmtree(roboczy, ignore_errors=True)
        return None

    shutil.rmtree(roboczy, ignore_errors=True)

    # Sprawdzamy jeszcze raz, już na docelowym miejscu: podmiana mogla się
    # udać technicznie, a mimo to zostawić katalog, z którego agent nie wstaje.
    dziala, opis = _czy_zrodla_dzialaja(korzen, wersja)
    if not dziala:
        log.error("wersja %s nie działa po podmianie (%s) - przywracam poprzednia", wersja, opis)
        try:
            shutil.rmtree(korzen / "cmdb_agent", ignore_errors=True)
            zapasowy.rename(korzen / "cmdb_agent")
        except OSError as exc:
            log.critical("PRZYWRÓCENIE POPRZEDNIEJ WERSJI NIE POWIODŁO SIĘ: %s", exc)
        _zglos(client, state.agent_token, wersja, "blad", f"po podmianie: {opis}")
        return None

    shutil.rmtree(zapasowy, ignore_errors=True)
    log.info("zainstalowano wersje agenta %s ze źródeł (%s)", wersja, opis)
    _zglos(client, state.agent_token, wersja, "ok", opis)
    return wersja
