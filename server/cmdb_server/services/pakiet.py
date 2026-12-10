"""Paczka źródeł agenta wydawana przez serwer po HTTPS.

Na Linuksie agent instaluje się wprost ze źródeł - nie ma pliku wykonywalnego
do pobrania, a PyInstaller nie kompiluje na inną architekturę, więc jeden build
i tak nie obsłużyłby zarazem serwerów x86 i Raspberry Pi. Żeby nie zmuszać
nikogo do klonowania repozytorium (często prywatnego) na każdej maszynie,
serwer wydaje te źródła jako paczkę.

Paczka jest artefaktem w magazynie wydań, a nie czymś budowanym w locie z
katalogu obok: obraz produkcyjny zawiera wyłącznie katalog server/, więc
źródeł agenta zwyczajnie tam nie ma. Buduje się ją przy wdrożeniu.

Archiwum jest deterministyczne - te same źródła dają bajt w bajt ten sam plik,
a więc i ten sam skrót. Bez tego każde przebudowanie zmieniałoby SHA-256
i nie dałoby się stwierdzić, czy paczka faktycznie się zmieniła.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import logging
import re
import tarfile
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

NAZWA_ARCHIWUM = "cmdb-agent-zrodla.tar.gz"
NAZWA_OPISU = "cmdb-agent-zrodla.json"
KATALOG_W_ARCHIWUM = "cmdb-agent"

# Znacznik czasu w archiwum jest stały, bo inaczej ten sam kod dawałby za
# każdym razem inny skrót. Data budowania jest w pliku opisu.
STALY_CZAS = 0

# Co trafia do paczki: pakiet agenta oraz skrypty instalacji i odinstalowania.
# Deinstalator jedzie razem z agentem, bo najczęściej potrzebny jest wtedy, gdy
# maszyna nie ma już łączności z serwerem. Reszta repozytorium (testy, build dla
# Windows, dokumentacja) nie jest do niczego potrzebna na maszynie docelowej.
ZAWARTOSC = (
    ("cmdb_agent", "cmdb_agent"),
    ("packaging/install-agent.sh", "packaging/install-agent.sh"),
    ("packaging/uninstall-agent.sh", "packaging/uninstall-agent.sh"),
)

# Czego brak nie dyskwalifikuje katalogu źródeł. Deinstalator dołożyliśmy
# później niż instalator; starsze wydanie bez niego jest nadal poprawnymi
# źródłami agenta, tylko bez tego jednego udogodnienia.
NIEOBOWIAZKOWE = frozenset({"packaging/uninstall-agent.sh"})

POMIJANE_KATALOGI = {"__pycache__", ".pytest_cache", ".mypy_cache"}
POMIJANE_ROZSZERZENIA = {".pyc", ".pyo"}


class BrakZrodel(RuntimeError):
    """Katalog źródeł agenta nie wygląda na katalog źródeł agenta."""


def katalog_paczki() -> Path:
    """Katalog, w którym leży paczka źródeł agenta."""
    from ..config import get_settings

    ustawienia = get_settings()
    return Path(ustawienia.agent_bundle_dir or ustawienia.release_dir)


def sciezka_archiwum(katalog_wydan: Path) -> Path:
    return katalog_wydan / NAZWA_ARCHIWUM


def sciezka_opisu(katalog_wydan: Path) -> Path:
    return katalog_wydan / NAZWA_OPISU


def opis(katalog_wydan: Path) -> dict | None:
    """Wersja, skrót i data zbudowania paczki - albo None, gdy jej nie ma."""
    plik = sciezka_opisu(katalog_wydan)
    if not plik.is_file() or not sciezka_archiwum(katalog_wydan).is_file():
        return None
    try:
        return json.loads(plik.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("nie mogę odczytać opisu paczki źródeł: %s", exc)
        return None


def odczytaj_wersje(katalog_zrodel: Path) -> str:
    """Wersja agenta wprost ze źródeł - żeby nie trzeba było jej podawać."""
    plik = katalog_zrodel / "cmdb_agent" / "__init__.py"
    try:
        tresc = plik.read_text(encoding="utf-8")
    except OSError as exc:
        raise BrakZrodel(f"nie mogę odczytać {plik}: {exc}") from exc
    dopasowanie = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', tresc, re.MULTILINE)
    if dopasowanie is None:
        raise BrakZrodel(f"nie znajduję __version__ w {plik}")
    return dopasowanie.group(1)


def _pliki(katalog_zrodel: Path) -> list[tuple[Path, str]]:
    """Pary (ścieżka na dysku, nazwa w archiwum), posortowane dla powtarzalności."""
    zebrane: list[tuple[Path, str]] = []
    for zrodlo, cel in ZAWARTOSC:
        sciezka = katalog_zrodel / zrodlo
        if sciezka.is_file():
            zebrane.append((sciezka, f"{KATALOG_W_ARCHIWUM}/{cel}"))
            continue
        if not sciezka.is_dir():
            if zrodlo in NIEOBOWIAZKOWE:
                continue
            raise BrakZrodel(f"brakuje {sciezka} - to nie jest katalog źródeł agenta")
        for plik in sciezka.rglob("*"):
            if not plik.is_file():
                continue
            if set(plik.parts) & POMIJANE_KATALOGI or plik.suffix in POMIJANE_ROZSZERZENIA:
                continue
            wzgledna = plik.relative_to(sciezka).as_posix()
            zebrane.append((plik, f"{KATALOG_W_ARCHIWUM}/{cel}/{wzgledna}"))
    return sorted(zebrane, key=lambda para: para[1])


def _zawartosc(sciezka: Path, nazwa: str) -> bytes:
    """Zawartość pliku gotowa do spakowania.

    Skryptom powłoki narzucamy zakończenia LF. Na Windows git domyślnie
    wystawia w kopii roboczej CRLF, a wtedy pierwsza linia rozpakowanego
    skryptu kończy się znakiem powrotu karetki - i system szuka
    interpretera o nazwie 'bash' z tym znakiem na końcu. Paczka ma być
    poprawna niezależnie od tego, jak wygląda czyjaś kopia robocza.
    """
    dane = sciezka.read_bytes()
    if nazwa.endswith(".sh"):
        # CRLF -> LF. Zapis przez chr(), bo dosłowny odwrotny ukośnik
        # bywa zjadany po drodze przy edycji tego pliku.
        dane = dane.replace((chr(13) + chr(10)).encode(), chr(10).encode())
    return dane


PLIK_WERSJI = f"{KATALOG_W_ARCHIWUM}/cmdb_agent/__init__.py"
_LINIA_WERSJI = re.compile(r'^__version__\s*=\s*["\'][^"\']+["\']', re.MULTILINE)


def wersja_paczki(bazowa: str, pliki: list[tuple[Path, str]]) -> str:
    """Numer wersji paczki: numer ze źródeł plus skrót ich zawartości.

    Agent porównuje wyłącznie numer wersji. Paczka budowana z repozytorium
    miała dotąd numer wzięty wprost ze źródeł, który zmienia się rzadko -
    więc nowy kod agenta wchodził do paczki pod starym numerem i żadna
    maszyna nie uznawała go za aktualizacje. Skrót zawartości daje nowy
    numer przy każdej zmianie i ten sam przy tych samych źródłach.

    Wersja nadana przez CI ("0.6.124+1") już jest jednoznaczna i zostaje bez
    zmian: publikacja wymaga, żeby paczka miała dokładnie numer wydania,
    a doklejony skrót blokował każde wydanie Linuksa.
    """
    if "+" in bazowa:
        return bazowa
    skrot = hashlib.sha256()
    for sciezka, nazwa in pliki:
        skrot.update(nazwa.encode("utf-8") + b"\0")
        skrot.update(_zawartosc(sciezka, nazwa) + b"\0")
    return f"{bazowa}+src.{skrot.hexdigest()[:8]}"


def zbuduj(katalog_zrodel: Path, katalog_wydan: Path) -> dict:
    """Buduje paczkę źródeł i zapisuje ją w magazynie wydań."""
    katalog_zrodel = Path(katalog_zrodel)
    pliki = _pliki(katalog_zrodel)
    wersja = wersja_paczki(odczytaj_wersje(katalog_zrodel), pliki)
    katalog_wydan.mkdir(parents=True, exist_ok=True)

    archiwum = sciezka_archiwum(katalog_wydan)
    tymczasowy = archiwum.with_suffix(".tmp")

    # Strumień gzip tworzymy sami: tarfile.open("w:gz") wpisuje w nagłówek
    # bieżący czas, więc te same źródła dawałyby za każdym razem inny skrót.
    # Pusta nazwa pliku z tego samego powodu - inaczej trafia tam nazwa
    # pliku tymczasowego.
    with tymczasowy.open("wb") as wyjscie:
        with gzip.GzipFile(filename="", mode="wb", fileobj=wyjscie, mtime=0,
                           compresslevel=9) as spakowane:
            with tarfile.open(fileobj=spakowane, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                for sciezka, nazwa in pliki:
                    info = tar.gettarinfo(str(sciezka), arcname=nazwa)
                    info.mtime = STALY_CZAS
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    # Skrypt instalacyjny musi zostać wykonywalny po rozpakowaniu.
                    info.mode = 0o755 if nazwa.endswith(".sh") else 0o644
                    dane = _zawartosc(sciezka, nazwa)
                    if nazwa == PLIK_WERSJI:
                        # Zainstalowany agent musi zgłaszać ten sam numer, pod
                        # którym paczka jest wydaniem - inaczej serwer
                        # proponowałby mu ją w nieskończoność.
                        dane = _LINIA_WERSJI.sub(f'__version__ = "{wersja}"',
                                                 dane.decode("utf-8"), count=1).encode("utf-8")
                    info.size = len(dane)
                    tar.addfile(info, io.BytesIO(dane))

    dane = tymczasowy.read_bytes()
    skrot = hashlib.sha256(dane).hexdigest()
    tymczasowy.replace(archiwum)

    metadane = {
        "version": wersja,
        "sha256": skrot,
        "size_bytes": len(dane),
        "files": len(pliki),
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    sciezka_opisu(katalog_wydan).write_text(
        json.dumps(metadane, indent=2) + "\n", encoding="utf-8"
    )
    log.info("zbudowano paczkę źródeł agenta %s (%d plików, %s)", wersja, len(pliki), skrot[:16])
    return metadane


def zbuduj_jesli_trzeba(katalog_zrodel: Path, katalog_wydan: Path) -> dict | None:
    """Przebudowuje paczkę, gdy źródła są nowsze niż ona.

    Wygoda przy pracy z repozytorium: po zmianie w agencie serwer wyda nowa
    paczkę bez pamiętania o osobnym poleceniu. W obrazie produkcyjnym źródeł
    nie ma i funkcja po prostu nic nie robi.
    """
    katalog_zrodel = Path(katalog_zrodel)
    if not (katalog_zrodel / "cmdb_agent").is_dir():
        return opis(katalog_wydan)

    archiwum = sciezka_archiwum(katalog_wydan)
    if archiwum.is_file():
        try:
            najnowsze = max(sciezka.stat().st_mtime for sciezka, _ in _pliki(katalog_zrodel))
        except (BrakZrodel, ValueError, OSError):
            return opis(katalog_wydan)
        if najnowsze <= archiwum.stat().st_mtime:
            return opis(katalog_wydan)

    try:
        return zbuduj(katalog_zrodel, katalog_wydan)
    except (BrakZrodel, OSError) as exc:
        log.warning("nie udało się zbudować paczki źródeł agenta: %s", exc)
        return opis(katalog_wydan)


# --- paczka jako wydanie ----------------------------------------------------

ARCH_ZRODLA = "zrodla"
SYGNATURA_GZIP = bytes([0x1F, 0x8B])

# Bez limitu rozpakowany tar może być dowolnie większy od archiwum. Paczka
# źródeł ma kilkadziesiąt kB, więc 32 MB to zapas z ogromnym marginesem,
# a jednocześnie zapora przed archiwum-bomba.
LIMIT_ROZPAKOWANY = 32 * 1024 * 1024


def czy_paczka_zrodel(sciezka: Path) -> bool:
    """Czy plik wygląda na archiwum gzip."""
    try:
        with sciezka.open("rb") as plik:
            return plik.read(2) == SYGNATURA_GZIP
    except OSError:
        return False


def sprawdz_paczke(sciezka: Path) -> str:
    """Sprawdza, czy archiwum jest paczka źródeł agenta, i zwraca jej wersje.

    Sprawdzamy zawartość, a nie nazwę pliku: wgrywający może się pomylić,
    a maszyna docelowa dostanie dokładnie to, co tu wpuścimy. Numer wersji
    czytamy ze źródeł w archiwum - tak samo jak przy pliku wykonywalnym
    czytamy go z dopisanych metadanych.
    """
    wymagane = {
        f"{KATALOG_W_ARCHIWUM}/cmdb_agent/__init__.py",
        f"{KATALOG_W_ARCHIWUM}/packaging/install-agent.sh",
    }
    try:
        with tarfile.open(sciezka, "r:gz") as archiwum:
            nazwy = set()
            laczny = 0
            for wpis in archiwum:
                # Ścieżki wychodzące poza katalog paczki to klasyczna droga
                # do nadpisania czegokolwiek na maszynie docelowej.
                if wpis.name.startswith("/") or ".." in Path(wpis.name).parts:
                    raise BrakZrodel(f"archiwum zawiera podejrzaną ścieżkę: {wpis.name}")
                if not (wpis.isfile() or wpis.isdir()):
                    raise BrakZrodel(f"archiwum zawiera wpis, który nie jest plikiem: {wpis.name}")
                laczny += wpis.size
                if laczny > LIMIT_ROZPAKOWANY:
                    raise BrakZrodel("rozpakowane archiwum jest za duże")
                nazwy.add(wpis.name)

            brakujace = wymagane - nazwy
            if brakujace:
                raise BrakZrodel(
                    "to nie jest paczka źródeł agenta - brakuje: "
                    + ", ".join(sorted(brakujace))
                )

            wpis = archiwum.extractfile(f"{KATALOG_W_ARCHIWUM}/cmdb_agent/__init__.py")
            tresc = wpis.read().decode("utf-8", errors="replace") if wpis else ""
    except tarfile.TarError as exc:
        raise BrakZrodel(f"nie mogę odczytać archiwum: {exc}") from exc
    except OSError as exc:
        raise BrakZrodel(f"nie mogę otworzyć archiwum: {exc}") from exc

    dopasowanie = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', tresc, re.MULTILINE)
    if dopasowanie is None:
        raise BrakZrodel("w paczce nie ma numeru wersji agenta")
    return dopasowanie.group(1)


def zarejestruj(db, metadane: dict, katalog_paczki: Path, katalog_wydan: Path):
    """Wpisuje zbudowaną paczkę do magazynu wydań, jeśli jeszcze jej tam nie ma.

    Dzięki temu paczka podlega tym samym regułom co plik dla Windows: można ją
    ustawić jako aktywna, przypisać jednej firmie wersje próbna, a agenty
    aktualizują się do wskazanej wersji, a nie do tej, która akurat leży
    na dysku serwera.

    Szukamy po WERSJI, nie po skrócie. Ograniczenie unikalności obejmuje
    wersje, system i architekturę, więc paczka przebudowana pod tym samym
    numerem ma inny skrót, ale nadal koliduje - wyszukiwanie po skrócie jej
    nie znajdowało i próba wstawienia kończyła się błędem przy starcie serwera.

    Funkcje wykonuje każdy proces roboczy przy starcie, więc sprawdzenie
    i wstawienie mogą się przepleść między procesami. Kolizje przechwytujemy
    zamiast jej zapobiegać: jest rzadka, a blokada na czas zapisu pliku
    byłaby kosztowniejsza niż ponowne odczytanie wiersza.
    """
    from sqlalchemy import select
    from sqlalchemy.exc import IntegrityError

    from ..models import AgentRelease

    wersja = metadane["version"]
    odcisk = metadane["sha256"]

    def znajdz():
        return db.execute(
            select(AgentRelease).where(
                AgentRelease.os_family == "linux",
                AgentRelease.arch == ARCH_ZRODLA,
                AgentRelease.version == wersja,
            )
        ).scalar_one_or_none()

    nazwa = f"linux-{ARCH_ZRODLA}-{odcisk}.tar.gz"
    katalog_wydan.mkdir(parents=True, exist_ok=True)
    docelowy = katalog_wydan / nazwa
    if not docelowy.exists():
        docelowy.write_bytes(sciezka_archiwum(katalog_paczki).read_bytes())

    istniejace = znajdz()
    if istniejace is not None:
        if istniejace.sha256 != odcisk:
            # Ta sama wersja, inna zawartość - paczkę przebudowano bez zmiany
            # numeru. Wydajemy to, co faktycznie leży na dysku, więc zapis
            # musi za tym nadążyć, inaczej agent dostałby skrót nie do pary.
            log.info("paczka źródeł %s zmieniona - aktualizuje wpis wydania", wersja)
            istniejace.storage_name = nazwa
            istniejace.sha256 = odcisk
            istniejace.size_bytes = metadane["size_bytes"]
            db.commit()
        return istniejace

    db.add(
        AgentRelease(
            version=wersja,
            os_family="linux",
            arch=ARCH_ZRODLA,
            filename=f"cmdb-agent-{wersja}.tar.gz",
            storage_name=nazwa,
            sha256=odcisk,
            size_bytes=metadane["size_bytes"],
            notes="paczka źródeł zbudowana na serwerze",
            created_by="system",
        )
    )
    try:
        db.commit()
    except IntegrityError:
        # Inny proces roboczy zdążył pierwszy - to nie jest błąd, tylko wyścig
        # o zapis tej samej wartości.
        db.rollback()
        log.debug("paczkę źródeł %s zarejestrował inny proces", wersja)
        return znajdz()

    log.info("zarejestrowano paczkę źródeł agenta %s jako wydanie", wersja)
    return znajdz()
