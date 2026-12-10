"""Kopie zapasowe całej instalacji: baza, pliki i opis archiwum.

Baza to nie wszystko. Instalacja to piec rzeczy, z których cztery nie leżą
w Postgresie: wgrane wersje agenta, załączniki zgłoszeń, załączniki bazy
wiedzy oraz ``.env`` z ``CMDB_SECRET_KEY``. Archiwum obejmuje trzy pierwsze,
ostatniej NIE - i to jest decyzja, a nie przeoczenie: kluczem odszyfrowuje się hasła skrzynki
zapisane w bazie, więc klucz w tym samym pliku co zrzut bazy zamieniłby kopie
zapasowa w komplet do odczytania wszystkiego. Klucz jedzie osobnym kanałem.

Kolejność w środku archiwum nie jest dowolna: NAJPIERW baza, POTEM pliki.
Plik wgrany pomiędzy jednym a drugim ma wtedy postać sieroty bez wiersza
w bazie - nikomu to nie przeszkadza. W odwrotnej kolejności mielibyśmy wiersz
bez pliku, czyli zepsuty link w wątku zgłoszenia.

Odtwarzanie nie dzieje się tutaj i nie dzieje się w działającej aplikacji:
``pg_restore --clean`` musi usunąć tabele, które trzymają otwarte własne
workery. Panel więc tylko UZBRAJA przywrócenie (``uzbroj``), a wykonuje je
``cmdb_server.wejscie`` przy starcie kontenera, zanim wstanie uvicorn.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tarfile
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.engine import make_url

from ..config import get_settings
from .. import wersja

log = logging.getLogger(__name__)

# Nazwa pliku z opisem archiwum. Leży w środku, obok zrzutu i plików.
MANIFEST = "manifest.json"
ZRZUT = "baza.dump"
KATALOGI = {"releases": "release_dir", "helpdesk": "helpdesk_dir", "wiedza": "wiedza_dir"}

# Znacznik "przy najbliższym starcie odtwórz to archiwum". Plik, a nie wiersz
# w bazie - baza za chwile zostanie zastąpiona i wiersz zniknąłby razem z nią.
ZNACZNIK = "do-odtworzenia.json"

# Ile czasu dajemy pg_dump/pg_restore. Kopia dużej bazy potrafi trwać, ale
# proces, który stoi godzinę, na pewno nie pracuje.
LIMIT_SEKUND = 1800


class BladKopii(RuntimeError):
    """Kopii nie udało się zrobić albo odtworzyć."""


@dataclass(frozen=True)
class Kopia:
    """Jedno archiwum na dysku."""

    nazwa: str
    sciezka: Path
    rozmiar: int
    utworzono: datetime
    rodzaj: str          # "dzienna" | "tygodniowa" | "reczna"
    opis: dict           # manifest, pusty gdy nie da się go odczytać

    @property
    def wersja_portalu(self) -> str:
        return self.opis.get("wersja", "nieznana")

    @property
    def instancja(self) -> str:
        return self.opis.get("instancja", "")


# --- połączenie z bazą ------------------------------------------------------

def _parametry_bazy() -> tuple[list[str], dict[str, str], str]:
    """Argumenty i środowisko dla pg_dump/pg_restore z CMDB_DATABASE_URL.

    Hasło idzie przez PGPASSWORD, a nie przez argument: lista argumentów
    procesu jest widoczna w ``ps`` dla każdego na maszynie.

    Adres czyta ten sam parser, którym łączy się aplikacja (SQLAlchemy),
    a nie ``urllib``. Hasło z ``openssl rand -base64`` potrafi zawierać ``/``,
    a ręczne - ``#`` albo ``?``; ``urlparse`` bierze je za początek ścieżki,
    fragmentu lub zapytania i gubi nazwę bazy, choć sama aplikacja łączy się
    bez problemu. Kopia musi rozumieć adres dokładnie tak jak połączenie.
    """
    try:
        adres = make_url(get_settings().database_url)
    except Exception as blad:  # noqa: BLE001 - kazdy blad parsera to zly adres
        raise BladKopii("CMDB_DATABASE_URL nie jest poprawnym adresem bazy") from blad
    baza = adres.database or ""
    if not baza:
        raise BladKopii("CMDB_DATABASE_URL nie wskazuje nazwy bazy")

    argumenty = ["--host", adres.host or "localhost",
                 "--port", str(adres.port or 5432)]
    if adres.username:
        argumenty += ["--username", adres.username]

    srodowisko = dict(os.environ)
    if adres.password:
        srodowisko["PGPASSWORD"] = str(adres.password)
    return argumenty, srodowisko, baza


def _uruchom(polecenie: list[str], srodowisko: dict[str, str], co: str) -> None:
    try:
        wynik = subprocess.run(
            polecenie, env=srodowisko, capture_output=True, text=True,
            timeout=LIMIT_SEKUND, check=False,
        )
    except FileNotFoundError as blad:
        # Najczęstsza przyczyna: obraz bez klienta PostgreSQL. Mówimy wprost,
        # czego brakuje, zamiast zostawiać "No such file or directory".
        raise BladKopii(f"brak programu {polecenie[0]} w obrazie serwera") from blad
    except subprocess.TimeoutExpired as blad:
        raise BladKopii(f"{co} trwało dłużej niż {LIMIT_SEKUND} s") from blad

    if wynik.returncode != 0:
        # Ostatnie linie błędu są najkonkretniejsze; całość idzie do dziennika.
        log.error("%s nie powiodło się: %s", co, wynik.stderr.strip())
        ogon = " | ".join(wynik.stderr.strip().splitlines()[-3:])
        raise BladKopii(f"{co} nie powiodło się: {ogon or 'bez komunikatu'}")


# --- katalog kopii ----------------------------------------------------------

def katalog() -> Path:
    sciezka = Path(get_settings().kopie_dir)
    sciezka.mkdir(parents=True, exist_ok=True)
    return sciezka


def _rodzaj_z_nazwy(nazwa: str) -> str:
    for rodzaj in ("dzienna", "tygodniowa", "reczna"):
        if f"-{rodzaj}." in nazwa:
            return rodzaj
    return "reczna"


def _czytaj_manifest(sciezka: Path) -> dict:
    """Manifest ze środka archiwum. Pusty słownik, gdy go tam nie ma.

    Idziemy po kolejnych plikach i kończymy na manifeście. ``extractfile``
    z nazwą najpierw wczytuje spis CAŁEGO archiwum, a gzip nie pozwala
    przeskoczyć - czyli rozpakowanie zrzutu bazy i wszystkich załączników
    tylko po to, żeby przeczytać kilkaset bajtów opisu.
    """
    try:
        with tarfile.open(sciezka, "r:gz") as paczka:
            for element in paczka:
                if element.name != MANIFEST:
                    continue
                plik = paczka.extractfile(element)
                return json.loads(plik.read().decode("utf-8")) if plik else {}
    except (OSError, tarfile.TarError, json.JSONDecodeError, KeyError):
        pass
    return {}


# Manifesty już przeczytanych archiwów. Archiwum na dysku się nie zmienia,
# a przegląd administratora pyta o listę kopii przy każdym wejściu - w starych
# archiwach manifest leży za zrzutem bazy, więc każde pytanie to rozpakowanie
# setek megabajtów. Klucz obejmuje rozmiar i czas zmiany, żeby podmieniony
# plik o tej samej nazwie nie dostał cudzego opisu.
_manifesty: dict[tuple[str, int, int], dict] = {}
_blokada_manifestow = threading.Lock()


def _opis_archiwum(sciezka: Path, stan: os.stat_result | None = None) -> dict:
    stan = stan or sciezka.stat()
    klucz = (str(sciezka), stan.st_size, stan.st_mtime_ns)
    with _blokada_manifestow:
        if klucz in _manifesty:
            return _manifesty[klucz]
    opis = _czytaj_manifest(sciezka)
    with _blokada_manifestow:
        # Wpisy po usuniętych albo nadpisanych plikach nie są już potrzebne.
        for stary in [k for k in _manifesty if k[0] == klucz[0]]:
            del _manifesty[stary]
        _manifesty[klucz] = opis
    return opis


def lista() -> list[Kopia]:
    """Kopie na dysku, od najnowszej."""
    zebrane: list[Kopia] = []
    for sciezka in katalog().glob("cmdb-*.tar.gz"):
        if not sciezka.is_file():
            continue
        stan = sciezka.stat()
        zebrane.append(Kopia(
            nazwa=sciezka.name,
            sciezka=sciezka,
            rozmiar=stan.st_size,
            utworzono=datetime.fromtimestamp(stan.st_mtime, tz=timezone.utc),
            rodzaj=_rodzaj_z_nazwy(sciezka.name),
            opis=_opis_archiwum(sciezka, stan),
        ))
    return sorted(zebrane, key=lambda k: k.utworzono, reverse=True)


def znajdz(nazwa: str) -> Kopia | None:
    """Kopia o tej nazwie. Nazwa jest tylko nazwa pliku - nigdy ścieżka.

    Pole z formularza nie może wyprowadzić poza katalog kopii, więc zamiast
    sklejać ścieżkę, szukamy po liście tego, co faktycznie tam leży.
    """
    czysta = Path(nazwa).name
    return next((k for k in lista() if k.nazwa == czysta), None)


def miejsce_na_dysku() -> tuple[int, int]:
    """(wolne bajty, rozmiar ostatniej kopii). Do decyzji, czy zaczynać."""
    wolne = shutil.disk_usage(katalog()).free
    kopie = lista()
    return wolne, (kopie[0].rozmiar if kopie else 0)


def usun(nazwa: str) -> Kopia | None:
    """Kasuje kopie o tej nazwie. None, gdy takiej nie ma.

    Uzbrojone przywrócenie nie cierpi: ``uzbroj`` kopiuje archiwum do
    osobnego pliku, więc skasowanie oryginału nie zabiera mu danych.
    """
    kopia = znajdz(nazwa)
    if kopia is None:
        return None
    try:
        kopia.sciezka.unlink()
    except OSError as blad:
        raise BladKopii(f"nie mogę usunąć pliku: {blad}") from blad
    log.info("kopia %s usunięta", kopia.nazwa)
    return kopia


# --- tworzenie --------------------------------------------------------------

def _nazwa_pliku(rodzaj: str, teraz: datetime) -> Path:
    """Wolna nazwa pliku dla kopii.

    Sama data nie wystarcza, niezależnie od rozdzielczości: dwie kopie mogą
    powstać w tej samej sekundzie (skrypt w pętli, dwa kliknięcia, mala baza),
    a wtedy druga po cichu nadpisywałaby pierwsza. Dlatego przy zajętej nazwie
    doklejamy licznik, zamiast ufać zegarowi.
    """
    podstawa = f"cmdb-{teraz.strftime('%Y%m%d-%H%M%S')}"
    cel = katalog() / f"{podstawa}-{rodzaj}.tar.gz"
    numer = 2
    while cel.exists():
        cel = katalog() / f"{podstawa}-{numer}-{rodzaj}.tar.gz"
        numer += 1
    return cel


def utworz(rodzaj: str = "reczna", autor: str = "system") -> Kopia:
    """Zrzut bazy plus pliki w jednym archiwum.

    Archiwum powstaje w pliku tymczasowym i dopiero gotowe jest przenoszone
    pod docelową nazwę. Przerwana kopia nie zostaje wtedy na liście jako
    kusząco wyglądający, niekompletny plik.
    """
    if rodzaj not in ("dzienna", "tygodniowa", "reczna"):
        raise BladKopii(f"nieznany rodzaj kopii: {rodzaj}")

    ustawienia = get_settings()
    wolne, ostatnia = miejsce_na_dysku()
    if ostatnia and wolne < 2 * ostatnia:
        raise BladKopii(
            f"za mało miejsca na dysku: wolne {wolne // 1024 // 1024} MB, "
            f"ostatnia kopia {ostatnia // 1024 // 1024} MB"
        )

    argumenty, srodowisko, baza = _parametry_bazy()
    teraz = datetime.now(timezone.utc)
    cel = _nazwa_pliku(rodzaj, teraz)

    with tempfile.TemporaryDirectory(dir=str(katalog())) as roboczy:
        praca = Path(roboczy)

        # 1. Baza. Format własny: skompresowany i pozwalający pg_restore
        #    wyjąć pojedynczą tabelę, gdyby kiedyś zaszła taka potrzeba.
        zrzut = praca / ZRZUT
        _uruchom(
            ["pg_dump", *argumenty, "--format=custom", "--file", str(zrzut), baza],
            srodowisko, "pg_dump",
        )

        # 2. Pliki - PO bazie, świadomie. Załącznik wgrany pomiędzy jednym
        #    a drugim krokiem zostanie sierota bez wiersza; w odwrotnej
        #    kolejności byłby wiersz bez pliku, czyli zepsuty link w wątku.
        obecne: dict[str, str] = {}
        for nazwa, pole in KATALOGI.items():
            zrodlo = Path(getattr(ustawienia, pole))
            if zrodlo.is_dir():
                shutil.copytree(zrodlo, praca / nazwa)
                obecne[nazwa] = str(zrodlo)

        manifest = {
            "format": 1,
            "utworzono": teraz.isoformat(),
            "rodzaj": rodzaj,
            "autor": autor,
            "wersja": wersja.opis(),
            "instancja": ustawienia.instancja or "produkcja",
            "baza": baza,
            "katalogi": obecne,
        }
        (praca / MANIFEST).write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )

        tymczasowy = cel.with_suffix(".tworzone")
        with tarfile.open(tymczasowy, "w:gz") as paczka:
            # Manifest na początku: lista kopii czyta go bez rozpakowywania
            # reszty archiwum.
            for element in sorted(praca.iterdir(), key=lambda e: (e.name != MANIFEST, e.name)):
                paczka.add(element, arcname=element.name)
        tymczasowy.replace(cel)

    log.info("kopia %s gotowa (%d B), zrobił %s", cel.name, cel.stat().st_size, autor)
    return znajdz(cel.name)  # type: ignore[return-value]


def rotuj() -> list[str]:
    """Kasuje nadmiarowe kopie. Zwraca nazwy usuniętych.

    Rotacja liczy się osobno dla dziennych i tygodniowych, a kopii ręcznych
    nie rusza wcale: skoro ktoś zrobił ją świadomie przed ryzykowną zmianą,
    to nocne zadanie nie ma prawa jej sprzątnąć.
    """
    ustawienia = get_settings()
    limity = {
        "dzienna": ustawienia.kopie_dziennych,
        "tygodniowa": ustawienia.kopie_tygodniowych,
    }
    usuniete: list[str] = []
    for rodzaj, limit in limity.items():
        pasujace = [k for k in lista() if k.rodzaj == rodzaj]
        for kopia in pasujace[limit:]:
            try:
                kopia.sciezka.unlink()
                usuniete.append(kopia.nazwa)
            except OSError as blad:
                log.warning("nie usunąłem kopii %s: %s", kopia.nazwa, blad)
    if usuniete:
        log.info("rotacja usunęła %d kopii: %s", len(usuniete), ", ".join(usuniete))
    return usuniete


def kopia_nocna(autor: str = "cron") -> Kopia:
    """Zadanie z crona: w niedziele tygodniowa, w pozostałe dni dzienna."""
    teraz = datetime.now(timezone.utc)
    kopia = utworz("tygodniowa" if teraz.weekday() == 6 else "dzienna", autor=autor)
    rotuj()
    return kopia


# --- odtwarzanie ------------------------------------------------------------

def sprawdz_archiwum(sciezka: Path) -> dict:
    """Manifest archiwum albo błąd z powodem.

    To nie jest zabezpieczenie przed złym zamiarem - kto może przywracać,
    ten i tak wykonuje SQL jako właściciel bazy. To zabezpieczenie przed
    pomyłką: plikiem sprzed roku, archiwum z innej instalacji, uciętym
    transferem.
    """
    if not sciezka.is_file():
        raise BladKopii("nie ma takiego pliku")
    opis = _opis_archiwum(sciezka)
    if not opis:
        raise BladKopii("to nie wygląda na kopię CMDB - brak manifestu w archiwum")
    if opis.get("format") != 1:
        raise BladKopii(f"nieobsługiwany format kopii: {opis.get('format')}")

    try:
        with tarfile.open(sciezka, "r:gz") as paczka:
            nazwy = paczka.getnames()
    except (OSError, tarfile.TarError) as blad:
        raise BladKopii(f"archiwum jest uszkodzone: {blad}") from blad
    if ZRZUT not in nazwy:
        raise BladKopii("w archiwum nie ma zrzutu bazy")
    return opis


def uzbroj(sciezka: Path, autor: str) -> dict:
    """Odkłada archiwum do odtworzenia przy najbliższym starcie.

    Panel nie odtwarza bazy sam: uvicorn chodzi w kilku workerach, każdy
    trzyma połączenia, a w tle kręcą się pętla IMAP, harmonogram i import
    wydań. pg_restore --clean musiałby usunąć tabele, które te sesje trzymają
    otwarte. Dlatego panel zapisuje znacznik, a odtwarza wejście kontenera -
    tam żadnego połączenia aplikacji jeszcze nie ma.
    """
    opis = sprawdz_archiwum(sciezka)
    docelowy = katalog() / "do-odtworzenia.tar.gz"
    if sciezka.resolve() != docelowy.resolve():
        shutil.copy2(sciezka, docelowy)

    znacznik = {
        "plik": docelowy.name,
        "zrodlo": sciezka.name,
        "uzbroil": autor,
        "uzbrojono": datetime.now(timezone.utc).isoformat(),
        "manifest": opis,
    }
    (katalog() / ZNACZNIK).write_text(
        json.dumps(znacznik, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    # Wpis także do dziennika kontenera: audyt w bazie za chwile zostanie
    # zastąpiony odtwarzaną zawartością i ślad po tej decyzji by zniknął.
    log.warning(
        "PRZYWRACANIE UZBROJONE przez %s z archiwum %s (kopia z %s, wersja %s)",
        autor, sciezka.name, opis.get("utworzono"), opis.get("wersja"),
    )
    return znacznik


def uzbrojone() -> dict | None:
    """Znacznik czekający na restart albo None."""
    plik = katalog() / ZNACZNIK
    if not plik.is_file():
        return None
    try:
        return json.loads(plik.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def rozbroj() -> bool:
    """Odwołanie uzbrojonego przywrócenia. True, gdy było co odwoływać."""
    plik = katalog() / ZNACZNIK
    if not plik.is_file():
        return False
    plik.unlink()
    log.warning("przywracanie odwołane przed restartem")
    return True


def odtworz(sciezka: Path, *, do_bazy: str | None = None) -> dict:
    """Odtwarza archiwum. Wołane przy starcie kontenera albo do sprawdzenia.

    ``do_bazy`` wskazuje bazę pomocnicza - wtedy niczego nie ruszamy
    w działającej instalacji i służy to wyłącznie sprawdzeniu, czy kopia
    w ogóle daje się odtworzyć. Bez tego argumentu odtwarzamy w miejsce
    i wolno to robić TYLKO wtedy, gdy aplikacja jeszcze nie wstała.
    """
    opis = sprawdz_archiwum(sciezka)
    argumenty, srodowisko, baza = _parametry_bazy()
    cel = do_bazy or baza

    with tempfile.TemporaryDirectory() as roboczy:
        praca = Path(roboczy)
        with tarfile.open(sciezka, "r:gz") as paczka:
            # filter="data" odrzuca dowiązania i ścieżki wychodzące poza
            # katalog - archiwum mogło przyjść z zewnątrz.
            paczka.extractall(praca, filter="data")

        _uruchom(
            ["pg_restore", *argumenty, "--dbname", cel,
             "--clean", "--if-exists", "--no-owner", "--no-privileges",
             str(praca / ZRZUT)],
            srodowisko, "pg_restore",
        )

        if do_bazy is None:
            # Pliki odtwarzamy tylko przy przywracaniu w miejsce. Sprawdzenie
            # kopii dotyczy bazy i nie ma prawa podmienić załączników.
            ustawienia = get_settings()
            for nazwa, pole in KATALOGI.items():
                zrodlo = praca / nazwa
                if not zrodlo.is_dir():
                    continue
                docelowy = Path(getattr(ustawienia, pole))
                docelowy.mkdir(parents=True, exist_ok=True)
                for element in zrodlo.rglob("*"):
                    wzgledna = element.relative_to(zrodlo)
                    if element.is_dir():
                        (docelowy / wzgledna).mkdir(parents=True, exist_ok=True)
                    else:
                        shutil.copy2(element, docelowy / wzgledna)

    log.info("odtworzono kopie %s do bazy %s", sciezka.name, cel)
    return opis
