"""Zestawianie inwentarza z danymi o podatnościach (CVE).

Trzy zasady, które kształtują cały moduł.

**Tylko dane dystrybucji.** Debian, Ubuntu i RHEL latają wstecznie, nie
zmieniając numeru wersji: pakiet "22.08.8-6+deb12u1" zawiera poprawkę,
o której numer upstream 22.08.8 nic nie mówi. Porównywanie wersji z bazą NVD
dałoby lawinę fałszywych alarmów, bo NVD opisuje wersje upstream. Wiarygodna
odpowiedź na pytanie "czy TA wersja jest podatna" ma wyłącznie dystrybucja,
która te poprawkę wydala.

**Dopasowanie po pakiecie źródłowym.** Dystrybucje indeksują podatności po
pakiecie źródłowym ("openssl"), a zainstalowane są pakiety binarne
("libssl3"). Agent podaje jedno i drugie, więc dopasowujemy po źródłowym,
a pokazujemy binarny - ten, który administrator faktycznie widzi.

**Brak wiedzy to nie jest brak podatności.** Nieznana dystrybucja, nieudane
pobranie kanału albo dane sprzed miesięcy kończą się stanem "nieznany",
a nie liczba zero. W narzędziu do oceny bezpieczeństwa zero, które znaczy
"nie sprawdziliśmy", jest gorsze niż brak jakiejkolwiek informacji.

Czego to NIE jest: skanowania podatności. Raport mówi "zainstalowana wersja
jest starsza niż ta z poprawką na CVE-X". Nie sprawdza konfiguracji, nie
bada usług sieciowych i nie wie, czy podatny pakiet jest w ogóle używany.
"""
from __future__ import annotations

import bz2
import gzip
import io
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import CveEntry, CveFeed, as_utc, utcnow
from . import cve_windows, repo_meta, wersje_pakietow

log = logging.getLogger(__name__)

STATUS_OK = "ok"
STATUS_NIEZNANY = "nieznany"

ADRES_DEBIAN = "https://security-tracker.debian.org/tracker/data/json"
ADRES_UBUNTU = "https://usn.ubuntu.com/usn-db/database.json.bz2"
# OVAL v2 Red Hata - jeden plik na główne wydanie RHEL. Wariant bez
# "including-unpatched", czyli wyłącznie wydane poprawki (RHSA).
ADRES_RHEL = "https://security.access.redhat.com/data/oval/v2/RHEL{wydanie}/rhel-{wydanie}.oval.xml.bz2"

NAGLOWKI = {"User-Agent": "CMDB/0.5 (inwentaryzacja)"}
LIMIT_POBIERANIA = 256 * 1024 * 1024
CZAS_POBIERANIA = 180

# Po ilu godzinach kanał uznajemy za przestarzały. Dystrybucje wydaja poprawki
# codziennie, więc tydzień to już istotna luka w wiedzy.
PRZESTARZALY_PO_GODZINACH = 168

# Wagi z Debiana. "unimportant" oznacza problem bez znaczenia praktycznego -
# pokazywanie go razem z resztą zaszumią listę tak, że przestanie być czytana.
POMIJANE_WAGI = {"unimportant", "end-of-life"}


class BladKanalu(RuntimeError):
    """Nie udało się pobrać albo odczytać kanału danych."""


def _pobierz(adres: str, naglowki: dict | None = None) -> bytes:
    dane, _ = _pobierz_kanal(adres, None)
    assert dane is not None             # bez walidatora nie ma odpowiedzi 304
    return dane


# Wersja odczytu kanałów po naszej stronie. Podbicie jej sprawia, że każdy
# kanał zostanie przy najbliższym odświeżeniu pobrany i przeczytany od nowa,
# nawet jeśli plik u dostawcy się nie zmienił - np. gdy odczyt zaczyna
# zapisywać coś, czego wcześniej nie zapisywał (poprawki linii RHEL).
WERSJA_ODCZYTU = "v2"


def _pobierz_kanal(adres: str, walidator: str | None) -> tuple[bytes | None, str | None]:
    """Pobiera plik, o ile zmienił się od ostatniego razu.

    Zwraca (dane, nowy walidator), a (None, walidator) gdy serwer odpowie
    304 - plik jest ten sam, więc nie ma czego pobierać ani przeliczać.
    Red Hat i Ubuntu podają ETag i Last-Modified, więc niezmieniony kanał
    kosztuje jedno krótkie zapytanie zamiast pobrania i przepisania
    setek tysięcy wpisów.
    """
    naglowki = dict(NAGLOWKI)
    wersja, _, reszta = (walidator or "").partition("|")
    if wersja == WERSJA_ODCZYTU:
        etag, _, zmieniony = reszta.partition("|")
        if etag:
            naglowki["If-None-Match"] = etag
        if zmieniony:
            naglowki["If-Modified-Since"] = zmieniony
    try:
        zadanie = urllib.request.Request(adres, headers=naglowki)
        with urllib.request.urlopen(zadanie, timeout=CZAS_POBIERANIA) as odpowiedz:
            dane = odpowiedz.read(LIMIT_POBIERANIA + 1)
            etag = odpowiedz.headers.get("ETag") or ""
            zmieniony = odpowiedz.headers.get("Last-Modified") or ""
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return None, walidator
        raise BladKanalu(f"nie udało się pobrać {adres}: {exc}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise BladKanalu(f"nie udało się pobrać {adres}: {exc}") from exc
    if len(dane) > LIMIT_POBIERANIA:
        raise BladKanalu(f"kanał {adres} przekracza dozwolony rozmiar")
    nowy = f"{WERSJA_ODCZYTU}|{etag}|{zmieniony}" if (etag or zmieniony) else None
    return dane, nowy


def _walidator_wspolny(db: Session, source: str, wydania: set[str]) -> str | None:
    """Walidator pliku wspólnego dla kilku wydań (Debian, Ubuntu).

    Używamy go tylko wtedy, gdy każde z wydań ma ten sam i ostatnio udane
    pobranie. Nowe wydanie we flocie albo nieudana próba - pobieramy całość.
    """
    stany = {k.release: k for k in db.execute(
        select(CveFeed).where(CveFeed.source == source, CveFeed.release.in_(wydania))).scalars()}
    walidatory = {(stany[w].walidator if w in stany and stany[w].status == STATUS_OK else None)
                  for w in wydania}
    return walidatory.pop() if len(walidatory) == 1 else None


# --- odczyt kanałów ---------------------------------------------------------

def wpisy_debian(surowe: bytes, wydania: set[str]) -> list[dict]:
    """Wpisy z Debian Security Tracker dla wskazanych wydań."""
    try:
        dane = json.loads(surowe)
    except ValueError as exc:
        raise BladKanalu(f"kanał Debiana nie jest poprawnym JSON-em: {exc}") from exc

    wpisy = []
    for pakiet, podatnosci in dane.items():
        for cve, opis in podatnosci.items():
            if not cve.startswith("CVE-"):
                continue
            for wydanie, szczegoly in (opis.get("releases") or {}).items():
                if wydanie not in wydania:
                    continue
                status = szczegoly.get("status")
                # Pole bywa nieobecne. "".split() daje pustą listę, więc
                # sięgnięcie po pierwszy element wywracało cały odczyt kanału.
                czlony = (szczegoly.get("urgency") or "").split()
                waga = czlony[0].lower() if czlony else ""
                if waga in POMIJANE_WAGI:
                    continue
                # "undetermined" znaczy, że sam Debian nie wie - nie zamieniamy
                # tego na twierdzenie w żadną stronę.
                if status == "resolved":
                    naprawiona = szczegoly.get("fixed_version")
                    # "0" to umowny zapis "to wydanie nigdy nie było podatne".
                    if not naprawiona or naprawiona == "0":
                        continue
                elif status == "open":
                    naprawiona = None
                else:
                    continue
                powod = szczegoly.get("nodsa") if status == "open" else None
                wpisy.append(
                    {
                        "package": pakiet,
                        "cve": cve,
                        "release": wydanie,
                        "fixed_version": naprawiona,
                        "status": status,
                        "severity": szczegoly.get("urgency"),
                        "no_fix_reason": (powod or None) and str(powod)[:255],
                        "description": (opis.get("description") or "")[:1000] or None,
                    }
                )
    return wpisy


def wpisy_ubuntu(surowe: bytes, wydania: set[str]) -> list[dict]:
    """Wpisy z bazy biuletynów Ubuntu (USN).

    Bierzemy sekcje "sources", a nie "allbinaries". Pakiety binarne z jednego
    źródła mają wersje w różnych schematach - z źródła "e2fsprogs" powstaje
    binarny "comerr-dev" w wersji "2.1-1.46.5-...". Porównywanie ich ze sobą
    dawało poprawkę rzekomo nowsza niż zainstalowana wersja, czyli fałszywy
    alarm na pakiecie, który był aktualny. Wersja źródłowa jest jedna i to
    z nią porównuje się dane Debiana, więc obie dystrybucje traktujemy
    tak samo.

    Ta sama poprawka bywa w kilku biuletynach - zostawiamy NAJNOWSZĄ wersję
    naprawiona, bo starsza nie zamknęłaby luki.
    """
    try:
        dane = json.loads(bz2.decompress(surowe))
    except (ValueError, OSError) as exc:
        raise BladKanalu(f"nie mogę odczytać kanału Ubuntu: {exc}") from exc

    najlepsze: dict[tuple[str, str, str], dict] = {}
    for biuletyn in dane.values():
        cves = [c for c in (biuletyn.get("cves") or []) if str(c).startswith("CVE-")]
        if not cves:
            continue
        for wydanie, szczegoly in (biuletyn.get("releases") or {}).items():
            if wydanie not in wydania:
                continue
            for pakiet, opis in (szczegoly.get("sources") or {}).items():
                wersja = opis.get("version")
                if not pakiet or not wersja:
                    continue
                for cve in cves:
                    klucz = (pakiet, cve, wydanie)
                    obecne = najlepsze.get(klucz)
                    if obecne is None or wersje_pakietow.starsza_niz(
                        obecne["fixed_version"], wersja
                    ):
                        najlepsze[klucz] = {
                            "package": pakiet,
                            "cve": cve,
                            "release": wydanie,
                            "fixed_version": wersja,
                            "status": "resolved",
                            "severity": None,
                            "no_fix_reason": None,
                            "description": (opis.get("description") or "")[:1000] or None,
                        }
    return list(najlepsze.values())


# Kryterium OVAL Red Hata: "openssl-libs is earlier than 1:3.0.7-27.el9".
_WCZESNIEJSZY_NIZ = re.compile(r"^(?P<pakiet>\S+) is earlier than (?P<wersja>\S+)$")


def _nazwa(element: ET.Element) -> str:
    """Nazwa znacznika bez przestrzeni nazw XML."""
    return element.tag.rsplit("}", 1)[-1]


def wpisy_rhel(surowe: bytes, wydanie: str) -> list[dict]:
    """Wpisy z OVAL v2 Red Hata dla jednego wydania RHEL.

    Trzy różnice wobec Debiana i Ubuntu, wszystkie wynikają z danych:

    * Red Hat opisuje pakiety BINARNE ("openssl-libs"), nie źródłowe - i po
      binarnych dopasowujemy.
    * Wersja naprawiona ma epokę ("1:3.0.7-27.el9") i porównuje się ją
      regułami RPM, nie dpkg.
    * Plik bez "including-unpatched" zawiera wyłącznie wydane poprawki, więc
      kategorii "bez poprawki" dla RHEL nie ma - to nie znaczy, że takich luk
      nie ma, tylko że tego kanału o nie nie pytamy.

    Czytamy go strumieniowo: rozpakowany OVAL RHEL 8 ma kilkaset megabajtów,
    a potrzebujemy wyłącznie komentarzy kryteriów z sekcji definicji.
    """
    try:
        strumien = bz2.open(io.BytesIO(surowe))
        najlepsze: dict[tuple[str, str], dict] = {}
        glebokosc = 0
        for zdarzenie, element in ET.iterparse(strumien, events=("start", "end")):
            if zdarzenie == "start":
                glebokosc += 1
                continue
            glebokosc -= 1
            if _nazwa(element) == "definition":
                _definicja_rhel(element, wydanie, najlepsze)
                element.clear()
            elif glebokosc == 2:
                # Testy, obiekty i stany nie są nam potrzebne - zwalniamy je
                # od razu, inaczej cały dokument zostałby w pamięci.
                element.clear()
    except (ET.ParseError, OSError, EOFError, ValueError) as exc:
        raise BladKanalu(f"nie mogę odczytać kanału RHEL {wydanie}: {exc}") from exc
    return list(najlepsze.values())


# Kryterium strumienia modułu: "Module php:8.3 is enabled".
_MODUL = re.compile(r"^Module (?P<modul>\S+:\S+) is enabled$")


def _kryteria_rhel(kryteria: ET.Element, modul: str | None,
                    wynik: list[tuple[str, str, str | None]]) -> None:
    """Zbiera (pakiet, wersja, strumień modułu) z drzewa kryteriów.

    Warunek "Module php:8.3 is enabled" stoi obok kryteriów pakietów w tej
    samej grupie - dotyczy tej grupy i wszystkiego, co w niej zagnieżdżone.
    """
    for dziecko in kryteria:
        if _nazwa(dziecko) == "criterion":
            trafienie = _MODUL.match((dziecko.get("comment") or "").strip())
            if trafienie:
                modul = trafienie.group("modul")
    for dziecko in kryteria:
        nazwa = _nazwa(dziecko)
        if nazwa == "criterion":
            trafienie = _WCZESNIEJSZY_NIZ.match((dziecko.get("comment") or "").strip())
            if trafienie:
                wynik.append((trafienie.group("pakiet"), trafienie.group("wersja"), modul))
        elif nazwa == "criteria":
            _kryteria_rhel(dziecko, modul, wynik)


def _cvss_rhel(atrybut: str | None) -> tuple[float | None, str | None]:
    """Atrybut cvss3 z OVAL: "7.5/CVSS:3.1/AV:N/AC:L/...". """
    if not atrybut:
        return None, None
    ocena, _, wektor = atrybut.partition("/")
    try:
        return float(ocena), (wektor or None)
    except ValueError:
        return None, None


def _definicja_rhel(definicja: ET.Element, wydanie: str,
                    najlepsze: dict[tuple[str, str], dict]) -> None:
    if definicja.get("class") != "patch":
        return
    tytul = ""
    waga_biuletynu = None
    cves: dict[str, dict] = {}
    kryteria: list[tuple[str, str, str | None]] = []
    for element in definicja:
        if _nazwa(element) == "criteria":
            _kryteria_rhel(element, None, kryteria)
    for element in definicja.iter():
        nazwa = _nazwa(element)
        if nazwa == "title" and not tytul:
            tytul = (element.text or "").strip()
        elif nazwa == "severity":
            waga_biuletynu = (element.text or "").strip() or None
        elif nazwa == "cve":
            numer = (element.text or "").strip()
            if numer.startswith("CVE-"):
                ocena, wektor = _cvss_rhel(element.get("cvss3"))
                cves[numer] = {"waga": (element.get("impact") or "").strip() or None,
                               "ocena": ocena, "wektor": wektor,
                               "cwe": ",".join(f"CWE-{n}" for n in dict.fromkeys(
                                    _NUMER_CWE.findall(element.get("cwe") or ""))) or None}
        elif nazwa == "reference" and element.get("source") == "CVE":
            numer = (element.get("ref_id") or "").strip()
            if numer.startswith("CVE-"):
                cves.setdefault(numer, {"waga": None, "ocena": None, "wektor": None, "cwe": None})
    if not cves or not kryteria:
        return

    for pakiet, wersja, modul in kryteria:
        # Poprawka z modułu dotyczy jednego strumienia - klucz niesie strumień,
        # żeby php:8.2 i php:8.3 były osobnymi wpisami, a nie nadpisywały się.
        klucz_pakietu = f"{pakiet}@{modul}" if modul else pakiet
        for cve, dane in cves.items():
            klucz = (klucz_pakietu, cve)
            nowy = {
                "package": klucz_pakietu,
                "cve": cve,
                "release": wydanie,
                "fixed_version": wersja,
                "status": "resolved",
                "severity": (dane["waga"] or waga_biuletynu or "").capitalize() or None,
                "no_fix_reason": None,
                "description": tytul[:1000] or None,
                "cvss_score": dane["ocena"],
                "cvss_vector": dane["wektor"],
                "cwe": dane["cwe"],
            }
            obecny = najlepsze.get(klucz)
            if obecny is None or _lepsza_poprawka_rhel(nowy["fixed_version"], obecny["fixed_version"]):
                najlepsze[klucz] = nowy
            _zapamietaj_linie(klucz_pakietu, cve, wersja, wydanie, najlepsze)


# Linia wydania pomniejszego w wersji pakietu: "5.14.0-611.55.1.el9_7" -> 7.
_LINIA_RHEL = re.compile(r"\.el(\d+)_(\d+)")
# Wpis poprawki dla jednej linii ma klucz "kernel-core~el9_7". Tylda nie
# występuje w nazwach pakietów RPM, a "@" jest już zajęte przez moduły.
_SEP_LINII = "~"


def _linia_rhel(wersja: str | None) -> int | None:
    trafienie = _LINIA_RHEL.search(wersja or "")
    return int(trafienie.group(2)) if trafienie else None


def _zapamietaj_linie(klucz_pakietu: str, cve: str, wersja: str, wydanie: str,
                      najlepsze: dict[tuple[str, str], dict]) -> None:
    """Poprawka w obrębie jednej linii (9.6, 9.7...) obok najnowszej ogólnie.

    Red Hat wymienia ten sam CVE w biuletynie każdej linii, która go naprawia:
    jądro 9.7 dostaje poprawkę jako 611.x.el9_7, a 9.8 - jako 687.x.el9_8.
    Sama najnowsza wersja oznaczałaby każdą maszynę na 9.7 jako podatna, choć
    jej repozytorium ma już swoją poprawkę, a nowszego jądra nie ma wcale -
    stąd setki luk przy pustej liście aktualizacji. Wpis linii niesie tylko
    wersje; opis i oceny zostają przy wpisie głównym.
    """
    if _z_modulu(wersja):
        return
    linia = _linia_rhel(wersja)
    if linia is None:
        return
    klucz = (f"{klucz_pakietu}{_SEP_LINII}el{wydanie}_{linia}", cve)
    obecny = najlepsze.get(klucz)
    if obecny is None or wersje_pakietow.porownaj_rpm(obecny["fixed_version"], wersja) < 0:
        najlepsze[klucz] = {
            "package": klucz[0], "cve": cve, "release": wydanie, "fixed_version": wersja,
            "status": "resolved", "severity": None, "no_fix_reason": None,
            "description": None, "cvss_score": None, "cvss_vector": None, "cwe": None,
        }


def _poprawka_dla_linii(najnowsza: str | None, linie: dict[int, str],
                        linia_maszyny: int | None) -> str | None:
    """Którą wersję z poprawką porównać z pakietem maszyny z danej linii.

    Własna linia, gdy ma poprawkę. Inaczej najbliższa starsza: lukę
    naprawiona w 9.6 ma już 9.7 z wydania, a gdyby poprawka 9.6 wyszła po
    wydaniu 9.7, Red Hat wydałby ją też dla 9.7 - i byłaby to linia własna.
    Dopiero gdy poprawki nie ma w żadnej linii do własnej włącznie, obowiązuje
    najnowsza - luka jest prawdziwa i zamyka ją przejście na nowsze wydanie.
    """
    if linia_maszyny is None or not linie:
        return najnowsza
    if linia_maszyny in linie:
        return linie[linia_maszyny]
    starsze = [linia for linia in linie if linia < linia_maszyny]
    return linie[max(starsze)] if starsze else najnowsza


def _lepsza_poprawka_rhel(nowa: str, obecna: str) -> bool:
    """Która z dwóch poprawek tego samego pakietu zostawić.

    Wersje z modułów ("...module+el9.2.0+...") dotyczą konkretnego strumienia
    (nodejs:18, postgresql:15) i obowiązują tylko przy nim, więc wpis spoza
    modułu ma pierwszeństwo. W obrębie jednego rodzaju zostaje najnowsza
    poprawka, bo starsza nie zamknęłaby luki.
    """
    modul_nowa, modul_obecna = _z_modulu(nowa), _z_modulu(obecna)
    if modul_nowa != modul_obecna:
        return not modul_nowa
    return wersje_pakietow.porownaj_rpm(obecna, nowa) < 0


def _z_modulu(wersja: str | None) -> bool:
    return ".module" in (wersja or "")


# --- zapis do bazy ----------------------------------------------------------

def zapisz_kanal(db: Session, source: str, release: str, wpisy: list[dict],
                 walidator: str | None = None) -> int:
    """Podmienia wpisy kanału dla wydania. Zwraca liczbę zapisanych."""
    db.execute(
        delete(CveEntry).where(CveEntry.source == source, CveEntry.release == release)
    )
    # Duplikaty w kanale zdarzają się - klucz (pakiet, cve) musi być jeden.
    unikalne: dict[tuple[str, str], dict] = {}
    for w in wpisy:
        unikalne[(w["package"], w["cve"])] = w

    db.bulk_save_objects(
        [
            CveEntry(
                source=source,
                release=release,
                package=w["package"],
                cve=w["cve"],
                fixed_version=w["fixed_version"],
                status=w["status"],
                severity=w["severity"],
                no_fix_reason=w.get("no_fix_reason"),
                description=w["description"],
                cvss_score=w.get("cvss_score"),
                cvss_vector=w.get("cvss_vector"),
                cwe=w.get("cwe"),
            )
            for w in unikalne.values()
        ]
    )
    _zapisz_stan(db, source, release, STATUS_OK, None, len(unikalne), walidator)
    db.commit()
    log.info("kanał %s/%s: zapisano %d wpisów", source, release, len(unikalne))
    return len(unikalne)


def _zapisz_stan(db: Session, source: str, release: str, status: str,
                 detail: str | None, entries: int | None = None,
                 walidator: str | None = None) -> None:
    stan = db.execute(
        select(CveFeed).where(CveFeed.source == source, CveFeed.release == release)
    ).scalar_one_or_none()
    if stan is None:
        stan = CveFeed(source=source, release=release)
        db.add(stan)
    stan.status = status
    stan.detail = detail
    if status == STATUS_OK:
        stan.fetched_at = utcnow()
        if entries is not None:
            stan.entries = entries
        stan.walidator = walidator


def _bez_zmian(db: Session, source: str, wydania: set[str], walidator: str | None) -> None:
    """Plik u dostawcy się nie zmienił: wpisy zostają, data sprawdzenia rośnie."""
    for wydanie in wydania:
        _zapisz_stan(db, source, wydanie, STATUS_OK, None, walidator=walidator)
    db.commit()


def odswiez(db: Session, wydania: dict[str, set[str]]) -> dict:
    """Pobiera kanały dla wskazanych wydań. Błąd jednego nie psuje pozostałych.

    Debian i Ubuntu publikują jeden plik na wszystkie wydania, Red Hat - osobny
    plik na każde główne wydanie RHEL.
    """
    podsumowanie: dict[str, str] = {}

    for source, adres, czytnik in (
        ("debian", ADRES_DEBIAN, wpisy_debian),
        ("ubuntu", ADRES_UBUNTU, wpisy_ubuntu),
    ):
        wybrane = wydania.get(source) or set()
        if not wybrane:
            continue
        try:
            surowe, walidator = _pobierz_kanal(adres, _walidator_wspolny(db, source, wybrane))
            if surowe is None:
                _bez_zmian(db, source, wybrane, walidator)
                podsumowanie[source] = "bez zmian"
                continue
            wszystkie = czytnik(surowe, wybrane)
        except BladKanalu as exc:
            log.warning("kanał %s: %s", source, exc)
            for wydanie in wybrane:
                _zapisz_stan(db, source, wydanie, "blad", str(exc)[:500])
            db.commit()
            podsumowanie[source] = f"błąd: {exc}"
            continue

        for wydanie in wybrane:
            zapisz_kanal(db, source, wydanie,
                         [w for w in wszystkie if w["release"] == wydanie], walidator)
        podsumowanie[source] = f"{len(wszystkie)} wpisów"

    for wydanie in sorted(wydania.get("rhel") or set()):
        klucz = f"rhel/{wydanie}"
        try:
            surowe, walidator = _pobierz_kanal(ADRES_RHEL.format(wydanie=wydanie),
                                               _walidator_wspolny(db, "rhel", {wydanie}))
            if surowe is None:
                _bez_zmian(db, "rhel", {wydanie}, walidator)
                podsumowanie[klucz] = "bez zmian"
                continue
            wpisy = wpisy_rhel(surowe, wydanie)
        except BladKanalu as exc:
            log.warning("kanał %s: %s", klucz, exc)
            _zapisz_stan(db, "rhel", wydanie, "blad", str(exc)[:500])
            db.commit()
            podsumowanie[klucz] = f"błąd: {exc}"
            continue
        zapisz_kanal(db, "rhel", wydanie, wpisy, walidator)
        podsumowanie[klucz] = f"{len(wpisy)} wpisów"

    # Windows: jeden zestaw biuletynów MSRC na wszystkie wydania.
    if wydania.get(cve_windows.ZRODLO):
        podsumowanie[cve_windows.ZRODLO] = cve_windows.odswiez(
            db, _pobierz, wydania[cve_windows.ZRODLO])

    return podsumowanie


def kanaly_do_odswiezenia(db: Session, co_ile_godzin: float) -> dict[str, set[str]]:
    """Wydania we flocie, których dane są starsze niż podany odstęp.

    Obejmuje też wydania, dla których nic jeszcze nie pobrano, i te, których
    ostatnie pobranie się nie udało - fetched_at wskazuje wtedy ostatni
    sukces, więc próba powtarza się przy kolejnym obiegu.
    """
    granica = utcnow() - timedelta(hours=co_ile_godzin)
    stany = {
        (k.source, k.release): as_utc(k.fetched_at)
        for k in db.execute(select(CveFeed)).scalars()
    }
    wynik: dict[str, set[str]] = {}
    for source, wydania in wydania_we_flocie(db).items():
        for wydanie in wydania:
            pobrano = stany.get((source, wydanie))
            if pobrano is None or pobrano < granica:
                wynik.setdefault(source, set()).add(wydanie)
    return wynik


# --- dopasowanie ------------------------------------------------------------

# Wersja Ubuntu jednoznacznie wyznacza nazwę kodowa - to stała tabela, a nie
# domysł. Służy maszynom z agentem starszym niż 0.5.4, który nie przysyłał
# jeszcze VERSION_CODENAME.
UBUNTU_NAZWY = {
    "18.04": "bionic", "20.04": "focal", "22.04": "jammy",
    "24.04": "noble", "24.10": "oracular", "25.04": "plucky",
}

# Debian podaje nazwę kodowa wprost w nazwie systemu: "Debian GNU/Linux 12
# (bookworm)". Odczytanie jej z nawiasu to odczyt, nie zgadywanie.
_NAWIAS = re.compile(r"\(([a-z]+)\)")
_WERSJA_UBUNTU = re.compile(r"(\d+\.\d+)")
_GLOWNA_WERSJA = re.compile(r"^(\d+)")

# Systemy, które dopasowujemy do danych Red Hata. Rocky, Alma i CentOS
# przebudowują pakiety RHEL z tych samych źródeł i z tymi samymi numerami
# wersji, więc poprawka "3.0.7-27.el9_4" oznacza u nich to samo. Świadomie
# NIE ma tu Oracle Linux ani Fedory: pierwszy wydaje własne poprawki z innymi
# numerami, druga to zupełnie inne wydania.
RODZINA_RHEL = {"rhel", "centos", "rocky", "almalinux"}


def wydanie_maszyny(payload: dict) -> tuple[str, str] | None:
    """Zwraca (źródło, wydanie) dla maszyny albo None, gdy nie rozpoznajemy.

    Pierwszeństwo ma to, co poda agent - czyta ID i VERSION_CODENAME wprost
    z /etc/os-release, więc nie ma tam miejsca na pomyłkę. Dla starszych
    agentów schodzimy do nazwy wyświetlanej, ale wyłącznie tam, gdzie da się
    ją odczytać jednoznacznie. Zła nazwa kodowa oznaczałaby porównanie
    z danymi innego wydania, czyli wyniki gorsze niż żadne.
    """
    system = payload.get("os") or {}
    identyfikator = (system.get("distro_id") or "").strip().lower()
    nazwa_kodowa = (system.get("codename") or "").strip().lower()
    if identyfikator in {"debian", "ubuntu"} and nazwa_kodowa:
        return identyfikator, nazwa_kodowa

    nazwa = (system.get("name") or "").strip()
    niska = nazwa.lower()
    # RHEL nie ma nazw kodowych - wydanie to główny numer wersji ("9.4" -> "9"),
    # bo Red Hat publikuje jeden kanał na całe wydanie główne.
    if identyfikator in RODZINA_RHEL or "red hat enterprise linux" in niska:
        dopasowanie = _GLOWNA_WERSJA.match((system.get("version") or "").strip())
        if dopasowanie:
            return "rhel", dopasowanie.group(1)
        return None

    if "debian" in niska:
        dopasowanie = _NAWIAS.search(niska)
        if dopasowanie:
            return "debian", dopasowanie.group(1)
    elif "ubuntu" in niska:
        dopasowanie = _WERSJA_UBUNTU.search(system.get("version") or nazwa)
        if dopasowanie:
            kodowa = UBUNTU_NAZWY.get(dopasowanie.group(1))
            if kodowa:
                return "ubuntu", kodowa
    return None


# Źródła jądra w Debianie i Ubuntu: "linux", "linux-aws", "linux-hwe-6.8",
# "linux-signed-oem" i podobne. Wszystkie zaczynają się od "linux".
_ZRODLA_JADRA = re.compile(r"^linux(-|$)")


def _to_jadro(pakiet_zrodlowy: str) -> bool:
    return bool(_ZRODLA_JADRA.match((pakiet_zrodlowy or "").lower()))


# Pakiety jądra RHEL instalowane równolegle w kilku wersjach (installonly):
# "kernel", "kernel-core", "kernel-modules-extra", "kernel-rt-core"... dnf
# trzyma domyślnie trzy jądra naraz, więc starsze leżą na dysku jak w Ubuntu.
# "kernel-tools" czy "kernel-headers" pochodzą z tego samego źródła, ale są
# zwykłymi pakietami w jednej wersji - do nich reguła nie ma zastosowania.
_JADRO_RPM = re.compile(
    r"^kernel(-rt|-64k)?(-debug)?(-core|-modules(-core|-extra|-internal)?"
    r"|-devel(-matched)?|-uki-virt)?$"
)


def _to_jadro_rpm(nazwa: str, pakiet_zrodlowy: str) -> bool:
    return bool(_JADRO_RPM.match((nazwa or "").lower()))


def _klucz_pakietu(pakiet: dict, rpm: bool) -> str:
    """Po czym szukamy pakietu w danych dystrybucji.

    Debian i Ubuntu indeksują po pakiecie źródłowym, Red Hat - po binarnym.
    """
    nazwa = (pakiet.get("name") or "").strip()
    if rpm:
        return nazwa
    return (pakiet.get("source_package") or nazwa).strip()


def _strumien_pasuje(modul: str, wersja: str, zainstalowane: dict[str, str]) -> bool:
    """Czy na maszynie jest włączony strumień "php:8.3" modułu.

    Agent nie raportuje włączonych strumieni, więc poznajemy go po wersji
    głównego pakietu modułu: php 8.3.19 to strumień 8.3, nodejs 20.11 - 20.
    Pakiety poboczne (php-pecl-apcu 5.1.23) mają własne numery, dlatego
    patrzymy na pakiet nazwany jak moduł, a tylko gdy go nie ma - na własna
    wersje pakietu. Niepewność kończy się brakiem dopasowania: poprawka dla
    php 8.3 zgłoszona na maszynie z php 8.2 była fałszywym alarmem.
    """
    nazwa, _, strumien = modul.partition(":")
    if not strumien:
        return True
    _, gorna, _ = wersje_pakietow.rozbierz_rpm(zainstalowane.get(nazwa) or wersja)
    return gorna == strumien or gorna.startswith(strumien + ".")


def _modul_pasuje(zainstalowana: str, naprawiona: str | None) -> bool:
    """Czy poprawka z modułu RHEL dotyczy zainstalowanego pakietu.

    Poprawka dla strumienia nodejs:20 ("1:20.11.1-1.module+el9...") nie
    dotyczy nodejs:18, choć wersja 18 jest "starsza". Bez tej reguły każdy
    starszy strumień modułu byłby zgłaszany jako podatny. Strumień poznajemy
    po głównym numerze wersji - to przybliżenie, ale bezpieczne: przy
    niepewności wpis z modułu po prostu nie jest dopasowany.
    """
    if not _z_modulu(naprawiona):
        return True
    if not _z_modulu(zainstalowana):
        return False
    _, wersja_a, _ = wersje_pakietow.rozbierz_rpm(zainstalowana)
    _, wersja_b, _ = wersje_pakietow.rozbierz_rpm(naprawiona or "")
    return wersja_a.split(".")[0] == wersja_b.split(".")[0]


def _zalatane_wedlug_changelogu(pakiety: list[dict]) -> dict[tuple[str, str], set[str]]:
    """CVE z changelogu RPM, według (pakiet źródłowy, wersja z epoką).

    Agent czyta changelog jednego pakietu binarnego na źródło i wersje -
    kernel-core i kernel-modules z tego samego wydania dzielą changelog,
    więc CVE dotyczy ich wszystkich. Inna wersja tego samego źródła (stare
    jądro, które jeszcze działa) ma własny changelog i z cudzego nie korzysta.
    """
    wynik: dict[tuple[str, str], set[str]] = {}
    for pakiet in pakiety:
        cves = pakiet.get("patched_cves")
        if not cves:
            continue
        nazwa = (pakiet.get("name") or "").strip()
        klucz = ((pakiet.get("source_package") or nazwa).strip(),
                 (pakiet.get("evr") or pakiet.get("version") or "").strip())
        wynik.setdefault(klucz, set()).update(str(c).strip() for c in cves if c)
    return wynik


def dopasuj(db: Session, payload: dict) -> dict:
    """Podatności maszyny na podstawie jej ostatniego raportu."""
    wydanie_windows = cve_windows.wydanie_maszyny(payload)
    if wydanie_windows is not None:
        return _dopasuj_windows(db, payload, wydanie_windows)
    wydanie = wydanie_maszyny(payload)
    if wydanie is None:
        return _wynik(
            STATUS_NIEZNANY,
            "nie rozpoznaję dystrybucji tej maszyny - obsługiwane są Debian, "
            "Ubuntu oraz RHEL z pochodnymi (Rocky, Alma, CentOS); agent musi "
            "podać ID i wersję z /etc/os-release (od wersji 0.5.4)",
        )
    source, release = wydanie

    stan = db.execute(
        select(CveFeed).where(CveFeed.source == source, CveFeed.release == release)
    ).scalar_one_or_none()
    if stan is None or stan.fetched_at is None:
        return _wynik(STATUS_NIEZNANY, f"nie pobrano jeszcze danych dla {source}/{release}")

    pakiety = (payload.get("software") or {}).get("packages") or []
    if not pakiety:
        return _wynik(STATUS_NIEZNANY, "raport nie zawiera listy pakietów")

    rpm = source == "rhel"
    resolved_repo_cves = repo_meta.repo_resolved_cves(payload) if rpm else set()
    zalatane = _zalatane_wedlug_changelogu(pakiety) if rpm else {}

    # Jedno zapytanie na maszynę zamiast jednego na pakiet.
    klucze = {_klucz_pakietu(p, rpm) for p in pakiety} - {""}
    warunek = CveEntry.package.in_(klucze)
    if rpm:
        # Wpisy z modułów mają klucz "php@php:8.3" - szukamy po nazwie przed "@".
        from sqlalchemy import func, or_
        warunek = or_(warunek, func.split_part(CveEntry.package, "@", 1).in_(klucze),
                      func.split_part(CveEntry.package, _SEP_LINII, 1).in_(klucze))
    wpisy = db.execute(
        select(CveEntry).where(
            CveEntry.source == source,
            CveEntry.release == release,
            warunek,
        )
    ).scalars().all()

    wedlug_pakietu: dict[str, list[CveEntry]] = {}
    # (pakiet, cve) -> {linia: wersja z poprawką}; tylko RHEL.
    linie: dict[tuple[str, str], dict[int, str]] = {}
    for wpis in wpisy:
        if _SEP_LINII in wpis.package:
            nazwa, _, linia = wpis.package.partition(_SEP_LINII)
            numer = _linia_rhel("." + linia)
            if numer is not None:
                linie.setdefault((nazwa, wpis.cve), {})[numer] = wpis.fixed_version
            continue
        wedlug_pakietu.setdefault(wpis.package.split("@", 1)[0], []).append(wpis)
    # Linia maszyny z wersji systemu ("9.7"), nie z pakietów - te, których
    # Red Hat nie przebudował, noszą starsze oznaczenia albo samo "el9".
    trafienie = re.match(r"^\s*\d+\.(\d+)", str((payload.get("os") or {}).get("version") or ""))
    linia_maszyny = int(trafienie.group(1)) if rpm and trafienie else None

    # Wersje zainstalowanych pakietów - do rozpoznania strumienia modułu
    # po jego głównym pakiecie (php, nodejs, postgresql...).
    zainstalowane = {
        (p.get("name") or "").strip(): (p.get("evr") or p.get("version") or "").strip()
        for p in pakiety
    } if rpm else {}

    # Jądro wymaga osobnego traktowania. Ubuntu zostawia stare pakiety jądra
    # zainstalowane po aktualizacji, więc pakiety wycofanego ABI leżą na dysku
    # jeszcze długo po tym, jak maszyna uruchomiła się z nowszego. Porównywanie
    # ich wersji zgłaszało podatności jądra, które już nie działa.
    dzialajace_jadro = ((payload.get("os") or {}).get("kernel") or "").strip()

    # Grupujemy po pakiecie ŹRÓDŁOWYM. Jedno źródło daje kilkanaście pakietów
    # binarnych - bez grupowania ta sama podatność jest wypisana tyle razy, ile
    # binariów jest zainstalowanych, i lista przestaje być do przeczytania.
    grupy: dict[tuple[str, str], dict] = {}
    for pakiet in pakiety:
        nazwa = (pakiet.get("name") or "").strip()
        wersja = (pakiet.get("version") or "").strip()
        zrodlo = (pakiet.get("source_package") or nazwa).strip()
        # Porównujemy wersje ŹRÓDŁOWA, bo taka podają dane dystrybucji.
        # Starsze agenty jej nie przysyłają - wtedy zostaje binarna, co dla
        # większości pakietów jest tą samą wartością.
        # Na RHEL porównujemy wersje pakietu BINARNEGO z epoką, bo tak opisuje
        # je Red Hat. Starsze agenty epoki nie podają - wtedy zostaje
        # "wersja-wydanie", a porównanie pomija epokę (starsza_niz_rpm).
        if rpm:
            wersja_porownywana = (pakiet.get("evr") or wersja).strip()
        else:
            wersja_porownywana = (pakiet.get("source_version") or wersja).strip()
        if not nazwa or not wersja_porownywana:
            continue

        zalatane_tu = zalatane.get((zrodlo, wersja_porownywana), ())
        for wpis in wedlug_pakietu.get(_klucz_pakietu(pakiet, rpm), []):
            if wpis.cve in resolved_repo_cves or wpis.cve in zalatane_tu:
                continue
            nieaktywne_jadro = False
            naprawiona = wpis.fixed_version
            nowsze_wydanie = None
            if rpm and "@" not in wpis.package:
                naprawiona = _poprawka_dla_linii(
                    naprawiona, linie.get((wpis.package, wpis.cve), {}), linia_maszyny)
                # Poprawka tylko z nowszej linii (9.8 przy maszynie na 9.7):
                # luka jest prawdziwa, ale zwykła aktualizacja jej nie zamknie -
                # repozytoria 9.7 tego pakietu nie mają.
                linia_poprawki = _linia_rhel(naprawiona)
                if linia_maszyny is not None and linia_poprawki is not None \
                        and linia_poprawki > linia_maszyny:
                    nowsze_wydanie = f"{release}.{linia_poprawki}"
            if wpis.status == "resolved":
                if rpm:
                    if not wersje_pakietow.starsza_niz_rpm(wersja_porownywana, naprawiona):
                        continue
                    if "@" in wpis.package:
                        if not _strumien_pasuje(wpis.package.split("@", 1)[1],
                                                wersja_porownywana, zainstalowane):
                            continue
                    elif not _modul_pasuje(wersja_porownywana, naprawiona):
                        continue
                elif not wersje_pakietow.starsza_niz(wersja_porownywana, naprawiona):
                    continue
                if rpm and _to_jadro_rpm(nazwa, zrodlo):
                    starsze = wersje_pakietow.dzialajace_jadro_starsze_rpm(
                        dzialajace_jadro, naprawiona
                    )
                    if starsze is False:
                        nieaktywne_jadro = True
                elif not rpm and _to_jadro(zrodlo):
                    starsze = wersje_pakietow.dzialajace_jadro_starsze(
                        dzialajace_jadro, naprawiona
                    )
                    # Działa nowsze jądro niż to z poprawką - maszyna nie jest
                    # podatna teraz. Stary pakiet nadal leży na dysku, więc
                    # odnotowujemy to osobno, zamiast przemilczeć albo straszyć.
                    if starsze is False:
                        nieaktywne_jadro = True

            klucz = (wpis.cve, zrodlo)
            grupa = grupy.get(klucz)
            if grupa is None:
                grupy[klucz] = {
                    "cve": wpis.cve,
                    "package": zrodlo,
                    "source_package": zrodlo,
                    "packages": [nazwa],
                    "installed_version": wersja,
                    "compared_version": wersja_porownywana,
                    "fixed_version": naprawiona,
                    "status": wpis.status,
                    "severity": wpis.severity,
                    "no_fix_reason": wpis.no_fix_reason,
                    # Ubuntu podaje tu opis PAKIETU ("Linux kernel"), nie luki -
                    # jako opis CVE byłby mylący.
                    "description": wpis.description if source != "ubuntu" else None,
                    "inactive_kernel": nieaktywne_jadro,
                    "running_kernel": dzialajace_jadro or None,
                    "distro_score": wpis.cvss_score,
                    "distro_vector": wpis.cvss_vector,
                    "newer_release": nowsze_wydanie,
                }
            else:
                if nazwa not in grupa["packages"]:
                    grupa["packages"].append(nazwa)
                # Wystarczy jeden pakiet źródła z poprawką we własnej linii.
                grupa["newer_release"] = grupa["newer_release"] and nowsze_wydanie
                # Grupa jest "tylko nieaktywnym jądrem" dopiero wtedy, gdy
                # WSZYSTKIE jej pakiety takie są. Jeden podatny pakiet
                # działającego jądra wystarczy, żeby pozycja była prawdziwa.
                grupa["inactive_kernel"] = grupa["inactive_kernel"] and nieaktywne_jadro

    wszystkie = list(grupy.values())
    for pozycja in wszystkie:
        pozycja["packages"].sort()
        pozycja["package_count"] = len(pozycja["packages"])

    # Podatności już niedziałającego jądra NIE trafiają na listę. Maszyna nie
    # jest przez nie podatna, a jest ich tyle, że zasłaniają wszystko, na co
    # faktycznie da się zareagować. Zostaje liczba i wersje zalegających
    # pakietów - to wystarczy, żeby wiedzieć, że warto posprzątać.
    nieaktywne = [z for z in wszystkie if z.get("inactive_kernel")]
    znalezione = [z for z in wszystkie if not z.get("inactive_kernel")]
    zalegajace_jadra = sorted({z["compared_version"] for z in nieaktywne})

    _dolacz_oceny(db, source, release, znalezione, rpm)
    return _wynik(
        STATUS_OK,
        None,
        packages_summary=_podsumowanie_pakietow(znalezione, rpm),
        entries=znalezione,
        stale_kernels=zalegajace_jadra,
        stale_kernel_count=len(nieaktywne),
        source=f"{source}/{release}",
        feed_age_hours=_wiek_kanalu(stan),
        feed_entries=stan.entries,
    )


def _wiek_kanalu(stan: CveFeed) -> float | None:
    pobrano = as_utc(stan.fetched_at)
    if not pobrano:
        return None
    # Data przepuszczona przez as_utc - odejmowanie daty bez strefy
    # od daty ze strefą kończy się TypeError.
    return round((utcnow() - pobrano) / timedelta(hours=1), 1)


def _dopasuj_windows(db: Session, payload: dict, wydanie: str) -> dict:
    """Windows: kompilacja maszyny kontra kompilacje z poprawkami z MSRC."""
    kompilacja = cve_windows.kompilacja_maszyny(payload)
    if kompilacja is None:
        return _wynik(
            STATUS_NIEZNANY,
            "agent nie podaje numeru poprawki kompilacji Windows (UBR) - "
            "zaktualizuj agenta; bez tego nie da się porównać maszyny "
            "z danymi Microsoftu",
        )
    stan = db.execute(select(CveFeed).where(
        CveFeed.source == cve_windows.ZRODLO, CveFeed.release == wydanie)).scalar_one_or_none()
    if stan is None or stan.fetched_at is None:
        return _wynik(STATUS_NIEZNANY,
                      f"nie pobrano jeszcze danych Microsoftu dla kompilacji {wydanie}")
    if not stan.entries:
        return _wynik(STATUS_NIEZNANY,
                      f"dane Microsoftu nie opisują kompilacji {wydanie} - "
                      "to wydanie może być już bez wsparcia")

    znalezione = cve_windows.znajdz(db, wydanie, kompilacja)
    _dolacz_oceny(db, cve_windows.ZRODLO, wydanie, znalezione, False)
    wynik = _wynik(
        STATUS_OK,
        None,
        packages_summary=cve_windows.podsumowanie(znalezione, kompilacja),
        entries=znalezione,
        source=f"{cve_windows.ZRODLO}/{wydanie}",
        feed_age_hours=_wiek_kanalu(stan),
        feed_entries=stan.entries,
    )
    wynik["windows"] = cve_windows.kontekst(db, wydanie, kompilacja, payload)
    return wynik


# Kto wystawił ocenę albo priorytet, gdy pochodzi z kanału, a nie z NVD.
DOSTAWCY = {"rhel": "Red Hat", "msrc": "Microsoft"}


def _dolacz_oceny(db: Session, source: str, release: str, znalezione: list[dict],
                   rpm: bool) -> None:
    """Oceny CVSS, priorytety i odnośniki - wspólne dla Linuksa i Windows."""
    # Oceny doklejamy jednym zapytaniem - z bufora, bez ruchu sieciowego.
    from ..models import CveScore

    from ..models import CveUbuntu

    oceny = {}
    ubuntu = {}
    if znalezione:
        numery = {z["cve"] for z in znalezione}
        oceny = {o.cve: o for o in db.execute(
            select(CveScore).where(CveScore.cve.in_(numery))).scalars()}
        if source == "ubuntu":
            ubuntu = {o.cve: o for o in db.execute(
                select(CveUbuntu).where(CveUbuntu.cve.in_(numery))).scalars()}
    for z in znalezione:
        ocena = oceny.get(z["cve"])
        u = ubuntu.get(z["cve"])
        z["base_score"] = ocena.base_score if ocena else None
        z["cvss_severity"] = ocena.severity if ocena else None
        z["vector"] = ocena.vector if ocena else None
        z["score_source"] = "NVD" if z["base_score"] is not None else None
        # NVD ocenia świeże CVE z opóźnieniem - wtedy ocena Ubuntu.
        if z["base_score"] is None and u and u.base_score is not None:
            z["base_score"], z["cvss_severity"], z["vector"] = u.base_score, u.severity, u.vector
            z["score_source"] = "Ubuntu"
        if z["base_score"] is None and z.get("distro_score") is not None:
            z["base_score"], z["vector"] = z["distro_score"], z.get("distro_vector")
            z["cvss_severity"] = _waga_cvss(z["base_score"])
            z["score_source"] = DOSTAWCY.get(source, source)
        z["ubuntu_priority"] = (u.priority or None) if u else None
        # Priorytet nadany przez dystrybucje - pokazywany obok oceny CVSS.
        if (rpm or source == cve_windows.ZRODLO) and z.get("severity"):
            z["priority_label"], z["priority"] = DOSTAWCY.get(source, source), z["severity"]
        elif z["ubuntu_priority"]:
            z["priority_label"], z["priority"] = "Ubuntu", z["ubuntu_priority"].capitalize()
        else:
            z["priority_label"] = z["priority"] = None
        z["summary"] = (ocena.summary if ocena else None) or (u.summary if u else None) or None
        z["link"] = odnosnik(f"{source}/{release}", z["cve"])
        z["nvd_link"] = ODNOSNIK_NVD.format(cve=z["cve"])

    # Najpierw to, co da się naprawić, potem najgroźniejsze. Podatność bez
    # oceny leży na końcu swojej grupy, a nie udaje najłagodniejszej.
    znalezione.sort(
        key=lambda z: (
            z["status"] != "resolved",
            -(z["base_score"] if z["base_score"] is not None else -1),
            z["cve"],
        )
    )


def _waga_cvss(ocena: float | None) -> str | None:
    """Nazwa progu CVSS 3 dla oceny liczbowej."""
    if ocena is None:
        return None
    if ocena >= 9.0:
        return "CRITICAL"
    if ocena >= 7.0:
        return "HIGH"
    if ocena >= 4.0:
        return "MEDIUM"
    return "LOW" if ocena > 0 else "NONE"


def _podsumowanie_pakietow(znalezione: list[dict], rpm: bool) -> list[dict]:
    """Ile podatności zamyka aktualizacja każdego pakietu.

    Liczba CVE mówi mało: jedno nieaktualne jądro to setki pozycji, a zamyka
    je jedna aktualizacja i restart. Zestawienie po pakiecie źródłowym
    pokazuje, co faktycznie trzeba zrobić i w jakiej kolejności.
    """
    grupy: dict[str, dict] = {}
    for z in znalezione:
        # Pakiet, którego poprawka jest tylko w nowszym wydaniu, nie trafia
        # do "Co zaktualizować" - aktualizacja w obecnym wydaniu go nie zamknie.
        if z["status"] != "resolved" or z.get("newer_release"):
            continue
        g = grupy.setdefault(z["source_package"], {
            "package": z["source_package"], "count": 0, "critical": 0,
            "max_score": None, "fixed_version": None,
            "kernel": _to_jadro(z["source_package"]) if not rpm
                      else z["source_package"] in {"kernel", "kernel-rt"},
            "installed_version": z["compared_version"],
        })
        g["count"] += 1
        wynik = z.get("base_score")
        if wynik is not None:
            g["max_score"] = wynik if g["max_score"] is None else max(g["max_score"], wynik)
            if wynik >= 7.0:
                g["critical"] += 1
        wersja = z.get("fixed_version")
        if wersja and (g["fixed_version"] is None or (
                wersje_pakietow.porownaj_rpm(g["fixed_version"], wersja) < 0 if rpm
                else wersje_pakietow.starsza_niz(g["fixed_version"], wersja))):
            g["fixed_version"] = wersja
    return sorted(grupy.values(),
                  key=lambda g: (-g["critical"], -g["count"], g["package"]))


def _do_aktualizacji(p: dict) -> bool:
    return (p["status"] == "resolved" and not p.get("inactive_kernel")
            and not p.get("newer_release"))


def _do_podniesienia(p: dict) -> bool:
    return p["status"] == "resolved" and not p.get("inactive_kernel") and bool(p.get("newer_release"))


def _wynik(status: str, detail: str | None, entries: list | None = None,
           source: str | None = None, feed_age_hours: float | None = None,
           feed_entries: int | None = None, stale_kernels: list | None = None,
           stale_kernel_count: int | None = None,
           packages_summary: list | None = None) -> dict:
    pozycje = entries or []
    return {
        # Pakiety do aktualizacji, od tych zamykających najwięcej poważnych luk.
        "packages_summary": packages_summary or [],
        "status": status,
        "detail": detail,
        "source": source,
        "feed_age_hours": feed_age_hours,
        "feed_entries": feed_entries,
        "checked_at": utcnow().isoformat(timespec="seconds"),
        # Przy stanie "nieznany" liczby są puste, a nie zerowe: zero znaczyłoby
        # "sprawdzone, nic nie ma", a tego właśnie nie wiemy.
        "count": len(pozycje) if status == STATUS_OK else None,
        # Do zrobienia teraz: poprawka istnieje w wydaniu maszyny, a maszyna
        # jej nie ma - zamyka ją zwykła aktualizacja.
        "fixable_count": (
            sum(1 for p in pozycje if _do_aktualizacji(p))
            if status == STATUS_OK else None
        ),
        # Poprawka istnieje tylko w nowszym wydaniu (RHEL 9.8 przy 9.7). Luka
        # jest prawdziwa, ale zamyka ją dopiero podniesienie systemu - liczona
        # osobno, żeby "do zrobienia" zgadzało się z listą aktualizacji.
        "upgrade_count": (
            sum(1 for p in pozycje if _do_podniesienia(p)) if status == STATUS_OK else None
        ),
        "upgrade_critical_count": (
            sum(1 for p in pozycje if _do_podniesienia(p) and (p.get("base_score") or 0) >= 7.0)
            if status == STATUS_OK else None
        ),
        "upgrade_release": max((p["newer_release"] for p in pozycje if _do_podniesienia(p)),
                               key=lambda w: [int(c) for c in w.split(".")], default=None),
        # Dotyczy jądra, które już nie działa - maszyna uruchomiła się
        # z nowszego, a stare pakiety tylko zalegają na dysku. Tych pozycji
        # nie ma na liście, więc liczba przychodzi z zewnątrz.
        "stale_kernel_count": stale_kernel_count if status == STATUS_OK else None,
        "stale_kernels": stale_kernels or [],
        # Bez poprawki, ale dystrybucja uznaje rzecz za istotna.
        "open_count": (
            sum(1 for p in pozycje if p["status"] == "open" and not p.get("no_fix_reason"))
            if status == STATUS_OK else None
        ),
        # Bez poprawki i dystrybucja świadomie jej nie wyda ("Minor issue").
        "minor_count": (
            sum(1 for p in pozycje if p.get("no_fix_reason")) if status == STATUS_OK else None
        ),
        # Do naprawienia i poważne według CVSS - to jest lista, od której
        # zaczyna się prace.
        "critical_count": (
            sum(1 for p in pozycje if _do_aktualizacji(p) and (p.get("base_score") or 0) >= 7.0)
            if status == STATUS_OK else None
        ),
        "bez_oceny": (
            sum(1 for p in pozycje if p.get("base_score") is None)
            if status == STATUS_OK else None
        ),
        "entries": pozycje,
    }


def wydania_we_flocie(db: Session) -> dict[str, set[str]]:
    """Które wydania dystrybucji są faktycznie w użyciu.

    Pobieramy dane tylko dla nich: kanał Debiana ma 86 MB, a wpisy dla
    wydania, którego nikt nie używa, są czystym obciążeniem bazy.
    """
    from ..models import Asset, InventorySnapshot

    wynik: dict[str, set[str]] = {}
    # Tylko sekcja "os" - obie funkcje rozpoznające wydanie nie patrzą na nic
    # więcej, a pełny raport z listą pakietów to setki kilobajtów na maszynę.
    # 500 takich raportów przy każdym wejściu na przegląd administratora było
    # głównym kosztem tej strony.
    podzapytanie = (
        select(InventorySnapshot.payload["os"])
        .join(Asset, Asset.id == InventorySnapshot.asset_id)
        .where(Asset.os_family.in_(("linux", "windows")))
        .order_by(InventorySnapshot.collected_at.desc())
        .limit(500)
    )
    for (system,) in db.execute(podzapytanie):
        payload = {"os": system if isinstance(system, dict) else {}}
        windows = cve_windows.wydanie_maszyny(payload)
        if windows:
            wynik.setdefault(cve_windows.ZRODLO, set()).add(windows)
            continue
        wydanie = wydanie_maszyny(payload)
        if wydanie:
            source, release = wydanie
            wynik.setdefault(source, set()).add(release)
    return wynik


# --- oceny CVSS -------------------------------------------------------------

ADRES_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD dopuszcza 5 zapytań na 30 sekund bez klucza i 50 z kluczem. Odstępy
# trzymamy z zapasem - przekroczenie limitu kończy się odmowa na kilka minut,
# czyli strata większa niż zysk z pospiechu.
ODSTEP_BEZ_KLUCZA = 6.5
ODSTEP_Z_KLUCZEM = 0.7

# Ile ocen pobieramy w jednym przebiegu. Bez limitu pierwsze uruchomienie
# na dużej flocie trwałoby godzinę, a administrator nie wiedziałby, czy coś
# się dzieje. Kolejne kliknięcie dobiera następną porcję.
LIMIT_NA_PRZEBIEG = 200

# Strony opisujące podatność. Dystrybucja wie, co zrobiła z konkretnym
# pakietem; NVD opisuje samą lukę.
ODNOSNIKI = {
    "debian": "https://security-tracker.debian.org/tracker/{cve}",
    "ubuntu": "https://ubuntu.com/security/{cve}",
    "rhel": "https://access.redhat.com/security/cve/{cve}",
    "msrc": "https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
}
ODNOSNIK_NVD = "https://nvd.nist.gov/vuln/detail/{cve}"


def odnosnik(source: str | None, cve: str) -> str:
    """Adres strony opisującej podatność u danej dystrybucji."""
    wzorzec = ODNOSNIKI.get((source or "").split("/")[0], ODNOSNIK_NVD)
    return wzorzec.format(cve=cve)


def _opis_z_odpowiedzi(wpis: dict) -> str:
    """Angielski opis luki z NVD, przycięty do rozsądnej długości."""
    for opis in wpis.get("descriptions") or []:
        if opis.get("lang") == "en" and opis.get("value"):
            return " ".join(str(opis["value"]).split())[:4000]
    return ""


_NUMER_CWE = re.compile(r"CWE-(\d+)")


def _cwe_z_odpowiedzi(wpis: dict) -> str:
    """Numery słabości z NVD: "CWE-787,CWE-20". Pomija NVD-CWE-Other/noinfo."""
    numery: list[str] = []
    for slabosc in wpis.get("weaknesses") or []:
        for opis in slabosc.get("description") or []:
            for numer in _NUMER_CWE.findall(str(opis.get("value") or "")):
                if f"CWE-{numer}" not in numery:
                    numery.append(f"CWE-{numer}")
    return ",".join(numery)[:255]


def _ocena_z_odpowiedzi(dane: dict) -> dict | None:
    """Wyciąga ocenę bazowa i opis z odpowiedzi NVD.

    Bierzemy najnowszą dostępną wersję CVSS - starsze wydania mają tylko 2.0,
    nowsze 3.1 albo 4.0, a mieszanie ich w jednej kolumnie dawałoby liczby
    nieporównywalne między sobą bez podania wersji.

    None, gdy NVD nie zna tego CVE. Znany CVE bez oceny zwraca sam opis
    (base_score None) - świeże luki dostają ocenę po kilku dniach.
    """
    podatnosci = dane.get("vulnerabilities") or []
    if not podatnosci:
        return None
    wpis = podatnosci[0].get("cve") or {}
    wynik_bazowy = {
        "base_score": None, "severity": None, "vector": None,
        "published": (wpis.get("published") or "")[:10] or None,
        "summary": _opis_z_odpowiedzi(wpis),
        "cwe": _cwe_z_odpowiedzi(wpis),
    }
    metryki = wpis.get("metrics") or {}
    for klucz in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for pozycja in metryki.get(klucz) or []:
            cvss = pozycja.get("cvssData") or {}
            wynik = cvss.get("baseScore")
            if wynik is None:
                continue
            return {
                **wynik_bazowy,
                "base_score": float(wynik),
                "severity": (cvss.get("baseSeverity") or pozycja.get("baseSeverity") or "").upper()
                or None,
                "vector": (cvss.get("vectorString") or "")[:512] or None,
            }
    return wynik_bazowy


def pobierz_oceny(db: Session, cves: list[str], klucz_api: str = "",
                  limit: int = LIMIT_NA_PRZEBIEG, postep=None) -> dict:
    """Uzupełnia brakujące oceny CVSS. Zwraca podsumowanie przebiegu."""
    from ..models import CveScore

    znane: set[str] = set()
    bez_opisu: list[str] = []
    for ocena in db.execute(select(CveScore).where(CveScore.cve.in_(cves))).scalars():
        # Oceny pobrane przed dodaniem opisów dobieramy ponownie - najpierw
        # jednak te, których w ogóle nie ma.
        if ocena.found and (ocena.summary is None or ocena.cwe is None):
            bez_opisu.append(ocena.cve)
        else:
            znane.add(ocena.cve)
    brakujace = [c for c in dict.fromkeys(cves) if c not in znane and c not in bez_opisu]
    brakujace += [c for c in dict.fromkeys(cves) if c in bez_opisu]
    do_pobrania = brakujace[:limit]

    naglowki = dict(NAGLOWKI)
    if klucz_api:
        naglowki["apiKey"] = klucz_api
    odstep = ODSTEP_Z_KLUCZEM if klucz_api else ODSTEP_BEZ_KLUCZA

    pobrane = puste = bledy = 0
    for numer, cve in enumerate(do_pobrania):
        if numer:
            time.sleep(odstep)
        try:
            zadanie = urllib.request.Request(
                f"{ADRES_NVD}?cveId={urllib.parse.quote(cve)}", headers=naglowki
            )
            with urllib.request.urlopen(zadanie, timeout=60) as odpowiedz:
                dane = json.loads(odpowiedz.read())
        except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
            log.warning("nie udało się pobrać oceny %s: %s", cve, exc)
            bledy += 1
            # Przerywamy po serii błędów - to zwykle limit zapytań albo brak
            # łączności, a dalsze próby tylko go pogłębią.
            if bledy >= 5:
                log.warning("przerywam pobieranie ocen po %d błędach", bledy)
                break
            continue

        ocena = _ocena_z_odpowiedzi(dane)
        if ocena is None or ocena["base_score"] is None:
            # Zapamiętujemy także brak wyniku - inaczej przy każdym odświeżeniu
            # pytalibyśmy o te same, nieopisane jeszcze podatności.
            db.merge(CveScore(cve=cve, found=False,
                              summary=(ocena or {}).get("summary") or None,
                              cwe=(ocena or {}).get("cwe") or ""))
            puste += 1
        else:
            db.merge(CveScore(cve=cve, found=True, **ocena))
            pobrane += 1
        if postep:
            postep(numer + 1, len(do_pobrania))
        # Zapis co kilkanaście ocen - przerwany przebieg nie traci wszystkiego.
        if numer % 20 == 19:
            db.commit()
    db.commit()

    return {
        "pobrane": pobrane,
        "bez_oceny": puste,
        "bledy": bledy,
        "pozostalo": max(0, len(brakujace) - len(do_pobrania)),
    }


# --- oceny CVSS z plików NVD -------------------------------------------------

# NVD publikuje komplet danych jako pliki: jeden na rok numeru CVE i jeden
# ze zmianami z ostatnich ośmiu dni. Pliki nie podlegają limitowi zapytań API
# (5 na 30 s), więc zamiast setek zapytań po jednym CVE pobieramy kilka plików.
ADRES_NVD_PLIK = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{nazwa}.json.gz"
ZRODLO_NVD = "nvd"
PLIK_ZMIAN_NVD = "modified"
_ROK_CVE = re.compile(r"^CVE-(\d{4})-")
_PORCJA_ODCZYTU = 1024 * 1024


def podatnosci_z_pliku_nvd(surowe: bytes):
    """Kolejne pozycje "vulnerabilities" z pliku NVD (gzip), bez wczytywania całości.

    Rozpakowany plik roczny ma kilkaset megabajtów - json.loads zająłby
    kilka gigabajtów pamięci. Czytamy go porcjami i dekodujemy po jednej
    pozycji tablicy.
    """
    try:
        strumien = io.TextIOWrapper(gzip.GzipFile(fileobj=io.BytesIO(surowe)), encoding="utf-8")
        dekoder = json.JSONDecoder()
        bufor = ""

        def dolej() -> bool:
            nonlocal bufor
            porcja = strumien.read(_PORCJA_ODCZYTU)
            bufor += porcja
            return bool(porcja)

        while True:
            poczatek = bufor.find('"vulnerabilities"')
            if poczatek >= 0 and bufor.find("[", poczatek) >= 0:
                bufor = bufor[bufor.find("[", poczatek) + 1:]
                break
            if not dolej():
                return
        pozycja = 0
        while True:
            while pozycja < len(bufor) and bufor[pozycja] in " \t\r\n,":
                pozycja += 1
            if pozycja >= len(bufor):
                bufor, pozycja = "", 0
                if not dolej():
                    raise BladKanalu("plik NVD urywa się w środku listy")
                continue
            if bufor[pozycja] == "]":
                return
            try:
                obiekt, pozycja = dekoder.raw_decode(bufor, pozycja)
            except ValueError:
                # Pozycja przecięta granica porcji - dolewamy i próbujemy znowu.
                bufor, pozycja = bufor[pozycja:], 0
                if not dolej():
                    raise BladKanalu("niepoprawny JSON w pliku NVD") from None
                continue
            yield obiekt
            if pozycja > _PORCJA_ODCZYTU:
                bufor, pozycja = bufor[pozycja:], 0
    except (OSError, EOFError, UnicodeDecodeError) as exc:
        raise BladKanalu(f"nie mogę odczytać pliku NVD: {exc}") from exc


def oceny_z_plikow_nvd(db: Session, cves: list[str], postep=None) -> dict:
    """Oceny CVSS dla podatności we flocie - z plików NVD zamiast z API.

    * Brakujące oceny bierzemy z plików lat, z których są te CVE - tylko tych.
      CVE, którego w pliku nie ma, zapisujemy jako "bez oceny", żeby nie
      pobierać tego samego roku przy każdym obiegu.
    * Plik zmian z ostatnich 8 dni aktualizuje oceny wszystkich CVE we
      flocie - NVD dopisuje oceny świeżym lukom po kilku dniach.

    Każdy plik pobieramy tylko wtedy, gdy zmienił się od poprzedniego razu
    (ETag), więc obieg bez zmian u NVD to kilka krótkich zapytań.
    """
    from ..models import CveScore

    we_flocie = set(cves)
    znane: set[str] = set()
    for ocena in db.execute(select(CveScore).where(CveScore.cve.in_(we_flocie))).scalars():
        if not (ocena.found and (ocena.summary is None or ocena.cwe is None)):
            znane.add(ocena.cve)
    brakujace = we_flocie - znane
    lata = sorted({m.group(1) for c in brakujace if (m := _ROK_CVE.match(c))})
    pliki = [*lata, PLIK_ZMIAN_NVD]

    pobrane = puste = 0
    przetworzone, bez_zmian = [], []
    for numer, nazwa in enumerate(pliki):
        if postep:
            postep(numer, len(pliki))
        stan = db.execute(select(CveFeed).where(
            CveFeed.source == ZRODLO_NVD, CveFeed.release == nazwa)).scalar_one_or_none()
        walidator = stan.walidator if stan is not None and stan.status == STATUS_OK else None
        try:
            surowe, walidator = _pobierz_kanal(ADRES_NVD_PLIK.format(nazwa=nazwa), walidator)
            if surowe is None:
                bez_zmian.append(nazwa)
                _zapisz_stan(db, ZRODLO_NVD, nazwa, STATUS_OK, None, walidator=walidator)
                db.commit()
                continue
            # Plik zmian odświeża wszystko we flocie, roczny - tylko brakujące.
            szukane = we_flocie if nazwa == PLIK_ZMIAN_NVD else {
                c for c in brakujace if c.startswith(f"CVE-{nazwa}-")}
            znalezione: set[str] = set()
            for pozycja in podatnosci_z_pliku_nvd(surowe):
                numer_cve = (pozycja.get("cve") or {}).get("id")
                if numer_cve not in szukane:
                    continue
                znalezione.add(numer_cve)
                ocena = _ocena_z_odpowiedzi({"vulnerabilities": [pozycja]})
                if ocena is None or ocena["base_score"] is None:
                    db.merge(CveScore(cve=numer_cve, found=False,
                                      summary=(ocena or {}).get("summary") or None,
                                      cwe=(ocena or {}).get("cwe") or ""))
                    puste += 1
                else:
                    db.merge(CveScore(cve=numer_cve, found=True, fetched_at=utcnow(), **ocena))
                    pobrane += 1
                if len(znalezione) % 500 == 0:
                    db.commit()
            if nazwa != PLIK_ZMIAN_NVD:
                # Brak w pliku swojego roku = NVD tego CVE jeszcze nie opisał.
                for numer_cve in szukane - znalezione:
                    db.merge(CveScore(cve=numer_cve, found=False, summary="", cwe=""))
                    puste += 1
                brakujace -= szukane
            _zapisz_stan(db, ZRODLO_NVD, nazwa, STATUS_OK, None, len(znalezione), walidator)
            db.commit()
            przetworzone.append(nazwa)
        except BladKanalu as exc:
            db.rollback()
            log.warning("plik NVD %s: %s", nazwa, exc)
            _zapisz_stan(db, ZRODLO_NVD, nazwa, "blad", str(exc)[:500])
            db.commit()
            raise
    if postep:
        postep(len(pliki), len(pliki))
    return {"pobrane": pobrane, "bez_oceny": puste, "bledy": 0, "pozostalo": 0,
            "pliki": przetworzone, "bez_zmian": bez_zmian}


def oceny_nvd(db: Session, cves: list[str], klucz_api: str = "", postep=None) -> dict:
    """Oceny NVD: z plików, a gdy NVD ich nie wyda - dotychczasowo, z API."""
    try:
        return oceny_z_plikow_nvd(db, cves, postep=postep)
    except BladKanalu as exc:
        log.warning("pliki NVD niedostępne (%s) - oceny z API, porcja", exc)
        return pobierz_oceny(db, cves, klucz_api=klucz_api, postep=postep)


def cve_we_flocie(db: Session, source: str | None = None) -> list[str]:
    """Podatności faktycznie dopasowane do maszyn - i tylko dla nich pobieramy
    oceny. Kanał Debiana ma 45 tysięcy wpisów, maszyny dotyczy kilkaset.

    source zawęża do maszyn jednej dystrybucji ("ubuntu").
    """
    from ..models import Asset, InventorySnapshot

    znalezione: list[str] = []
    widziane: set[str] = set()
    # DISTINCT ON: baza oddaje od razu tylko najnowszy raport każdej maszyny.
    # Wcześniej czytaliśmy wszystkie zachowane raporty (do 50 na maszynę)
    # i odrzucali starsze dopiero tutaj.
    podzapytanie = (
        select(InventorySnapshot.payload, InventorySnapshot.asset_id)
        .join(Asset, Asset.id == InventorySnapshot.asset_id)
        .where(Asset.os_family.in_(("linux", "windows")))
        .distinct(InventorySnapshot.asset_id)
        .order_by(InventorySnapshot.asset_id, InventorySnapshot.collected_at.desc())
    )
    obsluzone: set[str] = set()
    for payload, asset_id in db.execute(podzapytanie):
        if asset_id in obsluzone:
            continue        # tylko najnowszy raport każdej maszyny
        obsluzone.add(asset_id)
        wynik = dopasuj(db, payload or {})
        if wynik["status"] != STATUS_OK:
            continue
        if source and (wynik["source"] or "").split("/")[0] != source:
            continue
        for pozycja in wynik["entries"]:
            if pozycja["cve"] not in widziane:
                widziane.add(pozycja["cve"])
                znalezione.append(pozycja["cve"])
    return znalezione


# --- oceny Ubuntu -------------------------------------------------------------

ADRES_UBUNTU_CVE = "https://ubuntu.com/security/cves/{cve}.json"
ODSTEP_UBUNTU = 0.5


def _ocena_ubuntu(dane: dict) -> dict:
    cvss = ((dane.get("impact") or {}).get("baseMetricV3") or {}).get("cvssV3") or {}
    wynik = cvss.get("baseScore", dane.get("cvss3"))
    opis = " ".join(str(dane.get("description") or "").split())[:1500]
    return {
        "priority": (dane.get("priority") or "").strip().lower() or "",
        "base_score": float(wynik) if wynik is not None else None,
        "severity": (cvss.get("baseSeverity") or "").upper() or None,
        "vector": (cvss.get("vectorString") or "")[:512] or None,
        "summary": opis or None,
    }


def pobierz_oceny_ubuntu(db: Session, cves: list[str], limit: int = 300,
                         postep=None) -> dict:
    """Priorytet i CVSS z ubuntu.com dla podatności znalezionych na Ubuntu.

    Świeże oceny się zmieniają (priorytet "needs-triage" dostaje wartość po
    kilku dniach), więc wpisy starsze niż tydzień albo bez priorytetu
    pobieramy ponownie - najpierw jednak te, których nie ma wcale.
    """
    from ..models import CveUbuntu

    granica = utcnow() - timedelta(days=7)
    obecne = {o.cve: o for o in db.execute(
        select(CveUbuntu).where(CveUbuntu.cve.in_(cves))).scalars()}
    brakujace = [c for c in dict.fromkeys(cves) if c not in obecne]
    do_odswiezenia = [
        c for c, o in obecne.items()
        if o.priority in (None, "needs-triage")
        or (as_utc(o.fetched_at) or granica) < granica
    ]
    kolejka = (brakujace + do_odswiezenia)[:limit]

    pobrane = bledy = 0
    for numer, cve in enumerate(kolejka):
        if numer:
            time.sleep(ODSTEP_UBUNTU)
        try:
            zadanie = urllib.request.Request(
                ADRES_UBUNTU_CVE.format(cve=urllib.parse.quote(cve)), headers=NAGLOWKI)
            with urllib.request.urlopen(zadanie, timeout=60) as odpowiedz:
                dane = json.loads(odpowiedz.read())
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                db.merge(CveUbuntu(cve=cve, priority="", fetched_at=utcnow()))
                continue
            bledy += 1
        except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
            log.warning("nie udało się pobrać oceny Ubuntu %s: %s", cve, exc)
            bledy += 1
        else:
            db.merge(CveUbuntu(cve=cve, fetched_at=utcnow(), **_ocena_ubuntu(dane)))
            pobrane += 1
            if postep:
                postep(numer + 1, len(kolejka))
            if numer % 20 == 19:
                db.commit()
            continue
        if bledy >= 5:
            log.warning("przerywam pobieranie ocen Ubuntu po %d błędach", bledy)
            break
    db.commit()
    return {"pobrane": pobrane, "bledy": bledy,
            "pozostalo": max(0, len(brakujace) + len(do_odswiezenia) - len(kolejka))}


# --- katalog słabości MITRE CWE -------------------------------------------------

ADRES_CWE = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
# Katalog zmienia się kilka razy w roku - miesiąc to aż nadto często.
CWE_CO_ILE_DNI = 30


def wpisy_cwe(surowe: bytes) -> list[dict]:
    """Słabości z katalogu MITRE: nazwa, opis i skutki (Common_Consequences).

    Czytamy strumieniowo - rozpakowany katalog ma kilkanaście megabajtów,
    a z każdej słabości potrzebujemy kilku pól.
    """
    import zipfile

    try:
        archiwum = zipfile.ZipFile(io.BytesIO(surowe))
        nazwa_pliku = next(n for n in archiwum.namelist() if n.endswith(".xml"))
        wynik: list[dict] = []
        with archiwum.open(nazwa_pliku) as plik:
            for _, element in ET.iterparse(plik, events=("end",)):
                if _nazwa(element) != "Weakness":
                    continue
                opis = ""
                skutki = []
                for dziecko in element:
                    nazwa = _nazwa(dziecko)
                    if nazwa == "Description":
                        opis = " ".join("".join(dziecko.itertext()).split())
                    elif nazwa == "Common_Consequences":
                        for skutek in dziecko:
                            if _nazwa(skutek) != "Consequence":
                                continue
                            pola: dict[str, list[str]] = {"Scope": [], "Impact": [], "Note": []}
                            for pole in skutek:
                                if _nazwa(pole) in pola:
                                    tekst = " ".join("".join(pole.itertext()).split())
                                    if tekst:
                                        pola[_nazwa(pole)].append(tekst)
                            skutki.append({"scopes": pola["Scope"], "impacts": pola["Impact"],
                                            "note": " ".join(pola["Note"])[:1500] or None})
                if element.get("ID"):
                    wynik.append({"id": element.get("ID"), "name": (element.get("Name") or "")[:255],
                                  "description": opis[:4000] or None, "consequences": skutki})
                element.clear()
        return wynik
    except (zipfile.BadZipFile, StopIteration, ET.ParseError, OSError, KeyError) as exc:
        raise BladKanalu(f"nie mogę odczytać katalogu CWE: {exc}") from exc


def odswiez_cwe(db: Session) -> str | None:
    """Pobiera katalog CWE, gdy go nie ma albo ma ponad miesiąc. Zwraca opis."""
    from ..models import CweEntry

    stan = db.execute(
        select(CveFeed).where(CveFeed.source == "cwe", CveFeed.release == "mitre")
    ).scalar_one_or_none()
    pobrano = as_utc(stan.fetched_at) if stan else None
    if pobrano and utcnow() - pobrano < timedelta(days=CWE_CO_ILE_DNI):
        return None
    try:
        wpisy = wpisy_cwe(_pobierz(ADRES_CWE))
    except BladKanalu as exc:
        log.warning("katalog CWE: %s", exc)
        _zapisz_stan(db, "cwe", "mitre", "blad", str(exc)[:500])
        db.commit()
        return f"błąd: {exc}"
    db.execute(delete(CweEntry))
    db.bulk_save_objects([CweEntry(**w) for w in wpisy])
    _zapisz_stan(db, "cwe", "mitre", STATUS_OK, None, len(wpisy))
    db.commit()
    return f"{len(wpisy)} slabosci"


# --- szczegóły jednej podatności ------------------------------------------------

_NUMER_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def szczegoly_cve(db: Session, numer: str, zrodlo: str | None = None) -> dict | None:
    """Wszystko, co wiemy o jednym CVE - do okna szczegółów.

    źródło ("ubuntu/noble", "rhel/9") dobiera dane dystrybucji maszyny, z której
    otwarto okno: jej wagę, ocenę i odnośnik.
    """
    from ..models import CveScore, CveUbuntu, CweEntry

    numer = (numer or "").strip().upper()
    if not _NUMER_CVE.match(numer):
        return None
    dystrybucja, _, wydanie = (zrodlo or "").partition("/")
    nvd = db.get(CveScore, numer)
    ubuntu = db.get(CveUbuntu, numer)
    wpis = None
    if dystrybucja and wydanie:
        wpis = db.execute(
            select(CveEntry).where(CveEntry.source == dystrybucja, CveEntry.release == wydanie,
                                   CveEntry.cve == numer,
                                   ~CveEntry.package.contains(_SEP_LINII)).limit(1)
        ).scalar_one_or_none()

    ocena, waga, wektor, zrodlo_oceny = None, None, None, None
    if nvd and nvd.base_score is not None:
        ocena, waga, wektor, zrodlo_oceny = nvd.base_score, nvd.severity, nvd.vector, "NVD"
    elif ubuntu and ubuntu.base_score is not None:
        ocena, waga, wektor, zrodlo_oceny = ubuntu.base_score, ubuntu.severity, ubuntu.vector, "Ubuntu"
    elif wpis and wpis.cvss_score is not None:
        ocena, wektor = wpis.cvss_score, wpis.cvss_vector
        zrodlo_oceny = DOSTAWCY.get(dystrybucja, dystrybucja)
        waga = _waga_cvss(ocena)

    priorytet = None
    if dystrybucja in ("rhel", "msrc") and wpis and wpis.severity:
        priorytet = (DOSTAWCY[dystrybucja], wpis.severity)
    elif ubuntu and ubuntu.priority:
        priorytet = ("Ubuntu", ubuntu.priority.capitalize())
    elif dystrybucja == "debian" and wpis and wpis.severity and wpis.severity != "not yet assigned":
        priorytet = ("Debian", wpis.severity)

    opis = (nvd.summary if nvd else None) or (ubuntu.summary if ubuntu else None)
    if not opis and wpis and dystrybucja != "ubuntu":
        opis = wpis.description

    numery_cwe: list[str] = []
    for zrodlo_cwe in ((nvd.cwe if nvd else None), (wpis.cwe if wpis else None)):
        for n in _NUMER_CWE.findall(zrodlo_cwe or ""):
            if n not in numery_cwe:
                numery_cwe.append(n)
    katalog = {c.id: c for c in db.execute(
        select(CweEntry).where(CweEntry.id.in_(numery_cwe))).scalars()} if numery_cwe else {}
    slabosci = []
    for n in numery_cwe:
        c = katalog.get(n)
        slabosci.append({
            "id": f"CWE-{n}", "name": c.name if c else None,
            "description": c.description if c else None,
            "consequences": (c.consequences or []) if c else [],
            "link": f"https://cwe.mitre.org/data/definitions/{n}.html",
        })

    return {
        "cve": numer,
        "published": nvd.published if nvd else None,
        "base_score": ocena, "severity": waga, "vector": wektor, "score_source": zrodlo_oceny,
        "priority": priorytet,
        "description": opis,
        "advisory": wpis.description if (wpis and dystrybucja == "rhel") else None,
        "fixed_version": wpis.fixed_version if wpis else None,
        "weaknesses": slabosci,
        "link": odnosnik(zrodlo, numer) if dystrybucja else None,
        "distro": {"debian": "Debian", "ubuntu": "Ubuntu", "rhel": "Red Hat",
                   "msrc": "Microsoft"}.get(dystrybucja),
        "nvd_link": ODNOSNIK_NVD.format(cve=numer),
    }

