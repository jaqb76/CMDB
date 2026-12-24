"""Harmonogram kopii zapasowych ustawiany w panelu.

Kopia, o ktorej uruchomienie trzeba zadbac na hoscie, przepada przy pierwszych
przenosinach serwera: wpis w cronie nie jest czescia instalacji i nikt nie
zauwaza jego braku. Dlatego harmonogram lezy w bazie, a pilnuje go sam portal.

Serwer chodzi w kilku workerach i kazdy ma wlasna petle. Kopie robi ten, ktory
dostanie blokade doradcza Postgresa; reszta pomija obieg. Po zdobyciu blokady
warunek sprawdzamy drugi raz, bo inny worker mogl wlasnie skonczyc.
"""
from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import SessionLocal, engine
from ..models import HarmonogramKopii, as_utc, utcnow
from . import kopie

log = logging.getLogger(__name__)

KLUCZ_BLOKADY = 0x434D424B  # "CMBK"
ODSTEP_SEKUND = 60

# Nieudana kopia (brak miejsca, chwilowy klopot z baza) ponawia sie co godzine,
# a nie co minute - i nie dopiero nastepnej nocy.
PONOWIENIE = timedelta(hours=1)

DNI_TYGODNIA = ("poniedziałek", "wtorek", "środa", "czwartek", "piątek", "sobota", "niedziela")
MAKS_DZIENNYCH = 60
MAKS_TYGODNIOWYCH = 52


class BladHarmonogramu(ValueError):
    """Ustawienia, ktorych nie da sie przyjac."""


def strefa() -> ZoneInfo:
    return ZoneInfo(get_settings().kopie_strefa)


def wczytaj(db: Session) -> HarmonogramKopii:
    """Harmonogram; przy pierwszym uzyciu zaklada domyslny (codziennie 3:00).

    Kilka workerow moze zakladac go naraz, stad ON CONFLICT zamiast db.add.
    """
    wpis = db.get(HarmonogramKopii, 1)
    if wpis is None:
        ustawienia = get_settings()
        db.execute(insert(HarmonogramKopii).values(
            id=1, wlaczony=True, dni="0123456", godzina="03:00", dzien_tygodniowy=6,
            dziennych=ustawienia.kopie_dziennych, tygodniowych=ustawienia.kopie_tygodniowych,
            obowiazuje_od=utcnow(),
        ).on_conflict_do_nothing(index_elements=["id"]))
        db.commit()
        wpis = db.get(HarmonogramKopii, 1)
    return wpis


def zapisz(
    db: Session, *, wlaczony: bool, dni: list[int], godzina: str,
    dzien_tygodniowy: int, dziennych: int, tygodniowych: int,
) -> HarmonogramKopii:
    """Sprawdza i zapisuje ustawienia. Commit nalezy do wolajacego."""
    wybrane = sorted(set(dni))
    if not wybrane or any(d not in range(7) for d in wybrane):
        raise BladHarmonogramu("Wybierz co najmniej jeden dzień tygodnia.")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", godzina):
        raise BladHarmonogramu("Podaj godzinę w postaci GG:MM.")
    if not 1 <= dziennych <= MAKS_DZIENNYCH:
        raise BladHarmonogramu(f"Kopii dziennych może być od 1 do {MAKS_DZIENNYCH}.")
    if not 0 <= tygodniowych <= MAKS_TYGODNIOWYCH:
        raise BladHarmonogramu(f"Kopii tygodniowych może być od 0 do {MAKS_TYGODNIOWYCH}.")
    if dzien_tygodniowy not in range(7) or (tygodniowych and dzien_tygodniowy not in wybrane):
        raise BladHarmonogramu(
            "Dzień kopii tygodniowej musi być jednym z dni, w które robimy kopie."
        )

    wpis = wczytaj(db)
    wpis.wlaczony = wlaczony
    wpis.dni = "".join(str(d) for d in wybrane)
    wpis.godzina = godzina
    wpis.dzien_tygodniowy = dzien_tygodniowy
    wpis.dziennych = dziennych
    wpis.tygodniowych = tygodniowych
    # Terminy sprzed zapisu nie obowiazuja: przestawienie na godzine, ktora
    # dzis juz minela, nie ma uruchamiac kopii w srodku dnia pracy.
    wpis.obowiazuje_od = utcnow()
    return wpis


# --- terminy ----------------------------------------------------------------

def _termin(wpis: HarmonogramKopii, chwila: datetime, przesuniecie: int) -> datetime | None:
    """Termin w dniu odleglym o tyle dni od ``chwila``, w UTC. None w dzien wolny."""
    dzien = chwila.astimezone(strefa()).date() + timedelta(days=przesuniecie)
    if str(dzien.weekday()) not in wpis.dni:
        return None
    lokalnie = datetime.combine(dzien, time.fromisoformat(wpis.godzina), tzinfo=strefa())
    return lokalnie.astimezone(timezone.utc)


def nastepny_termin(wpis: HarmonogramKopii, teraz: datetime) -> datetime | None:
    if not wpis.wlaczony:
        return None
    terminy = (_termin(wpis, teraz, i) for i in range(8))
    return next((t for t in terminy if t and t > teraz), None)


def zalegly_termin(wpis: HarmonogramKopii, teraz: datetime) -> datetime | None:
    """Termin, ktory minal i nie ma jeszcze kopii. None, gdy nie ma nic do roboty.

    Termin, ktory wypadl podczas przerwy w pracy serwera, tez jest zalegly -
    kopie nadrabiamy po starcie, zamiast czekac do nastepnej nocy.
    """
    if not wpis.wlaczony:
        return None
    terminy = (_termin(wpis, teraz, -i) for i in range(8))
    termin = next((t for t in terminy if t and t <= teraz), None)
    if termin is None or termin <= as_utc(wpis.obowiazuje_od):
        return None
    if wpis.ostatni_sukces and as_utc(wpis.ostatni_sukces) >= termin:
        return None
    proba = as_utc(wpis.ostatnia_proba)
    if proba and proba >= termin and teraz - proba < PONOWIENIE:
        return None
    return termin


def najdluzsza_przerwa_godzin(wpis: HarmonogramKopii) -> int:
    """Ile godzin moze minac miedzy kopiami, gdy harmonogram dziala jak trzeba."""
    dni = [int(d) for d in wpis.dni]
    return 24 * max(
        nastepny - dzien for dzien, nastepny in zip(dni, [*dni[1:], dni[0] + 7])
    )


# --- wykonanie --------------------------------------------------------------

def wykonaj(autor: str, termin: datetime | None = None) -> kopie.Kopia:
    """Kopia wedlug harmonogramu, z rotacja i odnotowaniem wyniku.

    Rodzaj wynika z dnia TERMINU, a nie z dnia wykonania: niedzielna kopia
    nadrobiona w poniedzialek nadal jest tygodniowa.
    """
    with SessionLocal() as db:
        wpis = wczytaj(db)
        wpis.ostatnia_proba = utcnow()
        dzien = (termin or utcnow()).astimezone(strefa()).weekday()
        tygodniowa = wpis.tygodniowych > 0 and dzien == wpis.dzien_tygodniowy
        dziennych, tygodniowych = wpis.dziennych, wpis.tygodniowych
        # Bez otwartej transakcji na czas zrzutu - ten trwa minuty.
        db.commit()

    try:
        kopia = kopie.utworz("tygodniowa" if tygodniowa else "dzienna", autor=autor)
        kopie.rotuj(dziennych=dziennych, tygodniowych=tygodniowych)
        kopie.usun_resztki_sprawdzen()
    except Exception as blad:
        with SessionLocal() as db:
            wczytaj(db).ostatni_blad = str(blad)[:500] or type(blad).__name__
            db.commit()
        raise

    with SessionLocal() as db:
        wpis = wczytaj(db)
        wpis.ostatni_sukces = utcnow()
        wpis.ostatni_blad = None
        db.commit()
    return kopia


def przebieg() -> kopie.Kopia | None:
    """Jeden obieg. None, gdy nie ma czego robic albo robi to inny worker."""
    with SessionLocal() as db:
        if zalegly_termin(wczytaj(db), utcnow()) is None:
            return None

    with engine.connect() as conn:
        if not conn.execute(
            text("SELECT pg_try_advisory_lock(:klucz)"), {"klucz": KLUCZ_BLOKADY}
        ).scalar():
            return None
        try:
            conn.commit()
            with SessionLocal() as db:
                termin = zalegly_termin(wczytaj(db), utcnow())
            return wykonaj("harmonogram", termin) if termin else None
        finally:
            conn.execute(text("SELECT pg_advisory_unlock(:klucz)"), {"klucz": KLUCZ_BLOKADY})
            conn.commit()


async def petla() -> None:
    """Zadanie w tle uruchamiane przy starcie serwera."""
    while True:
        try:
            await asyncio.sleep(ODSTEP_SEKUND)
            kopia = await asyncio.to_thread(przebieg)
            if kopia:
                log.info("harmonogram kopii: gotowa %s", kopia.nazwa)
        except asyncio.CancelledError:
            raise
        except Exception as blad:
            log.error("harmonogram kopii: kopia nie powstala: %s", blad)
