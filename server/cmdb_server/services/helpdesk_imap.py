"""Odbieranie poczty helpdesku przez IMAP.

Jeden obieg to: połącz, weź nieprzeczytane, przerób każda wiadomość osobno,
oznacz ją jako obsłużona. Każda wiadomość dostaje własną transakcję - awaria
przy dziesiątej nie może cofnąć dziewięciu wcześniejszych zgłoszeń.

Wiadomości nie kasujemy nigdy. Helpdesk czyta cudzą skrzynkę i jedyne, co
w niej zmienia, to znacznik "przeczytana" albo przeniesienie do folderu -
obie rzeczy odwracalne.

Serwer produkcyjny działa w kilku procesach roboczych i każdy uruchamia ten
sam kod, więc obieg bierze blokadę doradcza Postgresa: bez niej dwa procesy
pobrałyby te sama wiadomość i założyły dwa zgłoszenia.
"""
from __future__ import annotations

import asyncio
import imaplib
import logging
import ssl

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..db import SessionLocal, engine
from ..models import HelpdeskUstawienia
from . import helpdesk_poczta as poczta

log = logging.getLogger(__name__)

# Inna niż blokada schematu i niż blokada raportów - te trzy rzeczy nie mogą
# się nawzajem blokować.
KLUCZ_BLOKADY = 0x434D4448  # "CMDH"

LIMIT_SEKUND = 60
# Ile wiadomości bierzemy w jednym obiegu. Skrzynka po tygodniu przestoju ma
# ich tysiące, a obieg ma się skończyć, zanim ruszy następny.
LIMIT_WIADOMOSCI = 200


class BladOdbioru(RuntimeError):
    """Nie udało się pobrać poczty."""


def ustawienia(db: Session) -> HelpdeskUstawienia | None:
    wpis = db.get(HelpdeskUstawienia, "helpdesk")
    if wpis is None or not wpis.aktywne or not wpis.imap_host:
        return None
    return wpis


def _polaczenie(konfiguracja: HelpdeskUstawienia):
    kontekst = ssl.create_default_context()
    if konfiguracja.imap_szyfrowanie == "ssl":
        return imaplib.IMAP4_SSL(
            konfiguracja.imap_host, konfiguracja.imap_port,
            timeout=LIMIT_SEKUND, ssl_context=kontekst,
        )
    polaczenie = imaplib.IMAP4(
        konfiguracja.imap_host, konfiguracja.imap_port, timeout=LIMIT_SEKUND
    )
    if konfiguracja.imap_szyfrowanie == "starttls":
        polaczenie.starttls(ssl_context=kontekst)
    return polaczenie


def _zaloguj(polaczenie, konfiguracja: HelpdeskUstawienia):
    from . import sekrety

    haslo = sekrety.odszyfruj(konfiguracja.imap_haslo_szyfr)
    if konfiguracja.imap_uzytkownik and konfiguracja.imap_haslo_szyfr and not haslo:
        raise BladOdbioru("nie mogę odczytać zapisanego hasła IMAP - wpisz je ponownie")
    if konfiguracja.imap_uzytkownik and haslo:
        polaczenie.login(konfiguracja.imap_uzytkownik, haslo)


def _obsluz(polaczenie, konfiguracja: HelpdeskUstawienia, identyfikator: bytes) -> None:
    """Znaczy wiadomość jako obsłużona - zgodnie z ustawieniem skrzynki.

    Robimy to PO zapisaniu wiadomości w bazie. Odwrotna kolejność gubiłaby
    zgłoszenia przy awarii między jednym a drugim: wiadomość przeczytana,
    a nigdzie jej nie ma.
    """
    if konfiguracja.imap_po_pobraniu == "nic":
        return
    if konfiguracja.imap_po_pobraniu == "przenies" and konfiguracja.imap_folder_docelowy:
        polaczenie.copy(identyfikator, konfiguracja.imap_folder_docelowy)
        polaczenie.store(identyfikator, "+FLAGS", "\\Deleted")
        polaczenie.expunge()
        return
    polaczenie.store(identyfikator, "+FLAGS", "\\Seen")


def pobierz(db: Session) -> dict:
    """Jeden obieg pobierania. Zwraca licznik tego, co zrobił."""
    konfiguracja = ustawienia(db)
    if konfiguracja is None:
        return {"pominiete": "skrzynka helpdesku nie jest skonfigurowana"}

    from . import helpdesk_wysylka

    wynik = {"pobrane": 0, "nowe": 0, "dopisane": 0, "nierozpoznane": 0, "zignorowane": 0}
    try:
        polaczenie = _polaczenie(konfiguracja)
    except (imaplib.IMAP4.error, OSError, ssl.SSLError) as blad:
        return _zapisz_blad(db, konfiguracja, f"{type(blad).__name__}: {blad}")

    try:
        _zaloguj(polaczenie, konfiguracja)
        polaczenie.select(konfiguracja.imap_folder or "INBOX")
        stan, dane = polaczenie.search(None, "UNSEEN")
        if stan != "OK":
            return _zapisz_blad(db, konfiguracja, f"IMAP SEARCH: {stan}")

        identyfikatory = (dane[0] or b"").split()[:LIMIT_WIADOMOSCI]
        for identyfikator in identyfikatory:
            stan, tresc = polaczenie.fetch(identyfikator, "(RFC822)")
            if stan != "OK" or not tresc or not isinstance(tresc[0], tuple):
                log.warning("helpdesk: nie udało się pobrać wiadomości %s", identyfikator)
                continue

            wiadomosc = poczta.przeczytaj(tresc[0][1])
            try:
                kwalifikacja = poczta.przyjmij(db, wiadomosc)
                if (kwalifikacja.decyzja == poczta.DECYZJA_NOWE
                        and kwalifikacja.zgloszenie is not None
                        and helpdesk_wysylka.potwierdzenie_nalezne(
                            db, kwalifikacja.zgloszenie,
                            automat=wiadomosc.automat, tresc_maila=wiadomosc.tresc)):
                    helpdesk_wysylka.wyslij_potwierdzenie(db, kwalifikacja.zgloszenie)
                db.commit()
            except Exception:
                # Jedna wadliwa wiadomość nie może zatrzymać skrzynki: cofamy
                # ją, zostawiamy nieprzeczytana i idziemy dalej. Wróci
                # w następnym obiegu, a w dzienniku zostaje ślad.
                db.rollback()
                log.exception("helpdesk: wiadomość %s nie została przyjęta", wiadomosc.message_id)
                continue

            wynik["pobrane"] += 1
            wynik[{
                poczta.DECYZJA_NOWE: "nowe",
                poczta.DECYZJA_DOPISZ: "dopisane",
                poczta.DECYZJA_NIEROZPOZNANA: "nierozpoznane",
                poczta.DECYZJA_ZIGNORUJ: "zignorowane",
            }[kwalifikacja.decyzja]] += 1

            try:
                _obsluz(polaczenie, konfiguracja, identyfikator)
            except (imaplib.IMAP4.error, OSError) as blad:
                # Wiadomość jest już w bazie; nieoznaczona wróci w kolejnym
                # obiegu i zostanie rozpoznana jako duplikat po Message-ID.
                log.warning("helpdesk: nie oznaczyłem wiadomości %s: %s", identyfikator, blad)
    except (imaplib.IMAP4.error, OSError, ssl.SSLError, BladOdbioru) as blad:
        return _zapisz_blad(db, konfiguracja, f"{type(blad).__name__}: {blad}")
    finally:
        try:
            polaczenie.close()
        except (imaplib.IMAP4.error, OSError):
            pass
        try:
            polaczenie.logout()
        except (imaplib.IMAP4.error, OSError):
            pass

    konfiguracja.ostatnie_pobranie = _teraz()
    konfiguracja.ostatni_blad = None
    db.commit()
    if wynik["pobrane"]:
        log.info("helpdesk: pobrano %d wiadomości %s", wynik["pobrane"], wynik)
    return wynik


def _teraz():
    from ..models import utcnow

    return utcnow()


def _zapisz_blad(db: Session, konfiguracja: HelpdeskUstawienia, opis: str) -> dict:
    """Błąd ma być widoczny w panelu, a nie tylko w dzienniku.

    Skrzynka, która przestała się logować, wygląda z panelu identycznie jak
    skrzynka, do której nikt nie napisał - i to jest najgorszy rodzaj awarii
    helpdesku: cichy.
    """
    konfiguracja.ostatni_blad = opis[:2000]
    db.commit()
    log.error("helpdesk: odbiór poczty nie powiódł się: %s", opis)
    return {"blad": opis}


# --- obieg w tle ------------------------------------------------------------

def przebieg() -> dict | None:
    """Jeden obieg z blokadą. None, gdy pocztę odbiera właśnie inny proces."""
    with engine.connect() as polaczenie:
        przejete = bool(polaczenie.execute(
            text("SELECT pg_try_advisory_lock(:klucz)"), {"klucz": KLUCZ_BLOKADY}
        ).scalar())
        if not przejete:
            return None
        try:
            polaczenie.commit()
            with SessionLocal() as db:
                return pobierz(db)
        finally:
            polaczenie.execute(
                text("SELECT pg_advisory_unlock(:klucz)"), {"klucz": KLUCZ_BLOKADY}
            )
            polaczenie.commit()


def odstep_sekund() -> int:
    """Co ile sprawdzać skrzynkę. Ustawienie firmy, z rozsądnym dolnym progiem."""
    with SessionLocal() as db:
        konfiguracja = db.get(HelpdeskUstawienia, "helpdesk")
        if konfiguracja is None:
            return 120
        return max(30, konfiguracja.imap_interwal_sekund)


async def petla() -> None:
    """Zadanie w tle uruchamiane przy starcie serwera."""
    while True:
        try:
            await asyncio.sleep(await asyncio.to_thread(odstep_sekund))
            await asyncio.to_thread(przebieg)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Pętla ma przeżyć każdy błąd: helpdesk bez odbioru poczty
            # przestaje być helpdeskiem.
            log.exception("helpdesk: obieg odbioru poczty przerwany błędem")
            await asyncio.sleep(60)
