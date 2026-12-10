"""Ograniczanie prób logowania do panelu.

Tokeny agentów miały limit prób od początku, panel nie miał żadnego - a to
on jest jedynym miejscem, gdzie zgadywanie hasła ma sens. Serwer wystawiony
do internetu dostaje stały ruch skanerów, więc brak limitu jest zaproszeniem.

Stan trzymamy w bazie, nie w pamięci procesu. Serwer produkcyjny działa
w kilku procesach roboczych, więc licznik w pamięci dawałby tylokrotnie więcej
prób, ile jest procesów, a restart zerowałby go doszczętnie.

Blokujemy dwie rzeczy naraz: konto (chroni hasło konkretnego użytkownika)
oraz adres, z którego przychodzą próby (chroni przed rozproszeniem po wielu
kontach). Wystarczy jedna z nich, żeby odmówić.
"""
from __future__ import annotations

import logging
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import BlokadaLogowania, as_utc, utcnow

log = logging.getLogger(__name__)

# Po ilu godzinach bez żadnej próby licznik przestaje być aktualny. Bez tego
# trzy pomyłki rozłożone na pół roku kończyłyby się blokada konta.
OKNO_GODZIN = 12


def _klucze(email: str, ip: str) -> list[str]:
    return [f"konto:{(email or '').strip().lower()[:300]}", f"ip:{(ip or 'nieznany')[:300]}"]


def zablokowane_do(db: Session, email: str, ip: str):
    """Do kiedy logowanie jest zablokowane, albo None."""
    teraz = utcnow()
    wpisy = db.execute(
        select(BlokadaLogowania).where(BlokadaLogowania.klucz.in_(_klucze(email, ip)))
    ).scalars().all()

    najdalsza = None
    for wpis in wpisy:
        do_kiedy = as_utc(wpis.blokada_do)
        if do_kiedy and do_kiedy > teraz:
            najdalsza = do_kiedy if najdalsza is None else max(najdalsza, do_kiedy)
    return najdalsza


def odnotuj_niepowodzenie(db: Session, email: str, ip: str, prog: int, godziny: int):
    """Zlicza nieudana probe i w razie potrzeby zakłada blokadę."""
    teraz = utcnow()
    zalozona = None

    for klucz in _klucze(email, ip):
        wpis = db.get(BlokadaLogowania, klucz)
        if wpis is None:
            wpis = BlokadaLogowania(klucz=klucz, licznik=0)
            db.add(wpis)
        else:
            ostatnia = as_utc(wpis.ostatnia_proba)
            if ostatnia and teraz - ostatnia > timedelta(hours=OKNO_GODZIN):
                # Próby sprzed dawna nie świadczą o ataku - liczymy od nowa.
                wpis.licznik = 0

        wpis.licznik += 1
        wpis.ostatnia_proba = teraz
        if wpis.licznik >= prog:
            wpis.blokada_do = teraz + timedelta(hours=godziny)
            wpis.licznik = 0
            zalozona = wpis.blokada_do
            log.warning("blokada logowania dla %s do %s", klucz, wpis.blokada_do)

    db.commit()
    return zalozona


def wyczysc(db: Session, email: str, ip: str) -> None:
    """Kasuje licznik i blokadę po udanym logowaniu."""
    db.execute(delete(BlokadaLogowania).where(BlokadaLogowania.klucz.in_(_klucze(email, ip))))
    db.commit()


def odblokuj(db: Session, email: str | None = None, ip: str | None = None,
             wszystko: bool = False) -> int:
    """Zdejmuje blokadę logowania. Używane przez administratora z wiersza poleceń.

    Blokada ma nieprzyjemna właściwość: kto zna adres e-mail administratora,
    może go zablokować trzema błędami hasłami. Musi więc istnieć droga
    wyjścia, która nie wymaga czekania do końca blokady.

    Blokujemy konto ORAZ adres, więc administrator, który pomylił hasło trzy
    razy u siebie, ma założone obie - zdjęcie samego konta nic mu nie da.
    Stąd możliwość wskazania jednego, drugiego albo wyczyszczenia wszystkiego.
    """
    if wszystko:
        usuniete = db.execute(delete(BlokadaLogowania)).rowcount
    else:
        klucze = []
        if email:
            klucze.append(f"konto:{email.strip().lower()[:300]}")
        if ip:
            klucze.append(f"ip:{ip.strip()[:300]}")
        if not klucze:
            return 0
        usuniete = db.execute(
            delete(BlokadaLogowania).where(BlokadaLogowania.klucz.in_(klucze))
        ).rowcount
    db.commit()
    return usuniete or 0
