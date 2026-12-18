"""Wykrywanie zasobow, ktore wygladaja na te sama maszyne.

Najczestsza przyczyna to klonowanie maszyn wirtualnych: kopia dziedziczy
UUID z SMBIOS, wiec zglasza sie pod tym samym identyfikatorem. Agent odrzuca
znane wartosci smieciowe wpisywane seryjnie przez producentow, ale kopii
zrobionej z dzialajacego systemu nie da sie odroznic po samym UUID.

Sygnalem sa wiec cechy, ktore w normalnej sytuacji sa niepowtarzalne:
numer seryjny obudowy i adresy sprzetowe kart sieciowych. Nie kasujemy
niczego automatycznie - to raport dla czlowieka, a rozwiazaniem jest
wycofanie jednego z zasobow.
"""
from __future__ import annotations

from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import LIFECYCLE_AKTYWNY, Asset, AuditLog


def znajdz_duplikaty(db: Session, tenant_id: str) -> list[dict]:
    """Grupy zasobow tej samej firmy o wspolnej cesze niepowtarzalnej."""
    maszyny = db.execute(
        select(Asset).where(
            Asset.tenant_id == tenant_id, Asset.lifecycle == LIFECYCLE_AKTYWNY
        )
    ).scalars().all()

    wedlug_cechy: dict[tuple[str, str], list[Asset]] = defaultdict(list)
    for maszyna in maszyny:
        numer = (maszyna.serial_number or "").strip()
        if numer:
            wedlug_cechy[("numer seryjny", numer)].append(maszyna)
        for mak in set((maszyna.facts or {}).get("mac_addresses") or []):
            if mak:
                wedlug_cechy[("adres MAC", str(mak).upper())].append(maszyna)

    grupy: list[dict] = []
    juz_zgloszone: set[frozenset] = set()
    for (rodzaj, wartosc), zasoby in wedlug_cechy.items():
        if len(zasoby) < 2:
            continue
        # Ta sama para maszyn moze miec wspolny i numer seryjny, i adres MAC -
        # zglaszamy ja raz, z pierwsza znaleziona przyczyna.
        klucz = frozenset(z.id for z in zasoby)
        if klucz in juz_zgloszone:
            continue
        juz_zgloszone.add(klucz)
        grupy.append(
            {
                "rodzaj": rodzaj,
                "wartosc": wartosc,
                "maszyny": sorted(zasoby, key=lambda z: z.hostname),
            }
        )

    grupy.sort(key=lambda g: (g["rodzaj"], g["wartosc"]))
    return grupy


# --- ten sam machine-id, inna maszyna ----------------------------------------
#
# Ostrzezenie o dwoch maszynach z tym samym machine-id.
#
# Agent identyfikuje maszyne po machine-id (/etc/machine-id, UUID plyty).
# Klon maszyny wirtualnej zrobiony bez jego wyczyszczenia ma ten sam
# identyfikator co oryginal - jego rejestracja przejmuje wtedy rekord
# oryginalu: zmienia mu nazwe i uniewaznia poswiadczenie, przez co oryginal
# przestaje raportowac. Z zewnatrz wyglada to jak "ktos usunal serwer".
#
# Odroznienie klonu od ponownej instalacji agenta na tej samej maszynie nie
# jest pewne, wiec rejestracji nie blokujemy. Sygnalem jest inna nazwa
# maszyny przy tym samym machine-id - wtedy zapisujemy ostrzezenie w audycie
# i pokazujemy je przy maszynie, dopoki ktos nie potwierdzi, ze to sprawdzil.
# Zmiana nazwy hosta tez je wywola; to swiadomie wybrany falszywy alarm,
# tanszy niz przegapiony klon.
#
# Stan ostrzezenia trzymamy w dzienniku audytu (zgloszenie i potwierdzenie
# to dwa zdarzenia) - nie potrzeba nowej kolumny, a slad, kto i kiedy
# uznal sprawe za wyjasniona, zostaje z definicji.

AKCJA_DUPLIKAT = "agent.duplikat_machine_id"
AKCJA_SPRAWDZONY = "agent.duplikat_machine_id_sprawdzony"


def _krotka_nazwa(nazwa: str | None) -> str:
    # Porownujemy sama nazwe hosta: "mx2" i "mx2.firma.pl" to ta sama maszyna,
    # a wielkosc liter zalezy od systemu (Windows podaje wielkimi).
    return (nazwa or "").strip().lower().split(".")[0]


def inna_nazwa(asset: Asset, nowa_nazwa: str | None) -> bool:
    """Czy rejestracja z ta nazwa wskazuje na inna maszyne niz zapisana."""
    stara, nowa = _krotka_nazwa(asset.hostname), _krotka_nazwa(nowa_nazwa)
    return bool(stara) and bool(nowa) and stara != nowa


def otwarte(db: Session, tenant_id: str, asset_ids: list[str] | None = None) -> dict[str, AuditLog]:
    """asset_id -> najnowsze ostrzezenie, ktorego nikt pozniej nie potwierdzil."""
    zapytanie = select(AuditLog).where(
        AuditLog.tenant_id == tenant_id,
        AuditLog.action.in_((AKCJA_DUPLIKAT, AKCJA_SPRAWDZONY)),
    )
    if asset_ids is not None:
        if not asset_ids:
            return {}
        zapytanie = zapytanie.where(AuditLog.detail["asset_id"].astext.in_(asset_ids))
    wynik: dict[str, AuditLog] = {}
    for wpis in db.execute(zapytanie.order_by(AuditLog.created_at)).scalars():
        asset_id = (wpis.detail or {}).get("asset_id")
        if not asset_id:
            continue
        if wpis.action == AKCJA_DUPLIKAT:
            wynik[asset_id] = wpis
        else:
            wynik.pop(asset_id, None)
    return wynik
