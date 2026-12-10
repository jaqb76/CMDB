"""Rodzaje sprzętu jako słownik i pola właściwe dla rodzaju.

Rodzaj przestaje być stała lista w kodzie: firma dokłada "Projektor" albo
"UPS" bez czekania na wydanie serwera. Każdy rodzaj niesie przy tym własny
zestaw pól, bo monitor opisuje się przekątna, a przełącznik liczba portów -
jeden wspólny zestaw dla wszystkiego oznaczałby, że przy monitorze wisi
dwadzieścia pustych rubryk, a pusta rubryka przestaje odróżniać
"nie wpisano" od "nie dotyczy".

Podział na dwie warstwy jest tu istotny:

* **wspólne** - numer seryjny, gwarancja, lokalizacja, dostawca, opiekun.
  Zostają kolumnami tabeli, bo stoją na nich wykrywanie duplikatów, raport
  gwarancyjny i zestawienia. Muszą znaczyć to samo w każdej firmie.
* **właściwe dla rodzaju** - opisane schematem, trzymane w jednej kolumnie
  JSONB przy sprzęcie.

Klucz rodzaju jest jego tożsamością: leżą po nim wpisy sprzętu, a piec z nich
rozpoznają relacje. Etykietę zmienia się dowolnie, klucza nigdy.
"""
from __future__ import annotations

import logging

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..models import Asset, SchematSlownika, WpisSlownika, utcnow
from . import schemat as definicje
from . import slowniki, wzorzec
from .scoping import TenantContext

log = logging.getLogger(__name__)

KATEGORIA = "rodzaj"


def _klucz_wpisu(wpis: WpisSlownika) -> str:
    return str((wpis.atrybuty or {}).get("klucz_rodzaju") or "").strip()


def zapewnij_startowe(db: Session, ctx: TenantContext) -> None:
    """Zakłada rodzaje wzorcowe, gdy firma nie ma jeszcze żadnego.

    Klucze muszą zgadzać się z tymi, które leżą już przy sprzęcie - inaczej
    istniejące maszyny zostałyby bez rozpoznawalnego rodzaju.
    """
    slowniki.schemat(db, ctx, KATEGORIA)
    ile = db.execute(select(func.count()).select_from(WpisSlownika).where(
        WpisSlownika.tenant_id == ctx.tenant_id, WpisSlownika.kategoria == KATEGORIA
    )).scalar_one()
    if ile:
        return
    for klucz, nazwa in wzorzec.RODZAJE_STARTOWE:
        wpis = WpisSlownika(
            tenant_id=ctx.tenant_id, kategoria=KATEGORIA, wartosc=nazwa,
            klucz=nazwa.casefold(),
            atrybuty={"nazwa": nazwa, "klucz_rodzaju": klucz},
            utworzyl="wzorzec",
        )
        try:
            with db.begin_nested():
                db.add(wpis)
        except IntegrityError:
            continue


def zapewnij_rodzaj(db: Session, tenant_id: str, klucz: str) -> None:
    """Dokłada wzorcowy rodzaj firmie, która ma już słownik, ale bez tego klucza.

    Startowe rodzaje powstają raz, przy pierwszym użyciu - rodzaj dodany do
    wzorca później (np. "magazyn" dla Cepha) nie trafiłby do istniejących firm
    i sprzęt pokazywałby surowy klucz zamiast nazwy. Firma bez słownika dostanie
    go w całości przy zapewnij_startowe.
    """
    nazwa = dict(wzorzec.RODZAJE_STARTOWE).get(klucz)
    wpisy = db.execute(select(WpisSlownika).where(
        WpisSlownika.tenant_id == tenant_id, WpisSlownika.kategoria == KATEGORIA)).scalars().all()
    if nazwa is None or not wpisy or any(_klucz_wpisu(w) == klucz for w in wpisy):
        return
    try:
        with db.begin_nested():
            db.add(WpisSlownika(tenant_id=tenant_id, kategoria=KATEGORIA, wartosc=nazwa, klucz=nazwa.casefold(),
                                atrybuty={"nazwa": nazwa, "klucz_rodzaju": klucz}, utworzyl="wzorzec"))
    except IntegrityError:
        log.warning("rodzaj %s: firma ma już wpis o nazwie %r z innym kluczem", klucz, nazwa)


def wszystkie(db: Session, ctx: TenantContext) -> list[WpisSlownika]:
    zapewnij_startowe(db, ctx)
    return slowniki.wpisy(db, ctx, KATEGORIA)


def etykiety(db: Session, ctx: TenantContext) -> dict[str, str]:
    """Klucz rodzaju -> nazwa widoczna dla człowieka."""
    return {_klucz_wpisu(w): w.wartosc for w in wszystkie(db, ctx) if _klucz_wpisu(w)}


def wpis_rodzaju(db: Session, ctx: TenantContext, klucz: str) -> WpisSlownika | None:
    if not klucz:
        return None
    return next((w for w in wszystkie(db, ctx) if _klucz_wpisu(w) == klucz), None)


def uzycie(db: Session, ctx: TenantContext, klucz: str) -> int:
    """Ile sprzętu ma ten rodzaj. Rodzaju w użyciu nie wolno usunąć."""
    if not klucz:
        return 0
    return int(db.execute(select(func.count()).select_from(Asset).where(
        Asset.tenant_id == ctx.tenant_id, Asset.typ == klucz
    )).scalar_one())


# --- pola właściwe dla rodzaju ----------------------------------------------

def schemat_pol(db: Session, ctx: TenantContext, klucz: str) -> definicje.Schemat:
    """Zestaw pól tego rodzaju; przy pierwszym użyciu kopia wzorca."""
    if not klucz:
        return definicje.Schemat(kategoria=definicje.KATEGORIA_SPRZETU, pola=[])
    wiersz = db.execute(select(SchematSlownika).where(
        SchematSlownika.tenant_id == ctx.tenant_id,
        SchematSlownika.kategoria == definicje.KATEGORIA_SPRZETU,
        SchematSlownika.rodzaj == klucz,
    )).scalar_one_or_none()
    if wiersz is not None:
        return definicje.Schemat.model_validate(wiersz.definicja)

    swiezy = wzorzec.wzorcowe_pola_rodzaju(klucz)
    try:
        with db.begin_nested():
            db.add(SchematSlownika(
                tenant_id=ctx.tenant_id, kategoria=definicje.KATEGORIA_SPRZETU,
                rodzaj=klucz, definicja=swiezy.model_dump(), zmienil="wzorzec"))
    except IntegrityError:
        pass
    return swiezy


def zapisz_schemat_pol(db: Session, ctx: TenantContext, klucz: str,
                       nowy: definicje.Schemat) -> definicje.Schemat:
    schemat_pol(db, ctx, klucz)          # gwarantuje istnienie wiersza
    wiersz = db.execute(select(SchematSlownika).where(
        SchematSlownika.tenant_id == ctx.tenant_id,
        SchematSlownika.kategoria == definicje.KATEGORIA_SPRZETU,
        SchematSlownika.rodzaj == klucz,
    )).scalar_one()
    poprzedni = definicje.Schemat.model_validate(wiersz.definicja)
    nowy.kategoria = definicje.KATEGORIA_SPRZETU
    nowy.wersja = poprzedni.wersja + 1
    wiersz.definicja = nowy.model_dump()
    wiersz.zmieniony = utcnow()
    wiersz.zmienil = ctx.actor
    return nowy


def uzycie_pola(db: Session, ctx: TenantContext, klucz_rodzaju: str, klucz: str) -> int:
    """Ile sprzętu ma wartość w tym polu - pola z wartościami się nie usuwa."""
    return int(db.execute(select(func.count()).select_from(Asset).where(
        Asset.tenant_id == ctx.tenant_id,
        Asset.typ == klucz_rodzaju,
        Asset.atrybuty[klucz].isnot(None),
    )).scalar_one())


def wyczysc_pole(db: Session, ctx: TenantContext, klucz_rodzaju: str, klucz: str) -> int:
    ile = 0
    for sprzet in db.execute(select(Asset).where(
        Asset.tenant_id == ctx.tenant_id, Asset.typ == klucz_rodzaju
    )).scalars():
        dane = dict(sprzet.atrybuty or {})
        if dane.pop(klucz, None) is not None:
            sprzet.atrybuty = dane
            ile += 1
    return ile


# --- wartości przy sprzęcie -------------------------------------------------

def zapisz_atrybuty(db: Session, ctx: TenantContext, sprzet: Asset, dane: dict) -> dict:
    """Sprawdza i zapisuje pola właściwe dla rodzaju tego sprzętu.

    Wartości pól, które do bieżącego rodzaju nie należą, ZOSTAJĄ nietknięte.
    Zmiana rodzaju ma je ukryć, a nie skasować - powrót do poprzedniego
    rodzaju ma je odzyskać.
    """
    opis = schemat_pol(db, ctx, sprzet.typ or "")
    sprawdzone = definicje.sprawdz(opis, dane, egzekwuj_wymagane=True)
    zachowane = {k: v for k, v in (sprzet.atrybuty or {}).items()
                 if opis.pole(k) is None}
    sprzet.atrybuty = {**zachowane, **sprawdzone}
    return sprawdzone


def ukryte_przy_zmianie(db: Session, ctx: TenantContext, sprzet: Asset,
                        nowy_rodzaj: str) -> list[str]:
    """Etykiety pól, które po zmianie rodzaju znikną z widoku.

    Wartości zostają w bazie - ostrzeżenie ma powiedzieć, ile ich jest,
    żeby zmiana rodzaju nie wyglądała na skasowanie danych.
    """
    if not sprzet.atrybuty or (sprzet.typ or "") == nowy_rodzaj:
        return []
    stary = schemat_pol(db, ctx, sprzet.typ or "")
    nowy = schemat_pol(db, ctx, nowy_rodzaj)
    return [pole.etykieta for pole in stary.pola
            if sprzet.atrybuty.get(pole.klucz) not in (None, "", [])
            and nowy.pole(pole.klucz) is None]


def widoczne(db: Session, ctx: TenantContext, sprzet: Asset) -> list[dict[str, str]]:
    """Pola rodzaju z wartościami - do pokazania na karcie sprzętu."""
    opis = schemat_pol(db, ctx, sprzet.typ or "")
    wynik: list[dict[str, str]] = []
    for pole in opis.pola:
        wartosc = (sprzet.atrybuty or {}).get(pole.klucz)
        if wartosc in (None, "", []):
            continue
        if pole.typ == "logiczna":
            wartosc = "tak" if wartosc else "nie"
        wynik.append({"klucz": pole.klucz, "etykieta": pole.etykieta,
                      "wartosc": str(wartosc)})
    return wynik
