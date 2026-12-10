"""Słowniki firmowe: działy, lokalizacje, dostawcy.

Wpis słownika jest RZECZĄ, a nie słowem: maszyna wskazuje go odwołaniem, więc
wszystko, co przy nim zapisano - telefon, adres, kanał zgłoszeń - jest w jej
zasięgu. Kopia napisu, która była tu wcześniej, nie mogla nieść niczego.

Zasada pozostaje odwrotna niż w klasycznym słowniku: nie blokujemy wpisania
nowej wartości, tylko ją zapamiętujemy. Wymuszanie wyboru z listy kończy się
tym, że ktoś nie znajduje swojego działu i zostawia pole puste - a wtedy nie ma
ani porządku, ani danych.

Klucz unikalności liczymy z nazwy złożonej do małych liter i bez podwójnych
spacji, więc "Magazyn" wpisany drugi raz jako "magazyn " nie założy drugiego
wpisu. Wyświetlamy pierwszą wersję, jaka wpisał człowiek.
"""
from __future__ import annotations

from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..models import KATEGORIE_SLOWNIKA, Asset, SchematSlownika, WpisSlownika, utcnow
from . import schemat as definicje
from . import wzorzec
from .scoping import TenantContext

MAKS_DLUGOSC = 200

# Co wskazuje wpis danej kategorii. Dział należy do OSOBY, nie do maszyny:
# jedna osoba pracuje w dziale, a sprzęt ma opiekuna - dział wynika stąd.
# Które kolumny maszyny wskazują wpis danej kategorii. Dział nie ma żadnej:
# maszyna nie zna działu wprost, bo dział należy do osoby, która się nią
# opiekuje. Nie znaczy to jednak, że działu nikt nie używa - patrz niżej.
KOLUMNY_ZASOBU: dict[str, tuple[str, ...]] = {
    "osoba": ("owner_id", "uzytkownik_id"),
    "lokalizacja": ("lokalizacja_id",),
    "dostawca": ("dostawca_id",),
    "dzial": (),
}


def znormalizuj(wartosc: str | None) -> str:
    return " ".join((wartosc or "").split()).strip()


def _klucz(wartosc: str) -> str:
    return znormalizuj(wartosc).lower()


def sprawdz_kategorie(kategoria: str) -> str:
    if kategoria not in KATEGORIE_SLOWNIKA:
        raise ValueError(f"nieznana kategoria słownika: {kategoria}")
    return kategoria


# --- schemat ----------------------------------------------------------------

def schemat(db: Session, ctx: TenantContext, kategoria: str) -> definicje.Schemat:
    """Schemat tej firmy; przy pierwszym użyciu kopia wzorca.

    Kopia, nie współdzielenie: od tej chwili schemat należy do firmy i późniejsze
    poprawki wzorca już do niej nie wracają.
    """
    sprawdz_kategorie(kategoria)
    wiersz = db.execute(
        select(SchematSlownika).where(
            SchematSlownika.tenant_id == ctx.tenant_id,
            SchematSlownika.kategoria == kategoria,
        )
    ).scalar_one_or_none()
    if wiersz is not None:
        surowy = dict(wiersz.definicja or {})
        pola = list(surowy.get("pola") or [])
        if pola and not any(p.get("w_etykiecie") for p in pola):
            ile = int(db.execute(select(func.count()).select_from(WpisSlownika).where(
                WpisSlownika.tenant_id == ctx.tenant_id,
                WpisSlownika.kategoria == kategoria,
            )).scalar_one())
            if ile == 0:
                nowy = wzorzec.wzorcowy(kategoria)
            else:
                # Awaryjna zgodność dla firmy, która jednak ma stare dane:
                # zachowujemy pola i wybieramy pierwsze wymagane jako etykietę.
                kandydat = next((p for p in pola if p.get("wymagane")), pola[0])
                kandydat["w_etykiecie"] = True
                surowy["pola"] = pola
                nowy = definicje.Schemat.model_validate(surowy)
            wiersz.definicja = nowy.model_dump()
            wiersz.zmieniony = utcnow()
            wiersz.zmienil = "migracja etykiet słownika"
            return nowy
        return definicje.Schemat.model_validate(wiersz.definicja)

    swiezy = wzorzec.wzorcowy(kategoria)
    try:
        with db.begin_nested():
            db.add(SchematSlownika(tenant_id=ctx.tenant_id, kategoria=kategoria,
                                   definicja=swiezy.model_dump(), zmienil="wzorzec"))
    except IntegrityError:
        # Dwa równoległe żądania mogą założyć schemat naraz - wynik jest ten sam.
        pass
    return swiezy


def zapisz_schemat(db: Session, ctx: TenantContext, kategoria: str,
                   nowy: definicje.Schemat) -> definicje.Schemat:
    """Podmienia schemat firmy. Wywołujący sprawdza uprawnienia."""
    sprawdz_kategorie(kategoria)
    schemat(db, ctx, kategoria)          # gwarantuje istnienie wiersza
    wiersz = db.execute(
        select(SchematSlownika).where(
            SchematSlownika.tenant_id == ctx.tenant_id,
            SchematSlownika.kategoria == kategoria,
        )
    ).scalar_one()
    poprzedni = definicje.Schemat.model_validate(wiersz.definicja)
    nowy.wersja = poprzedni.wersja + 1
    nowy.kategoria = kategoria
    wiersz.definicja = nowy.model_dump()
    wiersz.zmieniony = utcnow()
    wiersz.zmienil = ctx.actor
    return nowy


def uzycie_pola(db: Session, ctx: TenantContext, kategoria: str, klucz: str) -> int:
    """Ile wpisów ma wartość w tym polu.

    Pole z wartościami się nie usuwa - trzeba je najpierw jawnie wyczyścić.
    Ta liczba jest treść komunikatu, który to tłumaczy.
    """
    return int(db.execute(
        select(func.count()).select_from(WpisSlownika).where(
            WpisSlownika.tenant_id == ctx.tenant_id,
            WpisSlownika.kategoria == kategoria,
            WpisSlownika.atrybuty[klucz].isnot(None),
        )
    ).scalar_one())


def wyczysc_pole(db: Session, ctx: TenantContext, kategoria: str, klucz: str) -> int:
    """Usuwa wartości jednego pola ze wszystkich wpisów. Zwraca ile."""
    ile = 0
    for wpis in db.execute(
        select(WpisSlownika).where(
            WpisSlownika.tenant_id == ctx.tenant_id,
            WpisSlownika.kategoria == kategoria,
        )
    ).scalars():
        dane = dict(wpis.atrybuty or {})
        if dane.pop(klucz, None) is not None:
            wpis.atrybuty = dane
            ile += 1
    return ile


# --- wpisy ------------------------------------------------------------------

def zapewnij(db: Session, ctx: TenantContext, kategoria: str,
             wartosc: str | None) -> WpisSlownika | None:
    """Wpis o tej nazwie; tworzy szkic, gdy jeszcze go nie ma.

    To ścieżka "mimochodem" - z formularza maszyny. Pola wymagane są tu
    pomijane celowo: gdyby blokowały, dodanie maszyny od nieznanego dostawcy
    zaczynałoby się od wypełniania jego metryczki i nikt nie wpisałby niczego.
    """
    sprawdz_kategorie(kategoria)
    czysta = znormalizuj(wartosc)[:MAKS_DLUGOSC]
    if not czysta:
        return None

    klucz = _klucz(czysta)
    istniejacy = _wg_klucza(db, ctx, kategoria, klucz)
    if istniejacy is not None:
        return istniejacy

    wpis = WpisSlownika(tenant_id=ctx.tenant_id, kategoria=kategoria, wartosc=czysta,
                        klucz=klucz, atrybuty={}, utworzyl=ctx.actor)
    try:
        # Punkt zapisu, a nie zwykły flush: wycofanie całej transakcji
        # skasowałoby także zmianę, dla której ta wartość powstaje.
        with db.begin_nested():
            db.add(wpis)
    except IntegrityError:
        return _wg_klucza(db, ctx, kategoria, klucz)
    return wpis


def nowy_szkic(db: Session, ctx: TenantContext, kategoria: str) -> WpisSlownika:
    """Pusty rekord do wypełnienia formularzem schematu, bez osobnego pola nazwy."""
    from uuid import uuid4

    sprawdz_kategorie(kategoria)
    znacznik = str(uuid4())
    wpis = WpisSlownika(tenant_id=ctx.tenant_id, kategoria=kategoria,
                        wartosc="Nowy wpis", klucz="szkic:" + znacznik,
                        atrybuty={}, utworzyl=ctx.actor)
    db.add(wpis)
    db.flush()
    return wpis


def _wg_klucza(db: Session, ctx: TenantContext, kategoria: str, klucz: str):
    return db.execute(
        select(WpisSlownika).where(
            WpisSlownika.tenant_id == ctx.tenant_id,
            WpisSlownika.kategoria == kategoria,
            WpisSlownika.klucz == klucz,
        )
    ).scalar_one_or_none()


def wpis(db: Session, ctx: TenantContext, wpis_id: str) -> WpisSlownika | None:
    return db.execute(
        select(WpisSlownika).where(
            WpisSlownika.id == wpis_id, WpisSlownika.tenant_id == ctx.tenant_id
        )
    ).scalar_one_or_none()


def wybierz(db: Session, ctx: TenantContext, kategoria: str,
            wpis_id: str | None) -> WpisSlownika | None:
    """Zamienia wartość selecta na rekord tej firmy i tej kategorii."""
    if not wpis_id:
        return None
    sprawdz_kategorie(kategoria)
    pozycja = db.execute(select(WpisSlownika).where(
        WpisSlownika.id == wpis_id,
        WpisSlownika.tenant_id == ctx.tenant_id,
        WpisSlownika.kategoria == kategoria,
    )).scalar_one_or_none()
    if pozycja is None:
        raise ValueError("wpis spoza firmy lub niewłaściwego słownika")
    return pozycja


def _wartosc_odwolania(db: Session, ctx: TenantContext, pole, identyfikator: str) -> str:
    # Osoba nie jest już przypadkiem szczególnym: to wpis słownika jak każdy
    # inny, więc sprawdzamy go ta sama droga.
    powiazany = db.execute(select(WpisSlownika).where(
        WpisSlownika.id == identyfikator,
        WpisSlownika.tenant_id == ctx.tenant_id,
        WpisSlownika.kategoria == pole.cel,
    )).scalar_one_or_none()
    if powiazany is None:
        raise definicje.BladPola({pole.klucz: "wybierz wpis właściwego słownika"})
    return powiazany.wartosc


def zbuduj_etykiete(db: Session, ctx: TenantContext, opis: definicje.Schemat,
                    dane: dict) -> str:
    czesci: list[str] = []
    for pole in opis.pola_etykiety():
        wartosc = dane.get(pole.klucz)
        if wartosc in (None, "", False):
            continue
        tekst = (_wartosc_odwolania(db, ctx, pole, str(wartosc))
                 if pole.typ == "odwolanie" else str(wartosc))
        if tekst and tekst not in czesci:
            czesci.append(tekst)
    return " · ".join(czesci)[:MAKS_DLUGOSC]


def szczegoly(db: Session, ctx: TenantContext, pozycja: WpisSlownika | None,
              z_kluczem: bool = False) -> list[dict[str, str]]:
    """Czytelne pola rekordu do podglądu, łącznie z nazwami odwołań."""
    if pozycja is None:
        return []
    opis = schemat(db, ctx, pozycja.kategoria)
    wynik: list[dict[str, str]] = []
    for pole in opis.pola:
        wartosc = (pozycja.atrybuty or {}).get(pole.klucz)
        if wartosc in (None, "", False):
            continue
        if pole.typ == "odwolanie":
            try:
                wartosc = _wartosc_odwolania(db, ctx, pole, str(wartosc))
            except definicje.BladPola:
                wartosc = "— brak powiązanego rekordu —"
        elif pole.typ == "logiczna":
            wartosc = "tak" if wartosc else "nie"
        pozycja_opisu = {"etykieta": pole.etykieta, "wartosc": str(wartosc)}
        if z_kluczem:
            pozycja_opisu["klucz"] = pole.klucz
        wynik.append(pozycja_opisu)
    return wynik


def zapisz_wpis(db: Session, ctx: TenantContext, cel: WpisSlownika,
                dane: dict) -> WpisSlownika:
    """Świadoma edycja w karcie słownika - tu pola wymagane obowiązują."""
    opis = schemat(db, ctx, cel.kategoria)
    sprawdzone = definicje.sprawdz(opis, dane, egzekwuj_wymagane=True)
    # Oprócz formatu sprawdzamy istnienie i przynależność każdego odwołania.
    for pole in opis.pola:
        if pole.typ == "odwolanie" and sprawdzone.get(pole.klucz):
            _wartosc_odwolania(db, ctx, pole, str(sprawdzone[pole.klucz]))
    czysta = znormalizuj(zbuduj_etykiete(db, ctx, opis, sprawdzone))
    if not czysta:
        raise definicje.BladPola({"_etykieta": "uzupełnij co najmniej jedno pole używane w etykiecie"})
    klucz = _klucz(czysta)
    kolizja = _wg_klucza(db, ctx, cel.kategoria, klucz)
    if kolizja is not None and kolizja.id != cel.id:
        raise definicje.BladPola({"_etykieta": "taki wpis już istnieje w słowniku"})
    cel.atrybuty = sprawdzone
    cel.wartosc = czysta
    cel.klucz = klucz
    return cel


def wpisy(db: Session, ctx: TenantContext, kategoria: str | None = None) -> list[WpisSlownika]:
    zapytanie = select(WpisSlownika).where(WpisSlownika.tenant_id == ctx.tenant_id)
    if kategoria:
        zapytanie = zapytanie.where(WpisSlownika.kategoria == sprawdz_kategorie(kategoria))
    return list(db.execute(zapytanie.order_by(WpisSlownika.kategoria,
                                              WpisSlownika.wartosc)).scalars())


def podpowiedzi(db: Session, ctx: TenantContext) -> dict[str, list[WpisSlownika]]:
    """Wszystkie kategorie naraz - formularze biorą je razem."""
    wynik: dict[str, list[WpisSlownika]] = {k: [] for k in KATEGORIE_SLOWNIKA}
    for pozycja in wpisy(db, ctx):
        wynik.setdefault(pozycja.kategoria, []).append(pozycja)
    return wynik


def uzycie_wpisu(db: Session, ctx: TenantContext, pozycja: WpisSlownika) -> int:
    """Ile rekordów wskazuje ten wpis - maszyn ORAZ innych wpisów słownika.

    Liczenie samych maszyn pokazywało przy działach zero, mimo że wskazywały
    je osoby i lokalizacje. Dział nie ma własnej kolumny w tabeli maszyn -
    prowadza do niego wyłącznie pola typu "odwolanie" z innych słowników,
    więc pominiecie ich znaczyło, że każdy dział wygląda na nieużywany.
    A od tej liczby zależy, czy ktoś usunie wpis.
    """
    razem = 0
    for kolumna in KOLUMNY_ZASOBU.get(pozycja.kategoria, ()):
        razem += int(db.execute(
            select(func.count()).select_from(Asset).where(
                Asset.tenant_id == ctx.tenant_id, getattr(Asset, kolumna) == pozycja.id
            )
        ).scalar_one())
    razem += _uzycie_w_slownikach(db, ctx, pozycja)
    return razem


def _uzycie_w_slownikach(db: Session, ctx: TenantContext, pozycja: WpisSlownika) -> int:
    """Wpisy innych kategorii, które wskazują ten rekord polem odwołania."""
    razem = 0
    for kategoria in KATEGORIE_SLOWNIKA:
        opis = schemat(db, ctx, kategoria)
        klucze = [p.klucz for p in opis.pola
                  if p.typ == "odwolanie" and p.cel == pozycja.kategoria]
        for klucz in klucze:
            razem += int(db.execute(
                select(func.count()).select_from(WpisSlownika).where(
                    WpisSlownika.tenant_id == ctx.tenant_id,
                    WpisSlownika.kategoria == kategoria,
                    WpisSlownika.atrybuty[klucz].astext == pozycja.id,
                )
            ).scalar_one())
    return razem


def pola_wskazujace(db: Session, ctx: TenantContext, kategoria: str, cel: str):
    """Pola danej kategorii, które prowadza do wpisów kategorii ``cel``.

    Szukamy po SCHEMACIE, a nie po nazwie pola: firma może nazwać je "Biuro"
    i przenieść do innej grupy.
    """
    return [pole for pole in schemat(db, ctx, kategoria).pola
            if pole.typ == "odwolanie" and pole.cel == cel]


def wskazujace(db: Session, ctx: TenantContext, kategoria: str,
               pozycja: WpisSlownika, klucz: str | None = None) -> list[WpisSlownika]:
    """Wpisy danej kategorii, które wskazują ten rekord polem odwołania.

    Pytanie "kto siedzi w tej lokalizacji" zadaje się od strony miejsca,
    a odpowiedź leży przy ludziach. ``klucz`` zawęża wynik do jednego pola -
    bo dwa pola tej samej kategorii mogą znaczyć zupełnie co innego.
    """
    pola = pola_wskazujace(db, ctx, kategoria, pozycja.kategoria)
    if klucz is not None:
        pola = [pole for pole in pola if pole.klucz == klucz]
    if not pola:
        return []
    warunki = [WpisSlownika.atrybuty[pole.klucz].astext == pozycja.id for pole in pola]
    return list(db.execute(
        select(WpisSlownika).where(
            WpisSlownika.tenant_id == ctx.tenant_id,
            WpisSlownika.kategoria == kategoria,
            or_(*warunki),
        ).order_by(WpisSlownika.wartosc)
    ).scalars().all())


def powiazania(db: Session, ctx: TenantContext,
               pozycja: WpisSlownika) -> list[dict]:
    """Kto wskazuje ten rekord - osobno dla KAŻDEGO pola.

    Nie wystarczy podać kategorii. Lokalizacja prowadzi do osoby polem
    "Osoba na miejscu", a osoba do lokalizacji polem "Lokalizacja" - zlanie
    tego w jedną pozycję "Lokalizacje (1)" kazało czytelnikowi zgadywać,
    czym właściwie jest to powiązanie, i wyglądało na błąd.
    """
    wynik = []
    for kategoria in KATEGORIE_SLOWNIKA:
        for pole in pola_wskazujace(db, ctx, kategoria, pozycja.kategoria):
            znalezione = wskazujace(db, ctx, kategoria, pozycja, pole.klucz)
            if znalezione:
                wynik.append({
                    "kategoria": kategoria,
                    "nazwa": KATEGORIE_SLOWNIKA[kategoria],
                    "pole": pole.etykieta,
                    "klucz": pole.klucz,
                    "ile": len(znalezione),
                    "przyklady": znalezione[:5],
                })
    return wynik


def usun(db: Session, ctx: TenantContext, wpis_id: str) -> WpisSlownika | None:
    """Kasuje wpis. Maszyny tracą odwołanie (ON DELETE SET NULL).

    Odwrotnie niż przed przebudową: wpis nie jest już samą podpowiedzią, więc
    jego usunięcie faktycznie odpina go od maszyn. Wywołujący pokazuje, ilu
    maszyn to dotyczy, zanim spyta o potwierdzenie.
    """
    pozycja = wpis(db, ctx, wpis_id)
    if pozycja is None:
        return None
    db.execute(delete(WpisSlownika).where(WpisSlownika.id == pozycja.id))
    return pozycja


def wg_roli(db: Session, ctx: TenantContext, kategoria: str, pozycja: WpisSlownika | None,
            rola: str) -> str | None:
    """Wartość pola pełniącego wskazaną rolę.

    Funkcje pytają o ROLE, nie o nazwę pola: dzięki temu zmiana etykiety na
    "E-mail serwisu" niczego nie psuje. Gdy roli nie pełni żadne pole, funkcja
    dostaje None i mówi o tym wprost, zamiast działać po cichu blednie.
    """
    if pozycja is None:
        return None
    pole = schemat(db, ctx, kategoria).wg_roli(rola)
    if pole is None:
        return None
    wartosc = (pozycja.atrybuty or {}).get(pole.klucz)
    return str(wartosc) if wartosc not in (None, "") else None
