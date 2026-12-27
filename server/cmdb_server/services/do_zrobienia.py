"""Do zrobienia: sprawy ze wszystkich firm konta na jednej liscie.

Pulpit pokazuje jedna firme naraz, wiec zapelniony dysk u jednego klienta
widac dopiero po przelaczeniu sie na niego. Tu zbieramy to, co portal juz wie
z helpdesku, raportow agentow i monitorowania, i odpowiadamy na jedno pytanie:
czym zajac sie najpierw.

Sprawa nie jest zapisywana w bazie. Wynika ze stanu danych w chwili patrzenia,
wiec znika sama, gdy przyczyna ustapi. W bazie lezy tylko odlozenie.

Zakres firm wyznaczaja te same funkcje, co reszte panelu: ``firmy_konta`` dla
maszyn i uslug, ``firmy_technika`` dla zgloszen.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (
    LIFECYCLE_AKTYWNY,
    STAN_AWARIA,
    STAN_OSTRZEZENIE,
    STATUS_OCZEKUJE,
    STATUS_ZAMKNIETE,
    STATUSY_ZGLOSZENIA,
    ZRODLO_AGENT,
    Asset,
    AssetCurrentReport,
    MonitorUslugi,
    OdlozonaSprawa,
    PodatnosciFirmy,
    PortalUser,
    ProgiSpraw,
    Tenant,
    Zgloszenie,
    as_utc,
    utcnow,
)
from . import helpdesk, monitoring, ustawienia
from .auth import firmy_konta

log = logging.getLogger(__name__)

RODZAJE = {
    "zgloszenia": "Zgłoszenia",
    "dyski": "Dyski",
    "maszyny": "Maszyny",
    "luki": "Bezpieczeństwo",
    "uslugi": "Usługi",
}

# Obowiazuja, dopoki administrator nie zapisze wlasnych (/admin/progi).
# Cisza maszyny krotsza niz dwa tygodnie to zwykle urlop: lista spraw, ktora
# w swieta puchnie o pol floty, przestaje byc czytana.
PROGI_DOMYSLNE = {
    "dysk_uwaga": 90,
    "dysk_pilne": 95,
    "dni_ciszy_maszyny": 14,
    "dni_bez_restartu": 30,
    "dni_ciszy_zgloszenia": 3,
}
MIN_DYSK = 50
MAKS_DNI = 365
# Na ile dni wolno odlozyc sprawe.
ODLOZENIA = {1: "do jutra", 7: "na tydzień"}
GODZINA_POWROTU = time(5, 0)


@dataclass(frozen=True)
class Sprawa:
    klucz: str
    rodzaj: str
    pilna: bool
    tytul: str
    opis: str
    firma: Tenant
    adres: str
    przycisk: str
    od: datetime | None = None
    szczegoly: list[tuple[str, object]] = field(default_factory=list)
    procent: float | None = None


def odmiana(liczba: int, jedna: str, kilka: str, wiele: str) -> str:
    """1 sprawa, 2 sprawy, 5 spraw."""
    if liczba == 1:
        return jedna
    if 2 <= liczba % 10 <= 4 and not 12 <= liczba % 100 <= 14:
        return kilka
    return wiele


def _w_firmie(firma: Tenant, cel: str) -> str:
    """Adres strony, ktora istnieje tylko w kontekscie firmy tej sprawy."""
    return "/switch-tenant?" + urlencode({"slug": firma.slug, "dalej": cel})


def _dni(od: datetime, teraz: datetime) -> int:
    return (teraz - as_utc(od)).days


# --- progi ------------------------------------------------------------------

class BladProgow(ValueError):
    pass


def progi(db: Session) -> ProgiSpraw:
    """Zapisane progi albo domyslne (wtedy obiekt nie nalezy do sesji)."""
    return db.get(ProgiSpraw, 1) or ProgiSpraw(id=1, **PROGI_DOMYSLNE)


def zapisz_progi(db: Session, wartosci: dict[str, int]) -> None:
    """Sprawdza i zapisuje progi. Commit nalezy do wolajacego."""
    uwaga, pilne = wartosci["dysk_uwaga"], wartosci["dysk_pilne"]
    if not MIN_DYSK <= uwaga <= pilne <= 100:
        raise BladProgow(
            f"Progi dysku muszą być od {MIN_DYSK} do 100%, a pilny nie niższy od zwykłego.")
    if any(not 0 <= wartosci[p] <= MAKS_DNI for p in PROGI_DOMYSLNE if p.startswith("dni_")):
        raise BladProgow(f"Liczba dni musi być od 0 do {MAKS_DNI}.")
    db.execute(
        insert(ProgiSpraw).values(id=1, **wartosci)
        .on_conflict_do_update(index_elements=["id"], set_=wartosci))


# --- zrodla -----------------------------------------------------------------

def _zgloszenia(db: Session, firmy: dict[str, Tenant], teraz: datetime,
                prog: ProgiSpraw) -> list[Sprawa]:
    """Jedno zgloszenie to najwyzej jedna sprawa - liczy sie najpilniejszy powod.

    "Oczekuje" pomijamy w calosci: ruch nalezy do klienta. Status ustawia
    sie sam po wyslaniu odpowiedzi i sam znika, gdy klient odpisze.
    """
    if not firmy:
        return []
    czekaja = helpdesk.czekaja_na_odpowiedz(db, list(firmy))
    wynik = []
    for z in db.execute(
        select(Zgloszenie).where(
            Zgloszenie.tenant_id.in_(firmy),
            Zgloszenie.status.not_in((STATUS_OCZEKUJE, STATUS_ZAMKNIETE)))
    ).scalars():
        cisza = _dni(z.ostatnia_aktywnosc, teraz)
        if z.id in czekaja:
            # Znacznik czasu w kluczu: nowa wiadomosc klienta ma przywrocic
            # sprawe, ktora ktos odlozyl przed jej nadejsciem.
            klucz = f"czeka:{z.id}:{int(as_utc(z.ostatnia_aktywnosc).timestamp())}"
            pilna, powod = True, "Klient czeka na odpowiedź"
            opis = "Ostatnie słowo należy do klienta."
        elif prog.dni_ciszy_zgloszenia and cisza >= prog.dni_ciszy_zgloszenia:
            klucz, pilna = f"cisza:{z.id}", False
            powod = f"Cisza od {cisza} dni"
            opis = "Zgłoszenie jest po naszej stronie, ale nic się w nim nie dzieje."
        elif z.technik_id is None:
            klucz, pilna = f"bez-technika:{z.id}", False
            powod, opis = "Nikt się tym nie zajmuje", "Zgłoszenie nie ma przypisanego technika."
        else:
            continue
        technik = (z.technik.full_name or z.technik.email) if z.technik else "nieprzypisany"
        wynik.append(Sprawa(
            klucz=klucz, rodzaj="zgloszenia", pilna=pilna, tytul=f"{powod}: {z.temat}",
            opis=opis, firma=firmy[z.tenant_id], od=z.ostatnia_aktywnosc,
            adres=f"/helpdesk/zgloszenie/{z.id}", przycisk="Otwórz zgłoszenie",
            szczegoly=[("Numer", z.numer_pelny),
                       ("Zgłasza", z.zglaszajacy_nazwa or z.zglaszajacy_email),
                       ("Status", STATUSY_ZGLOSZENIA[z.status]), ("Technik", technik)],
        ))
    return wynik


def _najpelniejszy(wolumeny) -> dict | None:
    if not isinstance(wolumeny, list):
        return None
    znane = [w for w in wolumeny
             if isinstance(w, dict) and isinstance(w.get("used_percent"), (int, float))]
    return max(znane, key=lambda w: w["used_percent"], default=None)


def _start_systemu(maszyna: Asset) -> datetime | None:
    try:
        return as_utc(datetime.fromisoformat(
            str((maszyna.facts or {}).get("last_boot")).replace("Z", "+00:00")))
    except ValueError:
        return None


def _maszyny(db: Session, firmy: dict[str, Tenant], teraz: datetime,
             prog: ProgiSpraw) -> list[Sprawa]:
    # Z raportu bierzemy sama liste wolumenow. Caly raport to setki pakietow
    # i procesow na maszyne, a tu czytamy wszystkie firmy naraz.
    wolumeny = AssetCurrentReport.payload["hardware"]["storage"]["logical_disks"]
    wynik = []
    for m, dyski in db.execute(
        select(Asset, wolumeny)
        .outerjoin(AssetCurrentReport, AssetCurrentReport.asset_id == Asset.id)
        .where(Asset.tenant_id.in_(firmy), Asset.zrodlo == ZRODLO_AGENT,
               Asset.lifecycle == LIFECYCLE_AKTYWNY, Asset.is_active.is_(True))
    ).all():
        firma = firmy[m.tenant_id]
        wspolne = {"firma": firma, "adres": _w_firmie(firma, f"/assets/{m.id}"),
                   "przycisk": "Otwórz maszynę"}
        opis_maszyny = [("Maszyna", m.hostname), ("System", m.os_name or "nieznany")]

        dni_ciszy = prog.dni_ciszy_maszyny or PROGI_DOMYSLNE["dni_ciszy_maszyny"]
        godzin = max(dni_ciszy * 24, ustawienia.prog_bez_kontaktu(firma))
        if m.last_seen and teraz - as_utc(m.last_seen) > timedelta(hours=godzin):
            # Dane milczacej maszyny sa stare, wiec o dysku i restarcie nic
            # pewnego nie wiemy - zostaje sama cisza, o ile ktos chce ja widziec.
            if not prog.dni_ciszy_maszyny:
                continue
            wynik.append(Sprawa(
                klucz=f"cisza-maszyny:{m.id}", rodzaj="maszyny", pilna=False,
                tytul=f"{m.hostname} milczy od {_dni(m.last_seen, teraz)} dni",
                opis="Sprawdź, czy maszyna jest jeszcze używana. Jeśli nie, wycofaj ją z ewidencji.",
                od=m.last_seen, szczegoly=[*opis_maszyny, ("Ostatni kontakt", m.last_seen)],
                **wspolne))
            continue

        dysk = _najpelniejszy(dyski)
        if dysk and dysk["used_percent"] >= prog.dysk_uwaga:
            procent = float(dysk["used_percent"])
            wynik.append(Sprawa(
                klucz=f"dysk:{m.id}", rodzaj="dyski", pilna=procent >= prog.dysk_pilne,
                tytul=f"Dysk {dysk.get('mount') or ''} prawie pełny na {m.hostname}".replace("  ", " "),
                opis="Przy pełnym dysku przestają działać aktualizacje i zapis danych.",
                od=m.last_seen, procent=procent,
                szczegoly=[*opis_maszyny, ("Zajęte", f"{procent:.0f}%"),
                           ("Wolne", _rozmiar(dysk.get("free_bytes"))),
                           ("Pojemność", _rozmiar(dysk.get("size_bytes")))],
                **wspolne))

        start = _start_systemu(m)
        if start and prog.dni_bez_restartu and _dni(start, teraz) >= prog.dni_bez_restartu:
            wynik.append(Sprawa(
                klucz=f"restart:{m.id}", rodzaj="maszyny", pilna=False,
                tytul=f"{m.hostname} bez restartu od {_dni(start, teraz)} dni",
                opis="Część aktualizacji systemu działa dopiero po ponownym uruchomieniu.",
                od=start, szczegoly=[*opis_maszyny, ("Ostatni start", start)], **wspolne))
    return wynik


def _rozmiar(bajty) -> str:
    return f"{bajty / 1024 ** 3:.0f} GB" if isinstance(bajty, (int, float)) else "nieznane"


def _luki(db: Session, firmy: dict[str, Tenant]) -> list[Sprawa]:
    wynik = []
    for p in db.execute(
        select(PodatnosciFirmy).where(
            PodatnosciFirmy.tenant_id.in_(firmy), PodatnosciFirmy.powazne > 0)
    ).scalars():
        firma, ile = firmy[p.tenant_id], p.powazne
        slowo = odmiana(ile, "maszyna", "maszyny", "maszyn")
        wynik.append(Sprawa(
            klucz=f"luki:{firma.id}", rodzaj="luki", pilna=False,
            tytul=f"{ile} {slowo} z poważnymi lukami do załatania",
            opis="Są gotowe poprawki. Pulpit firmy pokazuje, od której maszyny zacząć.",
            firma=firma, adres=_w_firmie(firma, "/"), przycisk="Pokaż maszyny", od=p.policzono,
            szczegoly=[("Poważne luki", f"{ile} {slowo}"),
                       ("Wszystkie podatne", p.maszyn), ("Policzono", p.policzono)],
        ))
    return wynik


def _uslugi(db: Session, firmy: dict[str, Tenant], teraz: datetime) -> list[Sprawa]:
    wynik = []
    for u in db.execute(
        select(MonitorUslugi).where(
            MonitorUslugi.tenant_id.in_(firmy), MonitorUslugi.aktywny.is_(True))
    ).scalars():
        certyfikat, dni = monitoring.stan_certyfikatu(u, teraz), monitoring.dni_do_konca(u, teraz)
        brak = monitoring.bez_wykonawcy(u)
        if brak or monitoring.milczy(u, teraz):
            # Bez pomiaru nie wolno twierdzic, ze usluga dziala albo nie.
            powod, pilna = "nikt nie sprawdza", False
            opis = f"Nie wiadomo, czy działa: {brak or 'agent przestał przysyłać wyniki'}."
        elif u.stan_dostepnosci == STAN_AWARIA:
            powod, pilna, opis = "nie odpowiada", True, u.ostatni_blad or "Kolejne sprawdzenia nieudane."
        elif certyfikat in (STAN_AWARIA, STAN_OSTRZEZENIE):
            pilna = certyfikat == STAN_AWARIA
            if dni is not None and dni < 0:
                powod, opis = "certyfikat wygasł", "Programy klientów pokazują ostrzeżenie."
            elif dni is None or (u.weryfikuj_lancuch and u.cert_zaufany is False):
                powod, opis = "certyfikat jest niezaufany", u.cert_blad or "Programy pokażą ostrzeżenie."
            else:
                powod = f"certyfikat wygasa za {dni} {odmiana(dni, 'dzień', 'dni', 'dni')}"
                opis = "Po tym terminie programy klientów zaczną pokazywać ostrzeżenia."
        elif u.stan_dostepnosci == STAN_OSTRZEZENIE:
            powod, pilna, opis = "działa niestabilnie", False, u.ostatni_blad or "Część sprawdzeń nieudana."
        else:
            continue
        firma = firmy[u.tenant_id]
        wynik.append(Sprawa(
            klucz=f"usluga:{u.id}:{powod.split(' za ')[0]}", rodzaj="uslugi", pilna=pilna,
            tytul=f"{u.nazwa}: {powod}", opis=opis, firma=firma,
            adres=_w_firmie(firma, f"/monitoring/{u.id}"), przycisk="Otwórz usługę",
            od=u.ostatnia_zmiana_stanu,
            szczegoly=[("Usługa", u.nazwa), ("Adres", f"{u.host}:{u.port}"),
                       ("Ostatnie sprawdzenie", u.ostatnie_sprawdzenie)],
        ))
    return wynik


# --- lista ------------------------------------------------------------------

def firmy_listy(db: Session, user: PortalUser) -> list[Tenant]:
    return [f for f in firmy_konta(db, user) if f.is_active]


def zbierz(db: Session, user: PortalUser) -> list[Sprawa]:
    """Wszystkie sprawy konta, takze odlozone. Od najpilniejszych."""
    teraz = utcnow()
    firmy = {f.id: f for f in firmy_listy(db, user)}
    if not firmy:
        return []
    prog = progi(db)
    z_helpdesku = set(helpdesk.firmy_technika(db, user))
    sprawy = [
        *_zgloszenia(db, {k: f for k, f in firmy.items() if k in z_helpdesku}, teraz, prog),
        *_uslugi(db, firmy, teraz),
        *_maszyny(db, firmy, teraz, prog),
        *_luki(db, firmy),
    ]
    kolejnosc = list(RODZAJE)
    # W obrebie rodzaju najpierw to, co trwa najdluzej, a przy dyskach -
    # najpelniejszy.
    sprawy.sort(key=lambda s: (
        not s.pilna, kolejnosc.index(s.rodzaj), -(s.procent or 0),
        as_utc(s.od) if s.od else teraz, s.klucz,
    ))
    return sprawy


def odlozone(db: Session, user: PortalUser) -> dict[str, datetime]:
    return dict(db.execute(
        select(OdlozonaSprawa.klucz, OdlozonaSprawa.do)
        .where(OdlozonaSprawa.user_id == user.id, OdlozonaSprawa.do > utcnow())
    ).all())


def odloz(db: Session, user: PortalUser, klucz: str, dni: int) -> None:
    """Chowa sprawe temu kontu do rana. Innym technikom zostaje na liscie."""
    strefa = ZoneInfo(get_settings().kopie_strefa)
    dzien = utcnow().astimezone(strefa).date() + timedelta(days=dni)
    do = datetime.combine(dzien, GODZINA_POWROTU, tzinfo=strefa).astimezone(timezone.utc)
    # Przy okazji sprzatamy to, co juz wrocilo na liste.
    db.execute(delete(OdlozonaSprawa).where(
        OdlozonaSprawa.user_id == user.id, OdlozonaSprawa.do <= utcnow()))
    db.execute(
        insert(OdlozonaSprawa).values(user_id=user.id, klucz=klucz, do=do)
        .on_conflict_do_update(index_elements=["user_id", "klucz"], set_={"do": do}))


def przywroc(db: Session, user: PortalUser, klucz: str) -> None:
    db.execute(delete(OdlozonaSprawa).where(
        OdlozonaSprawa.user_id == user.id, OdlozonaSprawa.klucz == klucz))


# --- podatnosci firm --------------------------------------------------------

def zapisz_podatnosci(db: Session) -> None:
    """Liczy podatne maszyny kazdej firmy na zapas.

    Porownanie pakietow calej floty z kanalami trwa i zajmuje pamiec, wiec
    robi to raz na godzine petla podatnosci w jednym procesie, a nie kazde
    otwarcie listy.
    """
    from . import pulpit

    wynik = pulpit.najbardziej_podatne(db, None, odswiez=True)
    db.execute(delete(PodatnosciFirmy))
    for tenant_id, liczby in wynik["wedlug_firmy"].items():
        db.add(PodatnosciFirmy(tenant_id=tenant_id, maszyn=liczby["maszyn"],
                               powazne=liczby["powazne"], policzono=wynik["policzono"]))
    db.commit()
    log.info("podatnosci policzone dla %d firm", len(wynik["wedlug_firmy"]))
