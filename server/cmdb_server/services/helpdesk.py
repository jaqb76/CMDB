"""Helpdesk: firmy, domeny, numeracja i zgłoszenia.

Jedna skrzynka pocztowa obsługuje wszystkich klientów, więc o tym, czyje jest
zgłoszenie, decyduje domena nadawcy - a dopiero firma nadaje numer. Ta
kolejność jest tu wymuszona konstrukcyjnie: numer powstaje wyłącznie w
``nadaj_numer`` i wyłącznie dla wskazanej firmy.

Moduł celowo nie wie nic o poczcie ani o HTTP. Odbiór IMAP i wysyłka SMTP
korzystają z tych funkcji, ale nie odwrotnie - dzięki temu regule "domena ->
firma -> numer" da się sprawdzić testem bez serwera pocztowego.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from ..models import (
    STATUS_NOWE,
    STATUS_ZAMKNIETE,
    WPIS_DO_KLIENTA,
    WPIS_OD_KLIENTA,
    WPIS_SYSTEM,
    WPIS_WEWNETRZNY,
    Asset,
    CzasPracy,
    HelpdeskDomena,
    HelpdeskDostep,
    HelpdeskFirma,
    NumerPoprzedniZgloszenia,
    PortalUser,
    Tenant,
    WpisSlownika,
    WpisZgloszenia,
    Zgloszenie,
    ZgloszenieSprzet,
    utcnow,
)


class BladHelpdesku(RuntimeError):
    """Błąd, którego treść można pokazać użytkownikowi."""


# Znacznik numeru w temacie: "Re: [BON-123] Nie działa drukarka".
# Skrót ma 2-8 znaków, bo z jednej litery nie da się zrobić czytelnego numeru,
# a osiem to już nie skrót.
WZORZEC_NUMERU = re.compile(r"\[([A-Za-z]{2,8})-(\d{1,9})\]")


# --- domeny -----------------------------------------------------------------

def normalizuj_domene(domena: str) -> str:
    """Domena do postaci porównywalnej: małe litery, bez spacji i kropki na końcu."""
    czysta = (domena or "").strip().lower().rstrip(".")
    if czysta.startswith("@"):
        czysta = czysta[1:]
    return czysta


def domena_adresu(email: str) -> str:
    """Sama domena z adresu. Pusty napis, gdy adres jest bez sensu."""
    _, _, domena = (email or "").strip().lower().rpartition("@")
    return normalizuj_domene(domena)


def wlasciciel_domeny(db: Session, domena: str) -> HelpdeskDomena | None:
    czysta = normalizuj_domene(domena)
    if not czysta:
        return None
    return db.execute(
        select(HelpdeskDomena).where(HelpdeskDomena.domena == czysta)
    ).scalar_one_or_none()


def firma_dla_adresu(db: Session, email: str) -> Tenant | None:
    """Firma wskazana przez domenę nadawcy. None, gdy domeny nikt nie zgłosił."""
    wpis = wlasciciel_domeny(db, domena_adresu(email))
    return None if wpis is None else db.get(Tenant, wpis.tenant_id)


def obca_firma_adresu(db: Session, email: str, tenant_id: str) -> Tenant | None:
    """Firma, do której należy domena adresu, gdy to NIE jest wskazana firma.

    Służy zgłoszeniom zakładanym ręcznie: tam firmę wybiera technik, a nie
    domena, więc da się wpisać adres z cudzej domeny. Taka pomyłka nie zostaje
    w jednym zgłoszeniu - odpowiedź z tego adresu wróci poczta i założy sprawę
    tej drugiej firmie, więc lepiej zatrzymać ją przy zakładaniu.

    Adres z domeny, której nikt nie zgłosił (prywatna skrzynka pracownika),
    nie jest pomyłka - zwracamy None i zgłoszenie powstaje.
    """
    firma = firma_dla_adresu(db, email)
    return None if firma is None or firma.id == tenant_id else firma


def dodaj_domene(db: Session, tenant_id: str, domena: str, dodal: str | None = None) -> HelpdeskDomena:
    """Przypisuje domenę do firmy.

    Ta sama domena nie może należeć do dwóch firm - inaczej nie dałoby się
    powiedzieć, czyje jest zgłoszenie. Błąd podaje firmę, do której domena już należy:
    samo „zajęta” bez wskazania kto ją zajął zmusza do szukania po tabelach.
    """
    czysta = normalizuj_domene(domena)
    if not czysta or "." not in czysta:
        raise BladHelpdesku(f"'{domena}' nie wygląda na domenę")

    istniejaca = wlasciciel_domeny(db, czysta)
    if istniejaca is not None:
        if istniejaca.tenant_id == tenant_id:
            return istniejaca
        wlasciciel = db.get(Tenant, istniejaca.tenant_id)
        nazwa = wlasciciel.name if wlasciciel else istniejaca.tenant_id
        raise BladHelpdesku(f"domena {czysta} należy już do firmy {nazwa}")

    wpis = HelpdeskDomena(tenant_id=tenant_id, domena=czysta, dodal=dodal)
    db.add(wpis)
    db.flush()
    return wpis


def domeny_firmy(db: Session, tenant_id: str) -> list[HelpdeskDomena]:
    return list(db.execute(
        select(HelpdeskDomena)
        .where(HelpdeskDomena.tenant_id == tenant_id)
        .order_by(HelpdeskDomena.domena)
    ).scalars())


# --- firmy i numeracja ------------------------------------------------------

def proponuj_skrot(nazwa: str) -> str:
    """Skrót firmy z jej nazwy: LKS z "LKS", BON z "Bongo", GLO z "Gloria".

    Ogonki zdejmujemy, bo skrót idzie w temacie maila i w numerze zgłoszenia -
    a te przechodzą przez systemy, które z "Ł" robią znak zapytania.
    """
    bez_ogonkow = unicodedata.normalize("NFKD", nazwa or "")
    # Polskie "ł" nie ma postaci rozłożonej, więc NFKD go nie ruszy.
    bez_ogonkow = bez_ogonkow.replace("ł", "l").replace("Ł", "L")
    litery = [z for z in bez_ogonkow.upper() if z.isascii() and z.isalnum()]
    skrot = "".join(litery[:3])
    return skrot or "HD"


def zapewnij_firme(
    db: Session, tenant: Tenant, skrot: str | None = None
) -> HelpdeskFirma:
    """Włącza firmę do helpdesku, nadając jej skrót numeru.

    Skrót jest unikalny w całym systemie. Gdy proponowany jest zajęty,
    doklejamy cyfrę - dwie firmy o podobnych nazwach zdarzają się często,
    a numer musi wskazywać jedna.
    """
    wpis = db.get(HelpdeskFirma, tenant.id)
    if wpis is not None:
        return wpis

    kandydat = (skrot or proponuj_skrot(tenant.name)).strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{2,8}", kandydat):
        raise BladHelpdesku(
            f"skrót '{kandydat}' musi mieć 2-8 znaków, same litery lub cyfry bez ogonków"
        )

    ostateczny, licznik = kandydat, 1
    while db.execute(
        select(HelpdeskFirma).where(HelpdeskFirma.skrot == ostateczny)
    ).scalar_one_or_none() is not None:
        licznik += 1
        ostateczny = f"{kandydat[:6]}{licznik}"

    wpis = HelpdeskFirma(tenant_id=tenant.id, skrot=ostateczny)
    db.add(wpis)
    db.flush()
    return wpis


def numer_pelny(skrot: str, numer: int) -> str:
    return f"{skrot}-{numer}"


def nadaj_numer(db: Session, tenant_id: str) -> tuple[int, str]:
    """Kolejny numer firmy. Jedyne miejsce, w którym numer powstaje.

    Zwiększenie i odczyt idą jednym UPDATE ... RETURNING, więc dwa procesy
    odbierające pocztę równocześnie nie nadadzą tego samego numeru dwom
    zgłoszeniom - drugi czeka na blokadę wiersza, nie na uprzejmość pierwszego.
    """
    wiersz = db.execute(
        update(HelpdeskFirma)
        .where(HelpdeskFirma.tenant_id == tenant_id)
        .values(licznik=HelpdeskFirma.licznik + 1)
        .returning(HelpdeskFirma.skrot, HelpdeskFirma.licznik)
    ).one_or_none()
    if wiersz is None:
        raise BladHelpdesku("firma nie jest włączona do helpdesku")
    skrot, numer = wiersz
    return numer, numer_pelny(skrot, numer)


def rozpoznaj_numer(temat: str | None) -> str | None:
    """Numer zgłoszenia z tematu maila, w postaci "BON-123"."""
    if not temat:
        return None
    trafienie = WZORZEC_NUMERU.search(temat)
    if trafienie is None:
        return None
    return f"{trafienie.group(1).upper()}-{int(trafienie.group(2))}"


def znajdz_po_numerze(db: Session, numer: str | None) -> Zgloszenie | None:
    """Zgłoszenie po obecnym numerze, a gdy go nie ma - po numerze sprzed przeniesienia."""
    if not numer:
        return None
    numer = numer.strip().upper()
    zgloszenie = db.execute(
        select(Zgloszenie).where(Zgloszenie.numer_pelny == numer)
    ).scalar_one_or_none()
    if zgloszenie is not None:
        return zgloszenie
    return db.execute(
        select(Zgloszenie)
        .join(NumerPoprzedniZgloszenia, NumerPoprzedniZgloszenia.zgloszenie_id == Zgloszenie.id)
        .where(NumerPoprzedniZgloszenia.numer_pelny == numer)
    ).scalar_one_or_none()


def numery_poprzednie(db: Session, zgloszenie_id: str) -> list[str]:
    """Dawne numery zgłoszenia, od najstarszego."""
    return list(db.execute(
        select(NumerPoprzedniZgloszenia.numer_pelny)
        .where(NumerPoprzedniZgloszenia.zgloszenie_id == zgloszenie_id)
        .order_by(NumerPoprzedniZgloszenia.utworzono)
    ).scalars())


# --- dostęp techników -------------------------------------------------------

def prowadzi_helpdesk(user: PortalUser) -> bool:
    """Czy konto zarządza helpdeskiem: domenami, skrzynka i dostępami techników.

    Robi to superadmin i tylko on. Nadanie technikowi firmy jest jednocześnie
    otwarciem mu kartoteki tej firmy w CMDB, więc nie może tego zrobić nikt,
    kto sam nie ma prawa przekraczać granicy firm - a administrator firmy
    ("operator" w słowniku CMDB) go nie ma.
    """
    return bool(user.is_superadmin)


def firmy_technika(db: Session, user: PortalUser) -> list[str]:
    """Identyfikatory firm, które technik obsługuje.

    Superadmin dostaje wszystkie firmy, bo prowadzi cały helpdesk. Zwykle konto
    portalu bez żadnego dostępu helpdeskowego dostaje pustą listę - a nie
    swoją własną firmę: dostęp do panelu firmy nie jest tym samym co prawo do
    czytania jej zgłoszeń.
    """
    if prowadzi_helpdesk(user):
        return list(db.execute(select(Tenant.id).where(Tenant.is_active.is_(True))).scalars())
    return list(db.execute(
        select(HelpdeskDostep.tenant_id).where(HelpdeskDostep.user_id == user.id)
    ).scalars())


def ma_dostep(db: Session, user: PortalUser, tenant_id: str) -> bool:
    if prowadzi_helpdesk(user):
        return True
    return db.execute(
        select(HelpdeskDostep.id).where(
            HelpdeskDostep.user_id == user.id,
            HelpdeskDostep.tenant_id == tenant_id,
        )
    ).scalar_one_or_none() is not None


def nadaj_dostep(db: Session, user_id: str, tenant_id: str, nadal: str | None = None) -> HelpdeskDostep:
    """Przydziela kontu firmę helpdesku.

    Dwa rodzaje kont odmawiają przyjęcia firmy, bo nic by z niej nie miały:
    superadmin obsługuje już wszystkie, a audytor globalny nie zapisuje nigdzie
    (odbiera mu to tenant_context_for). Nadanie firmy audytorowi wyglądałoby
    jak nadanie uprawnień technika, a nie dawałoby ich wcale - lepiej odmówić
    i powiedzieć, co zrobić zamiast tego.
    """
    konto = db.get(PortalUser, user_id)
    if konto is None:
        raise BladHelpdesku("nie znaleziono konta")
    if konto.is_superadmin:
        raise BladHelpdesku(
            f"{konto.email} jest superadminem i obsługuje wszystkie firmy — "
            "nie trzeba mu ich nadawać."
        )
    if konto.is_global_viewer:
        raise BladHelpdesku(
            f"{konto.email} jest audytorem globalnym i niczego nie zmienia w firmach. "
            "Zmień najpierw rodzaj konta na technika helpdesku."
        )
    if konto.tenant_id:
        # Konto firmy pracuje w swojej jednej firmie. Dołożenie mu firm
        # helpdeskowych dawałoby konto o dwóch różnych źródłach uprawnień -
        # i nie dałoby się powiedzieć, czym ono właściwie jest.
        raise BladHelpdesku(
            f"{konto.email} jest kontem firmy. Zmień najpierw jego rodzaj na "
            "technika helpdesku — technik nie należy do żadnej firmy."
        )

    istniejacy = db.execute(
        select(HelpdeskDostep).where(
            HelpdeskDostep.user_id == user_id, HelpdeskDostep.tenant_id == tenant_id
        )
    ).scalar_one_or_none()
    if istniejacy is not None:
        return istniejacy
    wpis = HelpdeskDostep(user_id=user_id, tenant_id=tenant_id, nadal=nadal)
    db.add(wpis)
    db.flush()
    return wpis


def odbierz_dostep(db: Session, user_id: str, tenant_id: str) -> bool:
    """Odebranie firmy nie rusza historii - technik przestaje ją tylko widzieć."""
    wpis = db.execute(
        select(HelpdeskDostep).where(
            HelpdeskDostep.user_id == user_id, HelpdeskDostep.tenant_id == tenant_id
        )
    ).scalar_one_or_none()
    if wpis is None:
        return False
    db.delete(wpis)
    return True


# --- zgłoszenia -------------------------------------------------------------

def utworz_zgloszenie(
    db: Session,
    *,
    tenant_id: str,
    temat: str,
    tresc: str,
    zglaszajacy_email: str,
    zglaszajacy_nazwa: str | None = None,
    typ: str | None = None,
    technik_id: str | None = None,
    message_id: str | None = None,
    dw: list[str] | None = None,
    zrodlo: str = "e-mail",
    autor: str = "system",
) -> Zgloszenie:
    """Zakłada zgłoszenie razem z pierwszym wpisem w wątku."""
    numer, pelny = nadaj_numer(db, tenant_id)
    teraz = utcnow()
    zgloszenie = Zgloszenie(
        tenant_id=tenant_id,
        numer=numer,
        numer_pelny=pelny,
        temat=(temat or "(bez tematu)").strip()[:500],
        status=STATUS_NOWE,
        typ=typ,
        zglaszajacy_email=zglaszajacy_email.strip().lower(),
        zglaszajacy_nazwa=zglaszajacy_nazwa,
        technik_id=technik_id,
        utworzono=teraz,
        ostatnia_aktywnosc=teraz,
    )
    db.add(zgloszenie)
    db.flush()

    db.add(WpisZgloszenia(
        zgloszenie_id=zgloszenie.id,
        rodzaj=WPIS_OD_KLIENTA,
        autor_email=zgloszenie.zglaszajacy_email,
        autor_nazwa=zglaszajacy_nazwa,
        tresc=tresc or "",
        message_id=message_id,
        dw=dw or None,
        utworzono=teraz,
    ))
    # Sesja nie ma autoflush, więc bez tego pierwszy wpis nie istnieje jeszcze
    # dla zapytań - a to do niego dopina się załączniki z tej samej wiadomości.
    db.flush()
    zdarzenie(db, zgloszenie, f"zgłoszenie utworzone ({zrodlo}) jako {pelny}", autor=autor)
    podepnij_sprzet_zglaszajacego(db, zgloszenie)
    return zgloszenie


def zdarzenie(
    db: Session, zgloszenie: Zgloszenie, opis: str, autor: str | None = None,
    autor_id: str | None = None,
) -> WpisZgloszenia:
    """Wpis systemowy: przypisanie, zmiana statusu, dopisany czas.

    Zdarzenia leżą w tym samym wątku co wiadomości, bo historia zgłoszenia ma
    być jedna lista czytana od góry do dołu.
    """
    wpis = WpisZgloszenia(
        zgloszenie_id=zgloszenie.id,
        rodzaj=WPIS_SYSTEM,
        autor_id=autor_id,
        autor_nazwa=autor,
        tresc=opis,
        utworzono=utcnow(),
    )
    db.add(wpis)
    return wpis


def dopisz_wiadomosc(
    db: Session,
    zgloszenie: Zgloszenie,
    *,
    rodzaj: str,
    tresc: str,
    autor: PortalUser | None = None,
    autor_email: str | None = None,
    autor_nazwa: str | None = None,
    message_id: str | None = None,
    in_reply_to: str | None = None,
    dw: list[str] | None = None,
) -> WpisZgloszenia:
    """Dokleja wpis do wątku i odświeża date ostatniej aktywności."""
    if rodzaj not in (WPIS_OD_KLIENTA, WPIS_DO_KLIENTA, WPIS_WEWNETRZNY):
        raise BladHelpdesku(f"nieznany rodzaj wpisu: {rodzaj}")

    wpis = WpisZgloszenia(
        zgloszenie_id=zgloszenie.id,
        rodzaj=rodzaj,
        autor_id=autor.id if autor else None,
        autor_email=autor_email or (autor.email if autor else None),
        autor_nazwa=autor_nazwa or (autor.full_name if autor else None),
        tresc=tresc or "",
        message_id=message_id,
        in_reply_to=in_reply_to,
        dw=dw or None,
        utworzono=utcnow(),
    )
    db.add(wpis)
    db.flush()
    zgloszenie.ostatnia_aktywnosc = wpis.utworzono
    return wpis


def przypisz(
    db: Session, zgloszenie: Zgloszenie, technik: PortalUser | None, autor: str
) -> None:
    """Zmiana odpowiedzialnego. Zawsze zostawia ślad, bo to jest historia sprawy."""
    if technik is not None and not ma_dostep(db, technik, zgloszenie.tenant_id):
        raise BladHelpdesku(
            f"{technik.email} nie ma dostępu do firmy tego zgłoszenia"
        )
    poprzedni = zgloszenie.technik_id
    zgloszenie.technik_id = technik.id if technik else None
    zgloszenie.ostatnia_aktywnosc = utcnow()

    if technik is None:
        zdarzenie(db, zgloszenie, "zgłoszenie bez przypisanego technika", autor=autor)
    elif poprzedni is None:
        zdarzenie(db, zgloszenie, f"zgłoszenie przypisane: {opis_osoby(technik)}", autor=autor)
    else:
        zdarzenie(db, zgloszenie, f"zgłoszenie przekazane: {opis_osoby(technik)}", autor=autor)


def zmien_status(db: Session, zgloszenie: Zgloszenie, status: str, autor: str) -> None:
    from ..models import STATUSY_ZGLOSZENIA

    if status not in STATUSY_ZGLOSZENIA:
        raise BladHelpdesku(f"nieznany status: {status}")
    if status == zgloszenie.status:
        return
    poprzedni = STATUSY_ZGLOSZENIA[zgloszenie.status]
    zgloszenie.status = status
    zgloszenie.ostatnia_aktywnosc = utcnow()
    zgloszenie.zamkniete_o = utcnow() if status == STATUS_ZAMKNIETE else None
    zdarzenie(
        db, zgloszenie,
        f"status: {poprzedni} -> {STATUSY_ZGLOSZENIA[status]}",
        autor=autor,
    )


def opis_osoby(user: PortalUser) -> str:
    return user.full_name or user.email


def pierwszy_wpis(db: Session, zgloszenie_id: str) -> WpisZgloszenia | None:
    """Pierwsza wiadomość klienta - ta, która założyła zgłoszenie."""
    return db.execute(
        select(WpisZgloszenia)
        .where(
            WpisZgloszenia.zgloszenie_id == zgloszenie_id,
            WpisZgloszenia.rodzaj == WPIS_OD_KLIENTA,
        )
        .order_by(WpisZgloszenia.utworzono)
        .limit(1)
    ).scalar_one_or_none()


def ostatnia_od_klienta(db: Session, zgloszenie_id: str) -> WpisZgloszenia | None:
    """Ostatnia wiadomość klienta w wątku.

    Z niej biorą się nagłówki odpowiedzi i lista DW: rozmowa ma wrócić do tych
    samych osób, które w niej są, a nie do zestawu sprzed tygodnia.
    """
    return db.execute(
        select(WpisZgloszenia)
        .where(
            WpisZgloszenia.zgloszenie_id == zgloszenie_id,
            WpisZgloszenia.rodzaj == WPIS_OD_KLIENTA,
        )
        .order_by(WpisZgloszenia.utworzono.desc())
        .limit(1)
    ).scalar_one_or_none()


# --- czyja jest piłka -------------------------------------------------------

def czekaja_na_odpowiedz(db: Session, firmy: list[str]) -> set[str]:
    """Zgłoszenia, w których ruch należy do nas. Zwraca same identyfikatory.

    Zgłoszenie czeka, dopóki OSTATNIA wiadomość w wątku przyszła od klienta.
    Nie liczy się tu ani obejrzenie sprawy, ani zmiana statusu, ani komentarz
    wewnętrzny - licznik kasuje wyłącznie odpowiedź, która faktycznie poszła
    do klienta. Dzięki temu nie trzeba nigdzie trzymać stanu "przeczytane":
    odpowiedź na pytanie "czyja jest piłka" jest już w wątku.

    Trzy rzeczy, które odpowiedzią NIE są:

    * potwierdzenie przyjęcia i wiadomość o zamknięciu - pisze je automat
      (``autor_id`` pusty). Gdyby liczyły się jak odpowiedź, każde nowe
      zgłoszenie kasowałoby się samo w chwili powstania;
    * odpowiedź, która nie wyszła - klient nic nie dostał, więc piłka dalej
      jest po naszej stronie. To ta sama zasada, która nie ustawia wtedy
      statusu "Oczekuje";
    * komentarz wewnętrzny - z definicji nie opuszcza zgłoszenia.

    Zamknięte zgłoszenia nie czekają nigdy, nawet gdy ostatni głos należał do
    klienta: zamknięcie jest odpowiedzią samo w sobie, a wiadomość o nim bywa
    wyłączona w ustawieniach skrzynki.
    """
    if not firmy:
        return set()

    od_klienta = func.max(WpisZgloszenia.utworzono).filter(
        WpisZgloszenia.rodzaj == WPIS_OD_KLIENTA
    )
    nasza_odpowiedz = func.max(WpisZgloszenia.utworzono).filter(
        WpisZgloszenia.rodzaj == WPIS_DO_KLIENTA,
        WpisZgloszenia.autor_id.is_not(None),
        WpisZgloszenia.wyslano_o.is_not(None),
        WpisZgloszenia.blad_wysylki.is_(None),
    )

    wiersze = db.execute(
        select(Zgloszenie.id)
        .join(WpisZgloszenia, WpisZgloszenia.zgloszenie_id == Zgloszenie.id)
        .where(
            Zgloszenie.tenant_id.in_(firmy),
            Zgloszenie.status != STATUS_ZAMKNIETE,
        )
        .group_by(Zgloszenie.id)
        .having(od_klienta.is_not(None))
        .having(or_(nasza_odpowiedz.is_(None), nasza_odpowiedz < od_klienta))
    ).scalars()
    return set(wiersze)


def ile_czeka(db: Session, firmy: list[str]) -> int:
    """Sama liczba do znacznika na belce."""
    return len(czekaja_na_odpowiedz(db, firmy))


# --- czas pracy -------------------------------------------------------------

def dodaj_czas(
    db: Session, zgloszenie: Zgloszenie, technik: PortalUser, minuty: int,
    opis: str | None = None,
) -> CzasPracy:
    """Dopisuje czas jednego technika; wartość ujemna prostuje pomyłkę.

    Zgłoszenie ma jednego właściciela, ale pracować przy nim może kilka osób -
    każda dopisuje swoje minuty i każda widnieje w raporcie osobno. Wpisu nie
    da się później zmienić ani skasować, bo te minuty idą na fakturę.

    Skoro wpisu nie da się poprawić, jedyna droga do naprawienia pomyłki jest
    wpis ujemny ("-15"). Rejestr zostaje rejestrem: widać i błąd, i korektę,
    zamiast cichej podmiany liczby. Dlatego korekta MUSI mieć opis - na
    fakturze ma być widać, skąd się wzięła - i nie może zejść poniżej zera,
    bo ujemny czas pracy nic nie znaczy.
    """
    if minuty == 0:
        raise BladHelpdesku("podaj liczbę minut")
    if not ma_dostep(db, technik, zgloszenie.tenant_id):
        raise BladHelpdesku(f"{technik.email} nie ma dostępu do firmy tego zgłoszenia")
    if minuty < 0:
        if not (opis or "").strip():
            raise BladHelpdesku("korekta na minus wymaga opisu - napisz, co prostujesz")
        juz, _ = czas_zgloszenia(db, zgloszenie.id)
        if juz + minuty < 0:
            raise BladHelpdesku(
                f"na zgłoszeniu jest {formatuj_czas(juz)}, więc nie da się odjąć więcej"
            )

    wpis = CzasPracy(
        zgloszenie_id=zgloszenie.id,
        tenant_id=zgloszenie.tenant_id,
        technik_id=technik.id,
        minuty=int(minuty),
        opis=(opis or None),
    )
    db.add(wpis)
    zgloszenie.ostatnia_aktywnosc = utcnow()
    zdarzenie(
        db, zgloszenie,
        f"{opis_osoby(technik)} {'dopisał' if minuty > 0 else 'odjął'} "
        f"{formatuj_czas(abs(minuty))}" + (f" - {opis}" if opis else ""),
        autor=opis_osoby(technik), autor_id=technik.id,
    )
    return wpis


@dataclass(frozen=True)
class UdzialTechnika:
    technik_id: str
    nazwa: str
    minuty: int


def czas_zgloszenia(db: Session, zgloszenie_id: str) -> tuple[int, list[UdzialTechnika]]:
    """Suma minut i rozbicie na techników - w kolejności od największego wkładu."""
    wiersze = db.execute(
        select(
            CzasPracy.technik_id,
            func.coalesce(PortalUser.full_name, PortalUser.email),
            func.sum(CzasPracy.minuty),
        )
        .join(PortalUser, PortalUser.id == CzasPracy.technik_id)
        .where(CzasPracy.zgloszenie_id == zgloszenie_id)
        .group_by(CzasPracy.technik_id, PortalUser.full_name, PortalUser.email)
        .order_by(func.sum(CzasPracy.minuty).desc())
    ).all()
    udzialy = [UdzialTechnika(t, nazwa, int(minuty)) for t, nazwa, minuty in wiersze]
    return sum(u.minuty for u in udzialy), udzialy


def formatuj_czas(minuty: int | None) -> str:
    """Minuty jako "1 h 35 min". Zero to kreska, a nie "0 min".

    Znak wyciągamy przed dzielenie, bo divmod(-15, 60) daje (-1, 45) - czyli
    "-1 h 45 min" zamiast "-15 min". Korekty są ujemne, więc ta droga jest
    przechodzona naprawdę, a nie tylko teoretycznie.
    """
    if not minuty:
        return "-"
    znak = "-" if minuty < 0 else ""
    godziny, reszta = divmod(abs(int(minuty)), 60)
    if not godziny:
        return f"{znak}{reszta} min"
    return f"{znak}{godziny} h {reszta:02d} min"


def czas_okresu(
    db: Session, *, tenant_id: str | None = None, technik_id: str | None = None,
    od: datetime | None = None, do: datetime | None = None,
):
    """Zapytanie o czas pracy zawężone do firmy, technika i okresu.

    Wspólna podstawa obu raportów - firma -> technik i technik -> firma to ta
    sama tabela oglądana z dwóch stron, więc filtr powstaje w jednym miejscu.
    """
    stmt = select(CzasPracy)
    if tenant_id is not None:
        stmt = stmt.where(CzasPracy.tenant_id == tenant_id)
    if technik_id is not None:
        stmt = stmt.where(CzasPracy.technik_id == technik_id)
    if od is not None:
        stmt = stmt.where(CzasPracy.utworzono >= od)
    if do is not None:
        stmt = stmt.where(CzasPracy.utworzono < do)
    return stmt


# --- sprzęt, którego dotyczy zgłoszenie -------------------------------------

def osoba_o_adresie(db: Session, tenant_id: str, email: str) -> WpisSlownika | None:
    """Osoba z kartoteki firmy o tym adresie e-mail.

    Adres jest w słowniku osób polem wymaganym, więc nadawca maila da się
    zwykle rozpoznać dokładnie - bez zgadywania po imieniu i nazwisku, które
    przy dwóch Kowalskich kończy się podpięciem cudzego laptopa.
    """
    czysty = (email or "").strip().lower()
    if not czysty:
        return None
    return db.execute(
        select(WpisSlownika).where(
            WpisSlownika.tenant_id == tenant_id,
            WpisSlownika.kategoria == "osoba",
            func.lower(WpisSlownika.atrybuty["email"].astext) == czysty,
        )
    ).scalars().first()


def sprzet_zglaszajacego(db: Session, tenant_id: str, email: str) -> list[Asset]:
    """Sprzęt przypisany zgłaszającemu jako użytkownikowi.

    Opiekun to nie to samo co użytkownik: opiekunem laptopa prezesa jest ktoś
    z IT, a zgłasza awarie prezes. Szukamy więc po tym, kto przy sprzęcie
    siedzi.
    """
    osoba = osoba_o_adresie(db, tenant_id, email)
    if osoba is None:
        return []
    return list(db.execute(
        select(Asset)
        .where(Asset.tenant_id == tenant_id, Asset.uzytkownik_id == osoba.id)
        .order_by(Asset.hostname)
    ).scalars())


def podepnij_sprzet(
    db: Session, zgloszenie: Zgloszenie, asset: Asset, *,
    zrodlo: str = "reczne", dodal: str | None = None,
) -> ZgloszenieSprzet:
    """Wiąże zgłoszenie ze sprzętem. Sprzęt musi należeć do firmy zgłoszenia."""
    if asset.tenant_id != zgloszenie.tenant_id:
        raise BladHelpdesku("sprzęt należy do innej firmy niż zgłoszenie")

    istniejace = db.execute(
        select(ZgloszenieSprzet).where(
            ZgloszenieSprzet.zgloszenie_id == zgloszenie.id,
            ZgloszenieSprzet.asset_id == asset.id,
        )
    ).scalar_one_or_none()
    if istniejace is not None:
        return istniejace

    wiazanie = ZgloszenieSprzet(
        zgloszenie_id=zgloszenie.id, asset_id=asset.id, zrodlo=zrodlo, dodal=dodal
    )
    db.add(wiazanie)
    db.flush()
    if zrodlo == "reczne":
        zdarzenie(db, zgloszenie, f"podpięty sprzęt: {asset.hostname}", autor=dodal)
    return wiazanie


def odepnij_sprzet(db: Session, zgloszenie: Zgloszenie, asset_id: str, autor: str | None = None) -> bool:
    wiazanie = db.execute(
        select(ZgloszenieSprzet).where(
            ZgloszenieSprzet.zgloszenie_id == zgloszenie.id,
            ZgloszenieSprzet.asset_id == asset_id,
        )
    ).scalar_one_or_none()
    if wiazanie is None:
        return False
    asset = db.get(Asset, asset_id)
    db.delete(wiazanie)
    zdarzenie(
        db, zgloszenie,
        f"odpięty sprzęt: {asset.hostname if asset else asset_id}", autor=autor,
    )
    return True


def podepnij_sprzet_zglaszajacego(db: Session, zgloszenie: Zgloszenie) -> Asset | None:
    """Podpina sprzęt nadawcy, gdy da się go wskazać jednoznacznie.

    Jeden sprzęt użytkownika - podpinamy sam, bo tego dotyczy zgłoszenie
    w zdecydowanej większości przypadków. Kilka - zostawiamy technikowi:
    dopisanie monitora i telefonu do zgłoszenia o VPN zaśmieciłoby ich karty
    napraw, a to właśnie te karty mają później odpowiadać, ile razy dany
    sprzęt się psuł.
    """
    kandydaci = sprzet_zglaszajacego(db, zgloszenie.tenant_id, zgloszenie.zglaszajacy_email)
    if len(kandydaci) != 1:
        return None
    podepnij_sprzet(db, zgloszenie, kandydaci[0], zrodlo="automat")
    return kandydaci[0]


def sprzet_zgloszenia(db: Session, zgloszenie_id: str) -> list[tuple[Asset, ZgloszenieSprzet]]:
    return [
        (asset, wiazanie)
        for asset, wiazanie in db.execute(
            select(Asset, ZgloszenieSprzet)
            .join(ZgloszenieSprzet, ZgloszenieSprzet.asset_id == Asset.id)
            .where(ZgloszenieSprzet.zgloszenie_id == zgloszenie_id)
            .order_by(ZgloszenieSprzet.utworzono)
        ).all()
    ]


def zgloszenia_sprzetu(db: Session, asset_id: str, limit: int | None = None) -> list[Zgloszenie]:
    """Karta napraw sprzętu: jego zgłoszenia od najnowszego.

    Odpowiada na pytanie, którego dziś w CMDB nie da się zadać - ile razy ta
    drukarka już się psuła i czy nie taniej ją wymienić niż naprawiać.
    """
    stmt = (
        select(Zgloszenie)
        .join(ZgloszenieSprzet, ZgloszenieSprzet.zgloszenie_id == Zgloszenie.id)
        .where(ZgloszenieSprzet.asset_id == asset_id)
        .order_by(Zgloszenie.utworzono.desc())
    )
    if limit is not None:
        stmt = stmt.limit(limit)
    return list(db.execute(stmt).scalars())


def czas_sprzetu(db: Session, asset_id: str) -> int:
    """Ile minut łącznie poszło na zgłoszenia tego sprzętu."""
    return int(db.execute(
        select(func.coalesce(func.sum(CzasPracy.minuty), 0))
        .join(ZgloszenieSprzet, ZgloszenieSprzet.zgloszenie_id == CzasPracy.zgloszenie_id)
        .where(ZgloszenieSprzet.asset_id == asset_id)
    ).scalar_one())
