"""Panel helpdesku: zgloszenia, karta zgloszenia, poczta i raporty.

Ten panel rozni sie od reszty CMDB jedna rzecza: nie pracuje w JEDNEJ firmie.
Technik obsluguje kilka i ma widziec ich zgloszenia na jednej tablicy - inaczej
poranek zaczynalby sie od przeklikania czterech firm po kolei. Dlatego zakres
danych wyznacza tu lista firm konta (``helpdesk.firmy_technika``), a nie
kontekst pojedynczej firmy; kontekst sluzy tylko naglowkowi strony.

Konsekwencja jest taka, ze KAZDE zapytanie o zgloszenie przechodzi przez
``_zgloszenie``, ktore sprawdza przynaleznosc do tych firm. Nie ma tu sciezki
czytajacej zgloszenie po samym identyfikatorze.
"""
from __future__ import annotations

import logging
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
)
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..models import (
    NIEROZPOZNANA_CZEKA,
    NIEROZPOZNANA_PRZYPISANA,
    NIEROZPOZNANA_ZIGNOROWANA,
    STATUS_NOWE,
    STATUS_W_TRAKCIE,
    STATUS_ZAMKNIETE,
    STATUSY_OTWARTE,
    STATUSY_ZGLOSZENIA,
    TYPY_ZGLOSZENIA,
    WPIS_DO_KLIENTA,
    WPIS_WEWNETRZNY,
    ZRODLA_RECZNE,
    Asset,
    CzasPracy,
    HelpdeskDostep,
    HelpdeskFirma,
    HelpdeskUstawienia,
    IgnorowanaDomena,
    NierozpoznanaWiadomosc,
    PortalUser,
    Tenant,
    WpisZgloszenia,
    WpisSlownika,
    ZalacznikWpisu,
    Zgloszenie,
    utcnow,
)
from ..services import (
    helpdesk, helpdesk_imap, helpdesk_raporty, helpdesk_wysylka, sekrety, slowniki,
)
from ..services import helpdesk_poczta as poczta
from ..services import helpdesk_przeniesienia as transfer
from ..services.auth import client_ip, require_user, tenant_context_for, verify_csrf
from ..services.kolejnosc import firmy_alfabetycznie
from ..services.scoping import TenantContext, audit
from .admin import render_admin
from .ui import render, resolve_tenant

log = logging.getLogger(__name__)
router = APIRouter(tags=["helpdesk"])

# Ile zgloszen pokazujemy w kolumnie tablicy. Wiecej i tak nikt nie przeczyta,
# a zamkniete ciagna sie miesiacami.
NA_KOLUMNE = 25


# --- zakres i uprawnienia ---------------------------------------------------

def _firmy(db: Session, user: PortalUser) -> list[str]:
    """Firmy, ktorych zgloszenia widzi to konto. Pusto znaczy: nie ten panel."""
    firmy = helpdesk.firmy_technika(db, user)
    if not firmy:
        raise HTTPException(
            status_code=403,
            detail="to konto nie obsługuje zgłoszeń - dostęp do firm nadaje superadmin",
        )
    return firmy


def _superadmin(user: PortalUser) -> None:
    if not helpdesk.prowadzi_helpdesk(user):
        raise HTTPException(
            status_code=403, detail="ta część helpdesku należy do superadmina"
        )


def _zgloszenie(db: Session, user: PortalUser, zgloszenie_id: str, *, blokuj: bool = False) -> Zgloszenie:
    """Zgloszenie z firm, ktore to konto obsluguje. Jedyna droga do zgloszenia."""
    zapytanie = select(Zgloszenie).where(
        Zgloszenie.id == zgloszenie_id,
        Zgloszenie.tenant_id.in_(_firmy(db, user)),
    )
    if blokuj:
        zapytanie = zapytanie.with_for_update().execution_options(populate_existing=True)
    zgloszenie = db.execute(zapytanie).scalar_one_or_none()
    if zgloszenie is None:
        # Cudze zgloszenie i nieistniejace odpowiadaja tak samo: inaczej sama
        # odpowiedz mowilaby, ze taki numer istnieje.
        raise HTTPException(status_code=404, detail="nie znaleziono zgłoszenia")
    return zgloszenie


# Tyle czasu odpowiedz bez wyniku uznajemy za wlasnie wysylana. Potem zajmuje
# sie nia juz kolejka.
CZAS_WYSYLKI = timedelta(minutes=2)


def _wynik_wysylki(db: Session, user: PortalUser, wpis_id: str) -> dict | None:
    """Co sie dzieje z mailem do klienta: "trwa", "wyslane" albo "blad".

    None dla wpisu, ktory nie istnieje, nie jest odpowiedzia do klienta albo
    nalezy do firmy spoza zakresu tego konta.
    """
    wiersz = db.execute(
        select(WpisZgloszenia, Zgloszenie)
        .join(Zgloszenie, Zgloszenie.id == WpisZgloszenia.zgloszenie_id)
        .where(
            WpisZgloszenia.id == wpis_id,
            WpisZgloszenia.rodzaj == WPIS_DO_KLIENTA,
            Zgloszenie.tenant_id.in_(_firmy(db, user)),
        )
    ).one_or_none()
    if wiersz is None:
        return None
    wpis, zgloszenie = wiersz
    numer, adres = zgloszenie.numer_pelny, zgloszenie.zglaszajacy_email
    if wpis.wyslano_o is not None:
        stan, tekst = "wyslane", f"{numer}: mail wysłany do {adres}."
    elif not wpis.blad_wysylki and wpis.utworzono > utcnow() - CZAS_WYSYLKI:
        stan, tekst = "trwa", f"{numer}: wysyłam mail do {adres}…"
    else:
        stan = "blad"
        tekst = f"{numer}: mail do {adres} NIE wyszedł"
        tekst += f" ({wpis.blad_wysylki})." if wpis.blad_wysylki else "."
        if helpdesk_wysylka.czy_w_kolejce(db, zgloszenie, wpis):
            tekst += " Odpowiedź czeka w kolejce i wyjdzie sama, gdy poczta zadziała."
    return {"id": wpis.id, "stan": stan, "tekst": tekst,
            "zgloszenie": zgloszenie.id, "status": zgloszenie.status}


MAKS_PLIKOW_WIADOMOSCI = 10


def _pliki_technika(pliki: list[UploadFile]) -> tuple[poczta.Zalacznik, ...]:
    """Pliki z formularza wiadomosci, sprawdzone przed zapisem czegokolwiek.

    Przegladarka wysyla puste pole, gdy nic nie wybrano - takie pomijamy.
    Za duzy plik odrzuca cala wiadomosc: odpowiedz bez obiecanego zalacznika
    jest gorsza niz komunikat "wybierz mniejszy plik".
    """
    wybrane = [p for p in pliki if p.filename]
    if len(wybrane) > MAKS_PLIKOW_WIADOMOSCI:
        raise ValueError(f"najwyżej {MAKS_PLIKOW_WIADOMOSCI} plików w jednej wiadomości")
    mb = get_settings().helpdesk_zalacznik_mb
    zebrane = []
    for plik in wybrane:
        dane = plik.file.read(mb * 1024 * 1024 + 1)
        nazwa = Path(plik.filename.replace("\\", "/")).name or "plik"
        if len(dane) > mb * 1024 * 1024:
            raise ValueError(f"plik „{nazwa[:60]}” przekracza {mb} MB")
        if not dane:
            raise ValueError(f"plik „{nazwa[:60]}” jest pusty")
        zebrane.append(poczta.Zalacznik(
            nazwa=nazwa[:255], typ_mime=(plik.content_type or None), dane=dane))
    return tuple(zebrane)


def _wroc(sciezka: str, komunikat: str = "", *, znika: bool = False) -> RedirectResponse:
    """Powrot z komunikatem. ``znika`` pokazuje go jako znikajace powiadomienie."""
    adres = f"{sciezka}?komunikat={quote(komunikat)}" if komunikat else sciezka
    if komunikat and znika:
        adres += "&znika=1"
    return RedirectResponse(adres, status_code=status.HTTP_303_SEE_OTHER)


def _nazwy_firm(db: Session, firmy: list[str]) -> dict[str, str]:
    return {
        firma.id: firma.name for firma in firmy_alfabetycznie(db.execute(
            select(Tenant).where(Tenant.id.in_(firmy))
        ).scalars())
    }


def _technicy(db: Session, firmy: list[str]) -> list[PortalUser]:
    """Technicy majacy dostep do ktorejkolwiek z tych firm - do list wyboru."""
    return list(db.execute(
        select(PortalUser)
        .join(HelpdeskDostep, HelpdeskDostep.user_id == PortalUser.id)
        .where(HelpdeskDostep.tenant_id.in_(firmy), PortalUser.is_active.is_(True))
        .distinct()
        .order_by(PortalUser.full_name, PortalUser.email)
    ).scalars())


# --- lista zgloszen ---------------------------------------------------------

@router.get("/helpdesk", response_class=HTMLResponse)
def lista_zgloszen(
    request: Request,
    widok: str = Query("tablica", max_length=16),
    szukaj: str = Query("", max_length=200),
    firma: str = Query("", max_length=36),
    technik: str = Query("", max_length=36),
    stan: str = Query("", max_length=20),
    komunikat: str = Query("", max_length=500),
    wyslane: str = Query("", max_length=36),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Tablica albo lista - ten sam zbior zgloszen, dwa sposoby patrzenia."""
    firmy = _firmy(db, user)
    if firma and firma in firmy:
        firmy_widoku = [firma]
    else:
        firma, firmy_widoku = "", firmy

    zapytanie = select(Zgloszenie).where(Zgloszenie.tenant_id.in_(firmy_widoku))
    if szukaj.strip():
        wzorzec = f"%{szukaj.strip().lower()}%"
        zapytanie = zapytanie.where(or_(
            func.lower(Zgloszenie.numer_pelny).like(wzorzec),
            func.lower(Zgloszenie.temat).like(wzorzec),
            func.lower(Zgloszenie.zglaszajacy_email).like(wzorzec),
        ))
    if technik == "brak":
        zapytanie = zapytanie.where(Zgloszenie.technik_id.is_(None))
    elif technik:
        zapytanie = zapytanie.where(Zgloszenie.technik_id == technik)
    if stan in STATUSY_ZGLOSZENIA:
        zapytanie = zapytanie.where(Zgloszenie.status == stan)

    zgloszenia = list(db.execute(
        zapytanie.order_by(Zgloszenie.ostatnia_aktywnosc.desc()).limit(400)
    ).scalars())

    # Czas pracy dla calej listy jednym zapytaniem - inaczej kazdy wiersz
    # tablicy pytalby bazy osobno i przy stu zgloszeniach widac by to bylo.
    czasy = dict(db.execute(
        select(CzasPracy.zgloszenie_id, func.sum(CzasPracy.minuty))
        .where(CzasPracy.zgloszenie_id.in_([z.id for z in zgloszenia] or ["-"]))
        .group_by(CzasPracy.zgloszenie_id)
    ).all())

    kolumny = {status_: [] for status_ in STATUSY_ZGLOSZENIA}
    for zgloszenie in zgloszenia:
        kolumny[zgloszenie.status].append(zgloszenie)

    return render(
        request, "helpdesk_lista.html", user, ctx, db,
        zgloszenia=zgloszenia,
        kolumny={klucz: wartosc[:NA_KOLUMNE] for klucz, wartosc in kolumny.items()},
        ukryte={klucz: max(0, len(wartosc) - NA_KOLUMNE) for klucz, wartosc in kolumny.items()},
        czasy=czasy, statusy=STATUSY_ZGLOSZENIA,
        czekaja=helpdesk.czekaja_na_odpowiedz(db, firmy_widoku),
        nazwy_firm=_nazwy_firm(db, firmy), firmy=firmy,
        technicy=_technicy(db, firmy),
        widok=("lista" if widok == "lista" else "tablica"),
        szukaj=szukaj, firma=firma, technik=technik, stan=stan,
        komunikat=komunikat,
        wysylka=_wynik_wysylki(db, user, wyslane) if wyslane else None,
        otwarte=sum(1 for z in zgloszenia if z.status in STATUSY_OTWARTE),
        czekajace=db.execute(
            select(func.count(NierozpoznanaWiadomosc.id))
            .where(NierozpoznanaWiadomosc.stan == NIEROZPOZNANA_CZEKA)
        ).scalar_one() if helpdesk.prowadzi_helpdesk(user) else 0,
    )


@router.get("/helpdesk/licznik")
def licznik_czekajacych(
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Sama liczba spraw czekajacych na odpowiedz - do odswiezania belki.

    Wiadomosc od klienta nie przychodzi wtedy, gdy technik patrzy na liste,
    wiec znacznik musi umiec sie zmienic bez przeladowania strony. Ta trasa
    NICZEGO nie oznacza jako zalatwione: gdyby samo odpytywanie kasowalo
    licznik, kasowalby sie sam w tle, bez udzialu czlowieka.
    """
    firmy = helpdesk.firmy_technika(db, user)
    return JSONResponse({"czeka": helpdesk.ile_czeka(db, firmy)})


@router.get("/helpdesk/wysylka/{wpis_id}")
def stan_wysylki(
    wpis_id: str,
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Wynik wysylki jednej odpowiedzi - pyta o niego powiadomienie na tablicy."""
    wynik = _wynik_wysylki(db, user, wpis_id)
    if wynik is None:
        raise HTTPException(status_code=404, detail="nie znaleziono odpowiedzi")
    return JSONResponse(wynik)


# --- zgloszenie zakladane recznie -------------------------------------------

def _formularz_nowego(
    request: Request, user: PortalUser, ctx: TenantContext, db: Session,
    dane: dict, blad: str = "", do_firm: bool = False,
) -> Response:
    """Formularz zakladania - ten sam przy wejsciu i po odrzuceniu danych.

    Po bledzie wracaja WPISANE wartosci, a nie puste pola: technik ma tu caly
    opis rozmowy, ktora wlasnie skonczyl, i literowka w adresie nie moze go
    skasowac.
    """
    firmy = _firmy(db, user)
    wybrana = dane.get("tenant_id", "")
    return render(
        request, "helpdesk_nowe.html", user, ctx, db,
        nazwy_firm=_nazwy_firm(db, firmy),
        dane=dane,
        wybrana_firma=wybrana if wybrana in firmy else (firmy[0] if len(firmy) == 1 else ""),
        typy=TYPY_ZGLOSZENIA, zrodla=ZRODLA_RECZNE,
        skrzynka=helpdesk_wysylka.ustawienia(db),
        blad=blad, do_firm=do_firm,
    )


@router.get("/helpdesk/nowe", response_class=HTMLResponse)
def formularz_nowego(
    request: Request,
    firma: str = Query("", max_length=36),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Zgloszenie z telefonu: technik zapisuje je w imieniu klienta."""
    return _formularz_nowego(
        request, user, ctx, db,
        {"tenant_id": firma, "zrodlo": "telefon",
         "przypisz_do_mnie": True, "powiadom_klienta": True},
    )


@router.post("/helpdesk/nowe")
def zaloz_zgloszenie(
    request: Request,
    tenant_id: str = Form(""),
    zglaszajacy_email: str = Form("", max_length=320),
    zglaszajacy_nazwa: str = Form("", max_length=200),
    temat: str = Form("", max_length=500),
    tresc: str = Form("", max_length=20000),
    typ: str = Form(""),
    zrodlo: str = Form("telefon"),
    przypisz_do_mnie: bool = Form(False),
    powiadom_klienta: bool = Form(False),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Zaklada zgloszenie wpisane recznie i opcjonalnie zawiadamia klienta.

    Firme wybiera tu technik, a nie domena nadawcy - wiec tylko tutaj trzeba
    pilnowac, zeby adres nie nalezal do innej firmy. Reszta drogi jest ta sama
    co przy poczcie: numer, pierwszy wpis w watku, slad w historii.
    """
    firmy = _firmy(db, user)
    verify_csrf(request, user, csrf_token)

    dane = {
        "tenant_id": tenant_id, "zglaszajacy_email": zglaszajacy_email.strip(),
        "zglaszajacy_nazwa": zglaszajacy_nazwa.strip(), "temat": temat.strip(),
        "tresc": tresc.strip(), "typ": typ, "zrodlo": zrodlo,
        "przypisz_do_mnie": przypisz_do_mnie, "powiadom_klienta": powiadom_klienta,
    }

    def odrzuc(powod: str, do_firm: bool = False) -> Response:
        return _formularz_nowego(request, user, ctx, db, dane, powod, do_firm)

    if tenant_id not in firmy:
        return odrzuc("Wskaż firmę, którą obsługujesz.")
    adres = zglaszajacy_email.strip().lower()
    if "@" not in adres or "." not in helpdesk.domena_adresu(adres):
        return odrzuc("Adres zgłaszającego jest potrzebny - bez niego nie ma jak odpisać.")
    if not temat.strip():
        return odrzuc("Temat jest wymagany.")
    if not tresc.strip():
        return odrzuc("Opisz, z czym dzwonił klient.")

    obca = helpdesk.obca_firma_adresu(db, adres, tenant_id)
    if obca is not None:
        return odrzuc(
            f"Domena adresu {adres} należy do firmy {obca.name} - "
            "wybierz tę firmę albo popraw adres."
        )

    try:
        zgloszenie = helpdesk.utworz_zgloszenie(
            db, tenant_id=tenant_id, temat=temat.strip(), tresc=tresc.strip(),
            zglaszajacy_email=adres, zglaszajacy_nazwa=zglaszajacy_nazwa.strip() or None,
            typ=typ if typ in TYPY_ZGLOSZENIA else None,
            technik_id=user.id if przypisz_do_mnie else None,
            zrodlo=ZRODLA_RECZNE.get(zrodlo, ZRODLA_RECZNE["inne"]).lower(),
            autor=helpdesk.opis_osoby(user),
        )
    except helpdesk.FirmaBezHelpdesku as blad:
        return odrzuc(str(blad), do_firm=helpdesk.prowadzi_helpdesk(user))
    if przypisz_do_mnie:
        # Technik wlasnie rozmawia z klientem, wiec sprawa jest w toku, a nie
        # czeka w pierwszej kolumnie na kogos, kto ja przeczyta.
        helpdesk.zmien_status(
            db, zgloszenie, STATUS_W_TRAKCIE, autor=helpdesk.opis_osoby(user)
        )

    komunikat = f"Zgłoszenie {zgloszenie.numer_pelny} założone."
    if powiadom_klienta:
        wpis = helpdesk_wysylka.wyslij_potwierdzenie(db, zgloszenie)
        if wpis is None:
            komunikat += " Skrzynka jest wyłączona, więc klient nie dostał numeru."
        elif wpis.blad_wysylki:
            komunikat += f" Potwierdzenie NIE wyszło: {wpis.blad_wysylki}"
        else:
            komunikat += f" Klient dostał numer na {adres}."

    audit(db, None, action="helpdesk.zgloszenie.reczne", target=zgloszenie.numer_pelny,
          detail={"firma": tenant_id, "zrodlo": zrodlo},
          ip=client_ip(request), actor=user.email)
    db.commit()
    return _wroc(f"/helpdesk/zgloszenie/{zgloszenie.id}", komunikat)


# --- karta zgloszenia -------------------------------------------------------

@router.get("/helpdesk/zgloszenie/{zgloszenie_id}", response_class=HTMLResponse)
def karta_zgloszenia(
    zgloszenie_id: str,
    request: Request,
    komunikat: str = Query("", max_length=500),
    znika: bool = Query(False),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    zgloszenie = _zgloszenie(db, user, zgloszenie_id)

    wpisy = list(db.execute(
        select(WpisZgloszenia)
        .where(WpisZgloszenia.zgloszenie_id == zgloszenie.id)
        .order_by(WpisZgloszenia.utworzono)
    ).scalars())
    zalaczniki: dict[str, list[ZalacznikWpisu]] = {}
    for zalacznik in db.execute(
        select(ZalacznikWpisu).where(ZalacznikWpisu.zgloszenie_id == zgloszenie.id)
    ).scalars():
        zalaczniki.setdefault(zalacznik.wpis_id, []).append(zalacznik)

    suma, udzialy = helpdesk.czas_zgloszenia(db, zgloszenie.id)
    wpisy_czasu = list(db.execute(
        select(CzasPracy)
        .where(CzasPracy.zgloszenie_id == zgloszenie.id)
        .order_by(CzasPracy.utworzono)
    ).scalars())

    # Zrzut ekranu z bledem bywa cala trescia zgloszenia, wiec sprawdzamy od
    # razu, ktore pliki wolno pokazac - szablon ma tylko zapytac o gotowa liste.
    podglady = set()
    for lista in zalaczniki.values():
        for zalacznik in lista:
            if (zalacznik.typ_mime or "") in poczta.TYPY_PODGLADU:
                podglady.add(zalacznik.id)

    # Kim jest zglaszajacy: kartoteka firmy zna jego telefon i lokalizacje,
    # a technik nie musi ich szukac w drugim module. Kontekst budujemy dla
    # firmy ZGLOSZENIA, bo technik moze miec przelaczona inna.
    firma = db.get(Tenant, zgloszenie.tenant_id)
    ctx_firmy = tenant_context_for(user, firma, helpdesk=True)
    osoba = helpdesk.osoba_o_adresie(db, zgloszenie.tenant_id, zgloszenie.zglaszajacy_email)

    # Zgloszenie moze nalezec do kogos spoza listy technikow firmy - superadmin
    # nie ma przydzielonych firm, a zgloszenie z telefonu zaklada zwykle on.
    # Bez dopisania go select pokazywalby "nieprzypisany" przy przypisanej sprawie.
    technicy = _technicy(db, [zgloszenie.tenant_id])
    if zgloszenie.technik_id and not any(t.id == zgloszenie.technik_id for t in technicy):
        wlasciciel = db.get(PortalUser, zgloszenie.technik_id)
        if wlasciciel is not None:
            technicy = [wlasciciel, *technicy]

    niewyslane = helpdesk_wysylka.niewyslane(db, zgloszenie.id)
    w_kolejce = {w.id for w in niewyslane if helpdesk_wysylka.czy_w_kolejce(db, zgloszenie, w)}
    # Swieza odpowiedz bez bledu wlasnie wychodzi w tle. To nie jest awaria
    # poczty, wiec nie straszymy kolejka.
    od = utcnow() - CZAS_WYSYLKI
    wysylane = {w.id for w in niewyslane
                if w.id in w_kolejce and not w.blad_wysylki and w.utworzono > od}

    return render(
        request, "helpdesk_zgloszenie.html", user, ctx, db,
        zgloszenie=zgloszenie,
        firma=firma,
        osoba=osoba,
        osoba_pola=slowniki.szczegoly(db, ctx_firmy, osoba),
        podglady=podglady,
        wpisy=wpisy, zalaczniki=zalaczniki,
        suma_czasu=suma, udzialy=udzialy, wpisy_czasu=wpisy_czasu,
        osoby={u.id: helpdesk.opis_osoby(u) for u in db.execute(select(PortalUser)).scalars()},
        technicy=technicy,
        statusy=STATUSY_ZGLOSZENIA, typy=TYPY_ZGLOSZENIA,
        sprzet=helpdesk.sprzet_zgloszenia(db, zgloszenie.id),
        kandydaci=helpdesk.sprzet_zglaszajacego(
            db, zgloszenie.tenant_id, zgloszenie.zglaszajacy_email
        ),
        sprzet_firmy=list(db.execute(
            select(Asset).where(Asset.tenant_id == zgloszenie.tenant_id)
            .order_by(Asset.hostname).limit(500)
        ).scalars()),
        niewyslane=niewyslane, w_kolejce=w_kolejce, wysylane=wysylane,
        znika=znika,
        skrzynka=helpdesk_wysylka.ustawienia(db),
        zamkniecie_mailem=helpdesk_wysylka.zamkniecie_nalezne(db),
        komunikat=komunikat,
        moze_przeniesc=bool(transfer.firmy_docelowe(db, user, zgloszenie)),
        przenoszone=transfer.ostatnie(db, zgloszenie.id) is not None,
        numery_poprzednie=helpdesk.numery_poprzednie(db, zgloszenie.id),
        cytowana=helpdesk_wysylka.cytat(transfer.ostatnia_do_odpowiedzi(db, zgloszenie)),
        limit_pliku_mb=get_settings().helpdesk_zalacznik_mb, maks_plikow=MAKS_PLIKOW_WIADOMOSCI,
        kontakty_firmy=list(db.execute(select(WpisSlownika).where(
            WpisSlownika.tenant_id == zgloszenie.tenant_id, WpisSlownika.kategoria == "osoba")
            .order_by(WpisSlownika.wartosc)).scalars()),
    )


@router.post("/helpdesk/zgloszenie/{zgloszenie_id}/wiadomosc")
def dopisz_wiadomosc(
    zgloszenie_id: str,
    request: Request,
    w_tle: BackgroundTasks,
    tresc: str = Form("", max_length=20000),
    rodzaj: str = Form(WPIS_WEWNETRZNY),
    zostaw_w_trakcie: bool = Form(False),
    pliki: list[UploadFile] = File(default=[]),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Odpowiedz do klienta albo komentarz wewnetrzny - jedno pole, dwa skutki.

    Do obu mozna dolaczyc pliki (np. certyfikat dla agenta). Przy odpowiedzi
    wychodza do klienta razem z mailem, przy komentarzu zostaja w zgloszeniu.

    Rodzaj wpisu decyduje, czy tresc wyjdzie na zewnatrz, wiec nieznana wartosc
    jest bledem. Domyslnie komentarz wewnetrzny: pomylka w te strone zostaje
    w zgloszeniu, pomylka w druga idzie do klienta i nie da sie jej cofnac.
    """
    zgloszenie = _zgloszenie(db, user, zgloszenie_id, blokuj=True)
    verify_csrf(request, user, csrf_token)
    powrot = f"/helpdesk/zgloszenie/{zgloszenie.id}"
    try:
        zalaczniki = _pliki_technika(pliki)
    except ValueError as blad:
        return _wroc(powrot, f"Nic nie zapisano: {blad}")
    if not tresc.strip() and not zalaczniki:
        raise HTTPException(status_code=400, detail="pusta wiadomość")

    autor = helpdesk.opis_osoby(user)
    if rodzaj == WPIS_DO_KLIENTA:
        wpis = helpdesk.dopisz_wiadomosc(
            db, zgloszenie, rodzaj=WPIS_DO_KLIENTA, tresc=tresc.strip(), autor=user
        )
        try:
            poczta.zapisz_zalaczniki_technika(db, wpis, zalaczniki)
        except poczta.BladZapisuZalacznika as blad:
            db.rollback()
            return _wroc(powrot, f"Nic nie wyszło do klienta: {blad}")
        # Od tego zapisu odpowiedz jest bezpieczna: gdyby serwer padl przed
        # wysylka, wypusci ja kolejka. Strona nie czeka na SMTP, a status
        # zmienia dopiero udana wysylka (helpdesk_wysylka.wyslij_w_tle).
        db.commit()
        w_tle.add_task(
            helpdesk_wysylka.wyslij_w_tle, zgloszenie.id, wpis.id,
            status_przed=zgloszenie.status,
            zostaw_w_trakcie=zostaw_w_trakcie, autor=autor,
        )
        # Sprawa jest zalatwiona, wiec technik wraca na tablice. Tam
        # powiadomienie mowi, czy mail naprawde wyszedl.
        return RedirectResponse(
            f"/helpdesk?wyslane={wpis.id}", status_code=status.HTTP_303_SEE_OTHER
        )
    elif rodzaj == WPIS_WEWNETRZNY:
        wpis = helpdesk.dopisz_wiadomosc(
            db, zgloszenie, rodzaj=WPIS_WEWNETRZNY, tresc=tresc.strip(), autor=user
        )
        try:
            poczta.zapisz_zalaczniki_technika(db, wpis, zalaczniki)
        except poczta.BladZapisuZalacznika as blad:
            db.rollback()
            return _wroc(powrot, f"Komentarz nie został zapisany: {blad}")
        komunikat = "Komentarz widoczny tylko dla techników."
    else:
        raise HTTPException(status_code=400, detail="nieznany rodzaj wpisu")

    if zgloszenie.status == STATUS_NOWE:
        # Ktos odpisal, wiec sprawa nie jest juz "nowa" - inaczej pierwsza
        # kolumna tablicy zbiera zgloszenia, ktorymi ktos sie zajmuje.
        helpdesk.zmien_status(db, zgloszenie, STATUS_W_TRAKCIE, autor=autor)
    db.commit()
    return _wroc(powrot, komunikat, znika=True)


@router.post("/helpdesk/zgloszenie/{zgloszenie_id}/status")
def zmien_status(
    zgloszenie_id: str,
    request: Request,
    stan: str = Form(""),
    podsumowanie: str = Form("", max_length=20000),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Zmiana statusu, a przy zamknieciu - wiadomosc do klienta.

    Mail idzie tylko przy przejsciu do zamknietego: powtorne wybranie tego
    samego statusu niczego nie wysyla, bo klient dostalby drugie zawiadomienie
    o zakonczeniu sprawy, ktora juz raz zakonczylismy.
    """
    zgloszenie = _zgloszenie(db, user, zgloszenie_id, blokuj=True)
    verify_csrf(request, user, csrf_token)

    zamykamy = stan == STATUS_ZAMKNIETE and zgloszenie.status != STATUS_ZAMKNIETE
    try:
        helpdesk.zmien_status(db, zgloszenie, stan, autor=helpdesk.opis_osoby(user))
    except helpdesk.BladHelpdesku as blad:
        raise HTTPException(status_code=400, detail=str(blad)) from blad

    komunikat = ""
    if zamykamy and helpdesk_wysylka.zamkniecie_nalezne(db):
        # Wysylka nie rzuca wyzej - zamkniecie ma sie udac takze wtedy, gdy
        # serwer poczty akurat nie odpowiada. Blad widac przy wpisie w watku.
        wpis = helpdesk_wysylka.wyslij_zamkniecie(db, zgloszenie, podsumowanie)
        if wpis is not None and wpis.blad_wysylki:
            komunikat = f"Zgłoszenie zamknięte, ale mail NIE wyszedł: {wpis.blad_wysylki}"
        else:
            komunikat = f"Zgłoszenie zamknięte, klient dostał wiadomość na {zgloszenie.zglaszajacy_email}."

    db.commit()
    return _wroc(f"/helpdesk/zgloszenie/{zgloszenie.id}", komunikat)


@router.post("/helpdesk/zgloszenie/{zgloszenie_id}/technik")
def zmien_technika(
    zgloszenie_id: str,
    request: Request,
    technik_id: str = Form(""),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    zgloszenie = _zgloszenie(db, user, zgloszenie_id, blokuj=True)
    verify_csrf(request, user, csrf_token)

    technik = db.get(PortalUser, technik_id) if technik_id else None
    if technik_id and technik is None:
        raise HTTPException(status_code=400, detail="nie znaleziono technika")
    try:
        helpdesk.przypisz(db, zgloszenie, technik, autor=helpdesk.opis_osoby(user))
    except helpdesk.BladHelpdesku as blad:
        raise HTTPException(status_code=400, detail=str(blad)) from blad
    db.commit()
    return _wroc(f"/helpdesk/zgloszenie/{zgloszenie.id}")


@router.post("/helpdesk/zgloszenie/{zgloszenie_id}/czas")
def dodaj_czas(
    zgloszenie_id: str,
    request: Request,
    minuty: str = Form(""),
    opis: str = Form("", max_length=500),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Dopisuje czas pracy. Zawsze SWOJ - czasu kolegi nikt za niego nie wpisze.

    Minus na poczatku znaczy korekte ("-15"). Liczbe wyjmujemy z napisu, bo
    ludzie pisza "30", "30 min" i "0:30" - ale znaku nie da sie zgubic razem
    z reszta znakow, bo to on odroznia dopisanie od odjecia.
    """
    zgloszenie = _zgloszenie(db, user, zgloszenie_id, blokuj=True)
    verify_csrf(request, user, csrf_token)

    surowe = minuty.strip()
    cyfry = "".join(znak for znak in surowe if znak.isdigit())
    try:
        ile = int(cyfry or 0)
        if surowe.startswith("-"):
            ile = -ile
        helpdesk.dodaj_czas(db, zgloszenie, user, ile, opis.strip() or None)
    except (ValueError, helpdesk.BladHelpdesku) as blad:
        raise HTTPException(status_code=400, detail=str(blad) or "podaj liczbę minut") from blad
    db.commit()

    czynnosc = "Dopisano" if ile > 0 else "Odjęto"
    return _wroc(
        f"/helpdesk/zgloszenie/{zgloszenie.id}",
        f"{czynnosc} {helpdesk.formatuj_czas(abs(ile))}. Wpisu nie da się już zmienić.",
    )


@router.post("/helpdesk/zgloszenie/{zgloszenie_id}/sprzet")
def zmien_sprzet(
    zgloszenie_id: str,
    request: Request,
    asset_id: str = Form(""),
    akcja: str = Form("podepnij"),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    zgloszenie = _zgloszenie(db, user, zgloszenie_id, blokuj=True)
    verify_csrf(request, user, csrf_token)

    if akcja == "odepnij":
        helpdesk.odepnij_sprzet(db, zgloszenie, asset_id, autor=helpdesk.opis_osoby(user))
    else:
        asset = db.get(Asset, asset_id)
        if asset is None:
            raise HTTPException(status_code=400, detail="nie znaleziono sprzętu")
        try:
            helpdesk.podepnij_sprzet(
                db, zgloszenie, asset, dodal=helpdesk.opis_osoby(user)
            )
        except helpdesk.BladHelpdesku as blad:
            raise HTTPException(status_code=400, detail=str(blad)) from blad
    db.commit()
    return _wroc(f"/helpdesk/zgloszenie/{zgloszenie.id}")


@router.get("/helpdesk/zalacznik/{zalacznik_id}")
def pobierz_zalacznik(
    zalacznik_id: str,
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Plik z wiadomosci. Sprawdzamy firme, nie sam identyfikator zalacznika."""
    zalacznik = db.get(ZalacznikWpisu, zalacznik_id)
    if zalacznik is None:
        raise HTTPException(status_code=404, detail="nie znaleziono załącznika")
    _zgloszenie(db, user, zalacznik.zgloszenie_id)

    sciezka = _plik_zalacznika(zalacznik)
    # Zawsze jako plik do pobrania: tresc przyszla od klienta, wiec nie ma
    # prawa wykonac sie w przegladarce technika.
    return FileResponse(
        sciezka, filename=zalacznik.nazwa, media_type="application/octet-stream",
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "private, no-store"},
    )


@router.get("/helpdesk/zalacznik/{zalacznik_id}/podglad")
def podglad_zalacznika(
    zalacznik_id: str,
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Obrazek pokazywany wprost w watku.

    Klienci przysylaja zrzuty ekranu z komunikatem bledu i to jest czesto cala
    tresc zgloszenia - pobieranie kazdego z osobna, zeby go obejrzec, robi
    z jednej sprawy kilkanascie klikniec.

    Podglad dostaja tylko formaty, ktore niczego nie wykonuja, i tylko wtedy,
    gdy poczatek pliku zgadza sie z deklarowanym typem (do_podgladu). Reszta
    zostaje przy pobieraniu.
    """
    zalacznik = db.get(ZalacznikWpisu, zalacznik_id)
    if zalacznik is None:
        raise HTTPException(status_code=404, detail="nie znaleziono załącznika")
    _zgloszenie(db, user, zalacznik.zgloszenie_id)

    sciezka = _plik_zalacznika(zalacznik)
    with sciezka.open("rb") as plik:
        typ = poczta.do_podgladu(zalacznik.typ_mime, plik.read(16))
    if typ is None:
        raise HTTPException(status_code=404, detail="ten plik nie ma podglądu")

    return FileResponse(
        sciezka, media_type=typ,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": "inline",
            "Cache-Control": "private, no-store",
        },
    )


def _plik_zalacznika(zalacznik: ZalacznikWpisu) -> Path:
    """Sciezka na dysku, pilnujac, zeby nie wyszla poza katalog zalacznikow."""
    sciezka = (poczta.katalog_zalacznikow() / zalacznik.sciezka).resolve()
    korzen = poczta.katalog_zalacznikow().resolve()
    if korzen not in sciezka.parents or not sciezka.is_file():
        raise HTTPException(status_code=404, detail="pliku nie ma już na dysku")
    return sciezka


# --- nierozpoznana poczta (superadmin) --------------------------------------

@router.get("/helpdesk/nierozpoznane", response_class=HTMLResponse)
def nierozpoznane(
    request: Request,
    pokaz: str = Query("czeka", max_length=20),
    komunikat: str = Query("", max_length=500),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Poczta bez rozpoznanej firmy. Widok superadmina: dopoki nie znamy firmy,
    nie ma czym mierzyc dostepu technika."""
    _superadmin(user)
    stan = pokaz if pokaz in (
        NIEROZPOZNANA_CZEKA, NIEROZPOZNANA_ZIGNOROWANA, NIEROZPOZNANA_PRZYPISANA
    ) else NIEROZPOZNANA_CZEKA

    wiadomosci = list(db.execute(
        select(NierozpoznanaWiadomosc)
        .where(NierozpoznanaWiadomosc.stan == stan)
        .order_by(NierozpoznanaWiadomosc.otrzymano.desc())
        .limit(200)
    ).scalars())

    return render(
        request, "helpdesk_nierozpoznane.html", user, ctx, db,
        wiadomosci=wiadomosci, stan=stan,
        firmy=firmy_alfabetycznie(db.execute(
            select(Tenant).join(HelpdeskFirma, HelpdeskFirma.tenant_id == Tenant.id)
        ).scalars()),
        reguly=list(db.execute(
            select(IgnorowanaDomena).order_by(IgnorowanaDomena.przechwycone.desc())
        ).scalars()),
        liczby={
            klucz: db.execute(
                select(func.count(NierozpoznanaWiadomosc.id))
                .where(NierozpoznanaWiadomosc.stan == klucz)
            ).scalar_one()
            for klucz in (NIEROZPOZNANA_CZEKA, NIEROZPOZNANA_ZIGNOROWANA,
                          NIEROZPOZNANA_PRZYPISANA)
        },
        komunikat=komunikat,
    )


@router.post("/helpdesk/nierozpoznane/{wiadomosc_id}")
def decyzja_o_wiadomosci(
    wiadomosc_id: str,
    request: Request,
    akcja: str = Form(""),
    tenant_id: str = Form(""),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Utworz zgloszenie, zignoruj wiadomosc albo cala jej domene."""
    _superadmin(user)
    verify_csrf(request, user, csrf_token)

    wiadomosc = db.get(NierozpoznanaWiadomosc, wiadomosc_id)
    if wiadomosc is None:
        raise HTTPException(status_code=404, detail="nie znaleziono wiadomości")

    powrot = "/helpdesk/nierozpoznane"
    if akcja == "utworz":
        firma = db.get(Tenant, tenant_id) if tenant_id else None
        if firma is None:
            raise HTTPException(status_code=400, detail="wskaż firmę")
        try:
            zgloszenie = helpdesk.utworz_zgloszenie(
                db, tenant_id=firma.id,
                temat=wiadomosc.temat or "(bez tematu)", tresc=wiadomosc.tresc,
                zglaszajacy_email=wiadomosc.nadawca_email,
                zglaszajacy_nazwa=wiadomosc.nadawca_nazwa,
                message_id=wiadomosc.message_id,
                zrodlo="decyzja operatora", autor=helpdesk.opis_osoby(user),
            )
        except helpdesk.BladHelpdesku as blad:
            raise HTTPException(status_code=400, detail=str(blad)) from blad

        wiadomosc.stan = NIEROZPOZNANA_PRZYPISANA
        wiadomosc.zgloszenie_id = zgloszenie.id
        komunikat = (
            f"Założono {zgloszenie.numer_pelny} dla firmy {firma.name}. "
            f"Domena {wiadomosc.domena} NIE została dodana do firmy — "
            "zrób to w Firmach, jeśli kolejne maile mają zakładać zgłoszenia same."
        )
    elif akcja == "zignoruj":
        wiadomosc.stan = NIEROZPOZNANA_ZIGNOROWANA
        komunikat = "Wiadomość zignorowana. Nie została skasowana."
    elif akcja == "zignoruj_domene":
        try:
            poczta.ignoruj_domene(db, wiadomosc.domena, zalozyl=user.email)
        except helpdesk.BladHelpdesku as blad:
            raise HTTPException(status_code=400, detail=str(blad)) from blad
        wiadomosc.stan = NIEROZPOZNANA_ZIGNOROWANA
        komunikat = (
            f"Kolejne wiadomości z {wiadomosc.domena} nie trafią już na tę listę. "
            "Regułę widać niżej razem z licznikiem przechwyconej poczty."
        )
    else:
        raise HTTPException(status_code=400, detail="nieznana decyzja")

    wiadomosc.decyzje_podjal = user.email
    wiadomosc.decyzja_o = utcnow()
    audit(db, None, action="helpdesk.nierozpoznana", target=wiadomosc.nadawca_email,
          detail={"akcja": akcja}, ip=client_ip(request), actor=user.email)
    db.commit()
    return _wroc(powrot, komunikat)


@router.post("/helpdesk/domeny/{regula_id}/przywroc")
def przywroc_domene(
    regula_id: str,
    request: Request,
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    _superadmin(user)
    verify_csrf(request, user, csrf_token)

    regula = db.get(IgnorowanaDomena, regula_id)
    if regula is None:
        raise HTTPException(status_code=404, detail="nie znaleziono reguły")
    domena = regula.domena
    poczta.przywroc_domene(db, domena)
    db.commit()
    return _wroc(
        "/helpdesk/nierozpoznane",
        f"Poczta z {domena} znów trafia na listę do przejrzenia. "
        "Wiadomości już przechwycone zostają w zignorowanych.",
    )


# --- firmy i domeny (superadmin) --------------------------------------------
# Ekran stoi w panelu administratora. Firmy technikom nadaje sie wylacznie
# w "Konta i role" (admin.zmien_firmy_technika), obok rodzaju konta.

@router.get("/helpdesk/firmy", response_class=HTMLResponse)
def firmy_helpdesku(
    request: Request,
    komunikat: str = Query("", max_length=500),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    _superadmin(user)
    wszystkie = firmy_alfabetycznie(db.execute(select(Tenant)).scalars())
    wpisy = {w.tenant_id: w for w in db.execute(select(HelpdeskFirma)).scalars()}
    firmy = [{
        "tenant": tenant,
        "wpis": wpisy.get(tenant.id),
        "domeny": helpdesk.domeny_firmy(db, tenant.id),
        "propozycja": helpdesk.proponuj_skrot(tenant.name),
    } for tenant in wszystkie]

    return render_admin(
        request, "helpdesk_firmy.html", user, "helpdesk-firmy",
        firmy=firmy, komunikat=komunikat,
    )


@router.post("/helpdesk/firmy/{tenant_id}/wlacz")
def wlacz_firme(
    tenant_id: str,
    request: Request,
    skrot: str = Form("", max_length=8),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    _superadmin(user)
    verify_csrf(request, user, csrf_token)

    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail="nie znaleziono firmy")
    try:
        wpis = helpdesk.zapewnij_firme(db, tenant, skrot.strip() or None)
    except helpdesk.BladHelpdesku as blad:
        raise HTTPException(status_code=400, detail=str(blad)) from blad
    db.commit()
    return _wroc(
        "/helpdesk/firmy",
        f"{tenant.name} obsługuje helpdesk. Numery zgłoszeń: {wpis.skrot}-1, {wpis.skrot}-2...",
    )


@router.post("/helpdesk/firmy/{tenant_id}/domena")
def dodaj_domene(
    tenant_id: str,
    request: Request,
    domena: str = Form("", max_length=255),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    _superadmin(user)
    verify_csrf(request, user, csrf_token)

    try:
        wpis = helpdesk.dodaj_domene(db, tenant_id, domena, dodal=user.email)
    except helpdesk.BladHelpdesku as blad:
        raise HTTPException(status_code=400, detail=str(blad)) from blad
    db.commit()
    return _wroc("/helpdesk/firmy", f"Poczta z {wpis.domena} zakłada teraz zgłoszenia.")


@router.post("/helpdesk/firmy/domena/{domena_id}/usun")
def usun_domene(
    domena_id: str,
    request: Request,
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Usuniecie domeny nie rusza starych zgloszen - zamyka droge nowym."""
    from ..models import HelpdeskDomena

    _superadmin(user)
    verify_csrf(request, user, csrf_token)

    wpis = db.get(HelpdeskDomena, domena_id)
    if wpis is None:
        raise HTTPException(status_code=404, detail="nie znaleziono domeny")
    domena = wpis.domena
    db.delete(wpis)
    db.commit()
    return _wroc(
        "/helpdesk/firmy",
        f"Poczta z {domena} trafi od teraz do nierozpoznanych. Stare zgłoszenia zostają.",
    )


# --- skrzynka (superadmin) --------------------------------------------------

@router.get("/helpdesk/skrzynka", response_class=HTMLResponse)
def skrzynka(
    request: Request,
    komunikat: str = Query("", max_length=500),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    _superadmin(user)
    return render_admin(
        request, "helpdesk_skrzynka.html", user, "helpdesk-skrzynka",
        ustawienia=db.get(HelpdeskUstawienia, "helpdesk"),
        domyslne_potwierdzenie=helpdesk_wysylka.DOMYSLNE_POTWIERDZENIE,
        domyslne_zamkniecie=helpdesk_wysylka.DOMYSLNE_ZAMKNIECIE,
        komunikat=komunikat,
    )


@router.post("/helpdesk/skrzynka")
async def zapisz_skrzynke(
    request: Request,
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    _superadmin(user)
    formularz = await request.form()
    verify_csrf(request, user, formularz.get("csrf_token"))

    ustawienia = db.get(HelpdeskUstawienia, "helpdesk")
    if ustawienia is None:
        ustawienia = HelpdeskUstawienia(klucz="helpdesk")
        db.add(ustawienia)

    # Pola, ktore moga zostac puste - puste znaczy "nie ustawiono".
    for pole in ("imap_host", "imap_uzytkownik", "imap_folder_docelowy", "smtp_host",
                 "smtp_uzytkownik", "nadawca", "nazwa_nadawcy", "stopka",
                 "potwierdzenie_tresc", "zamkniecie_tresc"):
        if pole in formularz:
            setattr(ustawienia, pole, (formularz.get(pole) or "").strip() or None)

    # Pola wymagane przez baze. Pusta wartosc z formularza nie moze ich
    # wyzerowac - skonczyloby sie bledem zapisu zamiast zapisanymi ustawieniami.
    for pole, domyslna in (("imap_folder", "INBOX"), ("imap_szyfrowanie", "ssl"),
                           ("imap_po_pobraniu", "przeczytana"),
                           ("smtp_szyfrowanie", "starttls")):
        if pole in formularz:
            setattr(ustawienia, pole, (formularz.get(pole) or "").strip() or domyslna)

    for pole, domyslna in (("imap_port", 993), ("smtp_port", 587),
                           ("imap_interwal_sekund", 120)):
        wartosc = (formularz.get(pole) or "").strip()
        setattr(ustawienia, pole, int(wartosc) if wartosc.isdigit() else domyslna)

    for pole in ("usun_zignorowane_po_dniach", "usun_spam_po_dniach"):
        wartosc = (formularz.get(pole) or "").strip()
        # Puste znaczy "nie usuwaj nigdy" i taka jest wartosc domyslna.
        setattr(ustawienia, pole, int(wartosc) if wartosc.isdigit() and int(wartosc) else None)

    # Haslo puste znaczy "zostaw dotychczasowe" - inaczej kazdy zapis
    # ustawien kasowalby poswiadczenia, bo pola hasel wracaja puste.
    for pole, kolumna in (("imap_haslo", "imap_haslo_szyfr"), ("smtp_haslo", "smtp_haslo_szyfr")):
        nowe = (formularz.get(pole) or "").strip()
        if nowe:
            setattr(ustawienia, kolumna, sekrety.zaszyfruj(nowe))

    ustawienia.potwierdzenie_wlaczone = bool(formularz.get("potwierdzenie_wlaczone"))
    ustawienia.zamkniecie_wlaczone = bool(formularz.get("zamkniecie_wlaczone"))
    ustawienia.aktywne = bool(formularz.get("aktywne"))
    audit(db, None, action="helpdesk.skrzynka", target=ustawienia.nadawca or "-",
          ip=client_ip(request), actor=user.email)
    db.commit()

    if formularz.get("sprawdz"):
        try:
            helpdesk_wysylka.sprawdz(db, user.email)
            return _wroc("/helpdesk/skrzynka", f"Wiadomość próbna poszła na {user.email}.")
        except helpdesk_wysylka.BladWysylki as blad:
            return _wroc("/helpdesk/skrzynka", f"Wysyłka nie działa: {blad}")
    return _wroc("/helpdesk/skrzynka", "Ustawienia zapisane.")


@router.post("/helpdesk/skrzynka/pobierz")
def pobierz_teraz(
    request: Request,
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Pobranie poczty na zadanie - bez czekania na kolejny obieg."""
    _superadmin(user)
    verify_csrf(request, user, csrf_token)

    wynik = helpdesk_imap.pobierz(db)
    if "blad" in wynik:
        return _wroc("/helpdesk/skrzynka", f"Odbiór nie powiódł się: {wynik['blad']}")
    if "pominiete" in wynik:
        return _wroc("/helpdesk/skrzynka", wynik["pominiete"])
    return _wroc(
        "/helpdesk/skrzynka",
        f"Pobrano {wynik['pobrane']} wiadomości: {wynik['nowe']} nowych zgłoszeń, "
        f"{wynik['dopisane']} dopisanych, {wynik['nierozpoznane']} nierozpoznanych.",
    )


# --- raporty ----------------------------------------------------------------

@router.get("/helpdesk/raporty/firma", response_class=HTMLResponse)
def raport_firmy(
    request: Request,
    firma: str = Query("", max_length=36),
    okres: str = Query("", max_length=7),
    eksport: str = Query("", max_length=8),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Firma -> technik -> zgloszenie, z eksportem."""
    firmy = _firmy(db, user)
    wybrana = firma if firma in firmy else firmy[0]

    raport = helpdesk_raporty.raport_firmy(db, wybrana, okres)
    if eksport:
        return _plik(raport, eksport)

    return render(
        request, "helpdesk_raport.html", user, ctx, db,
        raport=raport, rodzaj="firma",
        wybor=[(t.id, t.name) for t in firmy_alfabetycznie(db.execute(
            select(Tenant).where(Tenant.id.in_(firmy))
        ).scalars())],
        wybrany=wybrana, okres=okres or helpdesk_raporty.ostatnie_miesiace(1)[0][0],
        miesiace=helpdesk_raporty.ostatnie_miesiace(),
        naglowek_grupy="Technik",
    )


@router.get("/helpdesk/raporty/technik", response_class=HTMLResponse)
def raport_technika(
    request: Request,
    technik: str = Query("", max_length=36),
    okres: str = Query("", max_length=7),
    eksport: str = Query("", max_length=8),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Technik -> firma -> zgloszenie.

    Technik oglada wlasny czas zawsze; czas kolegow tylko w firmach, ktore sam
    obsluguje - i tylko wtedy, gdy jest tam z nim. Superadmin widzi wszystkich.
    """
    firmy = _firmy(db, user)
    dostepni = _technicy(db, firmy)
    if not any(t.id == technik for t in dostepni) and technik != user.id:
        technik = user.id
    # Superadmin nie ma przydzielonych firm, wiec nie ma go na liscie technikow.
    # Bez tego lista pokazywalaby kogos innego niz raport pod nia.
    if not any(t.id == technik for t in dostepni):
        dostepni = [user, *dostepni]

    raport = helpdesk_raporty.raport_technika(
        db, technik, okres, firmy=None if helpdesk.prowadzi_helpdesk(user) else firmy
    )
    if eksport:
        return _plik(raport, eksport)

    return render(
        request, "helpdesk_raport.html", user, ctx, db,
        raport=raport, rodzaj="technik",
        wybor=[(t.id, helpdesk.opis_osoby(t)) for t in dostepni],
        wybrany=technik, okres=okres or helpdesk_raporty.ostatnie_miesiace(1)[0][0],
        miesiace=helpdesk_raporty.ostatnie_miesiace(),
        naglowek_grupy="Firma",
    )


@router.get("/helpdesk/raporty/podsumowanie", response_class=HTMLResponse)
def podsumowanie_czasu(
    request: Request,
    okres: str = Query("", max_length=7),
    eksport: str = Query("", max_length=8),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Caly miesiac na jednym ekranie: technicy w wierszach, firmy w kolumnach.

    Odpowiedz na "ile kto zrobil w tym miesiacu" wymagala dotad otwarcia
    raportu osobno dla kazdego technika. Superadmin widzi tu wszystkich;
    technik - wlasny wiersz i tylko firmy, ktore obsluguje, bo suma godzin
    kolegi nie jest jego sprawa.
    """
    firmy = _firmy(db, user)
    caly = helpdesk.prowadzi_helpdesk(user)
    dane = helpdesk_raporty.podsumowanie(
        db, okres,
        firmy=None if caly else firmy,
        technicy=None if caly else [user.id],
    )
    if eksport:
        return _plik(helpdesk_raporty.podsumowanie_do_raportu(dane), eksport)

    return render(
        request, "helpdesk_podsumowanie.html", user, ctx, db,
        dane=dane, okres=okres or helpdesk_raporty.ostatnie_miesiace(1)[0][0],
        miesiace=helpdesk_raporty.ostatnie_miesiace(),
        wszyscy=caly,
    )


def _plik(raport: helpdesk_raporty.Raport, format_: str) -> Response:
    if format_ == "xlsx":
        tresc = helpdesk_raporty.do_xlsx(raport)
        typ = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        nazwa = helpdesk_raporty.nazwa_pliku(raport, "xlsx")
    elif format_ == "csv":
        tresc = helpdesk_raporty.do_csv(raport)
        typ = "text/csv; charset=utf-8"
        nazwa = helpdesk_raporty.nazwa_pliku(raport, "csv")
    else:
        raise HTTPException(status_code=400, detail="nieznany format eksportu")
    return Response(
        content=tresc, media_type=typ,
        headers={"Content-Disposition": f'attachment; filename="{nazwa}"'},
    )


@router.post("/helpdesk/zgloszenie/{zgloszenie_id}/status/ajax")
def zmien_status_ajax(
    zgloszenie_id: str,
    request: Request,
    stan: str = Form(""),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> JSONResponse:
    zgloszenie = _zgloszenie(db, user, zgloszenie_id, blokuj=True)
    verify_csrf(request, user, csrf_token)

    zamykamy = stan == STATUS_ZAMKNIETE and zgloszenie.status != STATUS_ZAMKNIETE
    try:
        helpdesk.zmien_status(db, zgloszenie, stan, autor=helpdesk.opis_osoby(user))
    except helpdesk.BladHelpdesku as blad:
        raise HTTPException(status_code=400, detail=str(blad)) from blad

    if zamykamy and helpdesk_wysylka.zamkniecie_nalezne(db):
        helpdesk_wysylka.wyslij_zamkniecie(db, zgloszenie, "")

    db.commit()
    return JSONResponse({"ok": True, "status": zgloszenie.status})
