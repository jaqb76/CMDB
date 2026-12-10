"""Panel raportów: ustawienia poczty firmy i definicje raportów cyklicznych.

Osobny moduł, bo ui.py urósł już do rozmiaru, w którym dokładanie kolejnych
tras utrudnia czytanie. Trasy są te same co reszta panelu firmowego - dzielą
kontekst dzierżawcy i sposób renderowania.
"""
from __future__ import annotations

import logging
import urllib.parse

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import DefinicjaRaportu, PortalUser, Tenant, UstawieniaPoczty
from ..services import poczta, raporty, sekrety, slowniki, wykresy
from ..services.auth import client_ip, require_user, verify_csrf
from ..services.scoping import TenantContext, audit
from .ui import render, resolve_tenant, templates

log = logging.getLogger(__name__)
router = APIRouter(tags=["raporty"])

SZYFROWANIA = {"starttls", "ssl", "brak"}


def _definicja(db: Session, ctx: TenantContext, raport_id: str) -> DefinicjaRaportu:
    """Definicja należąca do TEJ firmy - nigdy cudza.

    Warunek na tenant_id jest tu barierą izolacji, a nie optymalizacja:
    bez niego identyfikator z cudzego panelu wystarczyłby, żeby wysłać albo
    skasować raport innej organizacji.
    """
    definicja = db.execute(
        select(DefinicjaRaportu).where(
            DefinicjaRaportu.id == raport_id,
            DefinicjaRaportu.tenant_id == ctx.tenant_id,
        )
    ).scalar_one_or_none()
    if definicja is None:
        raise HTTPException(status_code=404, detail="nie znaleziono raportu")
    return definicja


def _wroc(komunikat: str = "") -> RedirectResponse:
    adres = "/raporty"
    if komunikat:
        adres += "?komunikat=" + urllib.parse.quote(komunikat)
    return RedirectResponse(adres, status_code=status.HTTP_303_SEE_OTHER)


def _zapis_dozwolony(ctx: TenantContext) -> None:
    if not ctx.can_write:
        raise HTTPException(status_code=403, detail="konto ma uprawnienia tylko do odczytu")


@router.get("/raporty", response_class=HTMLResponse)
def strona_raportow(
    request: Request,
    komunikat: str = "",
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    definicje = db.execute(
        select(DefinicjaRaportu)
        .where(DefinicjaRaportu.tenant_id == ctx.tenant_id)
        .order_by(DefinicjaRaportu.nazwa)
    ).scalars().all()

    return render(
        request, "raporty.html", user, ctx, db,
        poczta=db.get(UstawieniaPoczty, ctx.tenant_id),
        definicje=definicje,
        rodzaje=raporty.RODZAJE,
        czestotliwosci=list(raporty.CZESTOTLIWOSCI),
        komunikat=komunikat[:500],
    )


@router.post("/raporty/poczta")
def zapisz_poczte(
    request: Request,
    host: str = Form(...),
    nadawca: str = Form(...),
    port: int = Form(587),
    szyfrowanie: str = Form("starttls"),
    uzytkownik: str = Form(""),
    haslo: str = Form(""),
    nazwa_nadawcy: str = Form(""),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Zapisuje poświadczenia SMTP firmy."""
    _zapis_dozwolony(ctx)
    verify_csrf(request, user, csrf_token)

    wpis = db.get(UstawieniaPoczty, ctx.tenant_id)
    if wpis is None:
        wpis = UstawieniaPoczty(tenant_id=ctx.tenant_id, host="", nadawca="")
        db.add(wpis)

    wpis.host = host.strip()
    wpis.port = port
    wpis.szyfrowanie = szyfrowanie if szyfrowanie in SZYFROWANIA else "starttls"
    wpis.uzytkownik = uzytkownik.strip() or None
    wpis.nadawca = nadawca.strip()
    wpis.nazwa_nadawcy = nazwa_nadawcy.strip() or None
    wpis.aktywne = True
    wpis.ostatni_blad = None
    # Puste pole hasła znaczy "zostaw poprzednie". Inaczej każda zmiana portu
    # albo nazwy nadawcy wymagałaby wpisywania hasła od nowa, co kończy się
    # trzymaniem go w notatniku obok.
    if haslo:
        wpis.haslo_szyfr = sekrety.zaszyfruj(haslo)

    audit(db, ctx, action="poczta.zapisana", target=wpis.host, ip=client_ip(request))
    db.commit()
    return _wroc("Ustawienia poczty zapisane.")


@router.post("/raporty/poczta/test")
def sprawdz_poczte(
    request: Request,
    adres: str = Form(...),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Wysyła wiadomość próbna.

    Jedyny pewny sposób sprawdzenia ustawień: poprawnie wyglądająca
    konfiguracja i działająca konfiguracja to dwie różne rzeczy.
    """
    _zapis_dozwolony(ctx)
    verify_csrf(request, user, csrf_token)

    wpis = db.get(UstawieniaPoczty, ctx.tenant_id)
    try:
        poczta.sprawdz(db, ctx.tenant_id, adres.strip())
        komunikat = f"Wiadomość próbna wysłana na {adres.strip()}."
        if wpis is not None:
            wpis.ostatni_blad = None
    except poczta.BladPoczty as exc:
        komunikat = f"Nie udało się wysłać: {exc}"
        if wpis is not None:
            wpis.ostatni_blad = str(exc)[:1000]
    db.commit()
    return _wroc(komunikat)


@router.post("/raporty/definicje")
def dodaj_raport(
    request: Request,
    nazwa: str = Form(...),
    rodzaj: str = Form(...),
    adresaci: str = Form(...),
    czestotliwosc: str = Form("tygodniowo"),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    _zapis_dozwolony(ctx)
    verify_csrf(request, user, csrf_token)

    if rodzaj not in raporty.RODZAJE:
        raise HTTPException(status_code=400, detail="nieznany rodzaj raportu")
    if czestotliwosc not in raporty.CZESTOTLIWOSCI:
        raise HTTPException(status_code=400, detail="nieznana częstotliwość")

    definicja = DefinicjaRaportu(
        tenant_id=ctx.tenant_id,
        nazwa=nazwa.strip()[:200],
        rodzaj=rodzaj,
        czestotliwosc=czestotliwosc,
        adresaci=adresaci.strip(),
        utworzyl=user.email,
    )
    if not raporty.adresaci(definicja):
        raise HTTPException(status_code=400, detail="nie podano poprawnego adresu")

    db.add(definicja)
    audit(db, ctx, action="raport.dodany", target=definicja.nazwa, ip=client_ip(request))
    db.commit()
    return _wroc(f"Dodano raport {definicja.nazwa}.")


@router.post("/raporty/definicje/{raport_id}/usun")
def usun_raport(
    request: Request,
    raport_id: str,
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    _zapis_dozwolony(ctx)
    verify_csrf(request, user, csrf_token)
    definicja = _definicja(db, ctx, raport_id)
    nazwa = definicja.nazwa
    db.delete(definicja)
    audit(db, ctx, action="raport.usuniety", target=nazwa, ip=client_ip(request))
    db.commit()
    return _wroc(f"Usunięto raport {nazwa}.")


@router.post("/raporty/definicje/{raport_id}/wyslij")
def wyslij_teraz(
    request: Request,
    raport_id: str,
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Wysyłka na żądanie, bez czekania na termin z harmonogramu."""
    _zapis_dozwolony(ctx)
    verify_csrf(request, user, csrf_token)
    definicja = _definicja(db, ctx, raport_id)
    raporty.wyslij_raport(db, definicja)

    if definicja.ostatni_status == "ok":
        return _wroc(f"Raport {definicja.nazwa} wysłany.")
    return _wroc(f"Nie udało się wysłać: {definicja.ostatni_blad}")


@router.get("/raporty/podglad/{rodzaj}", response_class=HTMLResponse)
def podglad_raportu(
    rodzaj: str,
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Podgląd WIADOMOŚCI, tak jak zobaczy ją adresat.

    To celowo wersja pocztowa, a nie ta ze strony: przed rozesłaniem raportu
    warto zobaczyć dokładnie to, co dostana ludzie, razem z ograniczeniami
    klientów poczty. Widok w panelu (/raporty/widok) rysuje te same liczby
    ładniej, bo przeglądarka nie ma tych ograniczeń.
    """
    if rodzaj not in raporty.RODZAJE:
        raise HTTPException(status_code=404, detail="nieznany rodzaj raportu")
    tenant = db.get(Tenant, ctx.tenant_id)
    html, _ = raporty.renderuj(raporty.zbuduj(db, tenant, rodzaj))
    return HTMLResponse(html)


# --- dane zakupu i gwarancji ------------------------------------------------

@router.post("/assets/{asset_id}/zakup")
def zapisz_zakup(
    request: Request,
    asset_id: str,
    purchase_date: str = Form(""),
    warranty_until: str = Form(""),
    dostawca_id: str = Form(""),
    purchase_price: str = Form(""),
    purchase_currency: str = Form(""),
    invoice_number: str = Form(""),
    support_contract: str = Form(""),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Dane, których agent nie ma skąd znać.

    Data zakupu, gwarancja i numer faktury nie wynikają z niczego, co da się
    odczytać z maszyny - wpisuje je człowiek. Data końca gwarancji jest
    najważniejsza, bo na niej opiera się raport o wygasającym wsparciu.
    """
    from datetime import date as _date

    from ..models import Asset

    _zapis_dozwolony(ctx)
    verify_csrf(request, user, csrf_token)

    maszyna = db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.tenant_id == ctx.tenant_id)
    ).scalar_one_or_none()
    if maszyna is None:
        raise HTTPException(status_code=404, detail="nie znaleziono maszyny")

    def data(wartosc: str):
        wartosc = (wartosc or "").strip()
        if not wartosc:
            return None
        try:
            return _date.fromisoformat(wartosc)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"niepoprawna data: {wartosc}") from exc

    def kwota(wartosc: str):
        wartosc = (wartosc or "").strip().replace(",", ".")
        if not wartosc:
            return None
        try:
            return float(wartosc)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="niepoprawna kwota") from exc

    maszyna.purchase_date = data(purchase_date)
    maszyna.warranty_until = data(warranty_until)
    try:
        dostawca = slowniki.wybierz(db, ctx, "dostawca", dostawca_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    maszyna.dostawca_id = dostawca.id if dostawca else None
    maszyna.purchase_price = kwota(purchase_price)
    maszyna.purchase_currency = purchase_currency.strip()[:8].upper() or None
    maszyna.invoice_number = invoice_number.strip()[:120] or None
    maszyna.support_contract = support_contract.strip()[:200] or None

    audit(db, ctx, action="asset.zakup", target=maszyna.hostname, ip=client_ip(request))
    db.commit()
    return RedirectResponse(f"/assets/{asset_id}#overview",
                            status_code=status.HTTP_303_SEE_OTHER)


@router.get("/raporty/widok/{rodzaj}", response_class=HTMLResponse)
def widok_raportu(
    request: Request,
    rodzaj: str,
    raport_id: str = "",
    kolumny: list[str] = Query(default=[]),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Pełny raport na stronie, wraz z wyborem kolumn.

    Ta sama treść idzie potem poczta - widok różniący się od wysyłki byłby
    gorszy niż jego brak.

    Kolumny można zmieniać zawsze, także bez wskazanego raportu: wybór
    z adresu działa od razu na tym, co widać. Zapisanie go przy definicji
    jest osobnym krokiem - dopiero wtedy obowiązuje także wysyłkę.
    """
    from ..services import kolumny as katalog

    if rodzaj not in raporty.RODZAJE:
        raise HTTPException(status_code=404, detail="nieznany rodzaj raportu")

    definicja = _definicja(db, ctx, raport_id) if raport_id else None
    # Wybór z adresu ma pierwszeństwo - to on jest tym, co użytkownik właśnie
    # kliknął. Zapis przy definicji służy za wartość wyjściowa.
    wybor = list(kolumny) if kolumny else (definicja.kolumny if definicja else None)

    tenant = db.get(Tenant, ctx.tenant_id)
    raport = raporty.zbuduj(db, tenant, rodzaj, wybor)
    # Strona renderuje się własnym szablonem, a nie tym od poczty. Wiadomość
    # musi mieć styl wpisany w atrybuty i tabele zamiast siatki, bo klienty
    # poczty wycinają sekcje <style> i nie renderują SVG. Wtłoczenie tego
    # samego kodu w panel dawało jasne tło w ciemnym motywie i wykresy
    # słupkowe zamiast kołowych. Liczby pochodzą z tego samego źródła.
    tresc = templates.get_template("raport_tresc.html").render(
        raport=raport, wykresy=wykresy
    )

    return render(
        request, "raport_widok.html", user, ctx, db,
        raport=raport,
        tresc=tresc,
        rodzaj=rodzaj,
        rodzaje=raporty.RODZAJE,
        definicja=definicja,
        definicje=db.execute(
            select(DefinicjaRaportu)
            .where(DefinicjaRaportu.tenant_id == ctx.tenant_id)
            .order_by(DefinicjaRaportu.nazwa)
        ).scalars().all(),
        grupy_kolumn=katalog.grupy(),
        wybrane_klucze={k["klucz"] for k in raport["kolumny"]},
    )


@router.post("/raporty/definicje/{raport_id}/kolumny")
def zapisz_kolumny(
    request: Request,
    raport_id: str,
    kolumny: list[str] = Form(default=[]),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Zapisuje wybór kolumn przy definicji raportu.

    Kolejność zaznaczenia nie ma znaczenia - zapisujemy w kolejności
    katalogu, żeby tabela zawsze wyglądała tak samo niezależnie od tego,
    w jakiej kolejności ktoś klikał.
    """
    from ..services import kolumny as katalog

    _zapis_dozwolony(ctx)
    verify_csrf(request, user, csrf_token)
    definicja = _definicja(db, ctx, raport_id)

    wybrane = [k["klucz"] for k in katalog.KOLUMNY if k["klucz"] in set(kolumny)]
    definicja.kolumny = wybrane or None
    audit(db, ctx, action="raport.kolumny", target=definicja.nazwa, ip=client_ip(request))
    db.commit()

    return RedirectResponse(
        f"/raporty/widok/{definicja.rodzaj}?raport_id={definicja.id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )
