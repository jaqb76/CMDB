"""Panel WWW: logowanie, lista maszyn, szczegoly, opiekunowie, tokeny.

Widoki renderowane po stronie serwera (Jinja2) - bez SPA i bez publicznego
API przegladarkowego, dzieki czemu powierzchnia ataku jest minimalna.
Kazde zapytanie o dane przechodzi przez services.scoping - nie ma sciezki,
ktora czytalaby maszyny bez filtra tenant_id.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import urllib.parse

from markupsafe import Markup
from datetime import date, datetime, timedelta
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
)
from fastapi.templating import Jinja2Templates
from jinja2 import ChainableUndefined, Undefined
from sqlalchemy import case, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .. import wersja
from ..config import get_settings
from ..db import get_db
from ..models import (
    KATEGORIE_SLOWNIKA,
    LIFECYCLE_AKTYWNY,
    LIFECYCLE_WYCOFANY,
    TYP_KOMPUTER,
    TYPY_SPRZETU,
    ZRODLO_AGENT,
    ZRODLO_RECZNE,
    AgentCredential,
    Asset,
    AssetChange,
    DiscoveryPolicy,
    EnrollmentToken,
    InventorySnapshot,
    MonitorUslugi,
    PortalUser,
    Tenant,
    WpisSlownika,
    utcnow,
)
from ..discovery_policy import ScanPolicy
from ..security import (
    generate_token,
    hash_password,
    issue_csrf_token,
    load_download_key,
    sign_download_key,
    sign_session,
    verify_password,
)
from ..services import (
    changes, cve, duplicates, funkcje_agenta, logowanie, mobilna, monitoring, nutanix, pakiet, pulpit,
    qr, rodzaje, scoping, slowniki, tozsamosc, upgrades, ustawienia, zewnetrzne,
)
from ..services import schemat as definicje_pol
from ..services import wiedza_dopasowanie
from ..services import ome as ome_sprzet
from ..services.auth import (
    LoginRequired,
    authenticate_user,
    client_ip,
    current_user,
    firmy_helpdesku,
    firmy_konta,
    naive_utc,
    require_superadmin,
    require_user,
    tenant_context_for,
    verify_csrf,
    widzi_wszystkie_firmy,
)
from ..services.scoping import TenantContext, audit
from . import download

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
_ODCISKI: dict[str, tuple[tuple[int, int], str]] = {}
# ChainableUndefined: brak sekcji w raporcie (np. maszyna jeszcze nie raportowala)
# nie moze wywalac calego widoku - '{{ a.b.c }}' renderuje sie pusto zamiast rzucac.
templates.env.undefined = ChainableUndefined
log = logging.getLogger(__name__)
router = APIRouter(tags=["ui"])


# --- filtry szablonow -------------------------------------------------------

def _missing(value) -> bool:
    return value is None or isinstance(value, Undefined)


def _na_date(value):
    """Daty z raportow agenta sa w JSON-ie napisami ISO, a nie datami.

    Filtry dostawaly wiec raz obiekt daty (kolumny bazy), a raz napis
    (tresc raportu) - i na napisie wywracaly sie bledem o brakujacym
    tzinfo. Rozpoznajemy oba przypadki tutaj, zamiast w kazdym szablonie.
    """
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return value


def _fmt_dt(value):
    """Chwila jako element <time> - przegladarka przelicza ja na strefe czytajacego.

    Serwer liczy wszystko w UTC i tak to zapisuje, bo strefa serwera nie moze
    wplywac na dane. Ale czlowiek oglada raport w swojej strefie i "16:25 UTC"
    zmusza go do liczenia w pamieci - a przy sprawdzaniu, czy agent zglosil sie
    po ostatniej zmianie, latwo sie wtedy pomylic o dwie godziny.

    W atrybucie datetime zostaje zapis UTC z oznaczeniem strefy, wiec jest
    jednoznaczny; app.js podmienia sama tresc. Bez JavaScriptu widac nadal
    poprawna godzine UTC - gorzej, ale nie blednie.
    """
    if _missing(value):
        return "-"
    value = naive_utc(_na_date(value))
    if not value:
        return "-"
    znacznik = value.strftime("%Y-%m-%dT%H:%M:%SZ")
    widoczne = value.strftime("%Y-%m-%d %H:%M UTC")
    return Markup('<time datetime="{}" data-czas>{}</time>').format(znacznik, widoczne)


def _fmt_ago(value) -> str:
    if _missing(value):
        return "nigdy"
    value = naive_utc(_na_date(value))
    if not value:
        return "nigdy"
    delta = utcnow() - value
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return "przed chwila"
    if seconds < 3600:
        return f"{seconds // 60} min temu"
    if seconds < 86400:
        return f"{seconds // 3600} godz. temu"
    return f"{seconds // 86400} dni temu"


def _fmt_bytes(value) -> str:
    if _missing(value):
        return "-"
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit in ("B", "KB") else f"{size:.1f} {unit}"
        size /= 1024
    return "-"


def _pretty_json(value) -> str:
    if _missing(value):
        return "{}"
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=False)


def _odcisk(nazwa: str) -> str:
    """Adres pliku statycznego ze znacznikiem jego tresci.

    Bez tego przegladarka trzyma poprzedni arkusz stylow tak dlugo, jak uzna
    za stosowne - poprawka wygladu byla wdrozona na serwerze, a uzytkownik
    dalej ogladal stary uklad i nie mial powodu podejrzewac pamieci
    podrecznej. Znacznik zmienia sie razem z plikiem, wiec nowa wersja jest
    dla przegladarki innym adresem i pobiera ja natychmiast.

    Skrot liczymy raz na wersje pliku. Kluczem pamieci jest czas modyfikacji
    i rozmiar, wiec podmiana arkusza albo skryptu jest widoczna bez restartu
    procesu - inaczej poprawka wygladu wygladala na nieskuteczna, bo adres
    z ?v= sie nie zmienial i przegladarka podawala plik ze swojej pamieci.
    """
    plik = STATIC_DIR / nazwa
    try:
        stan = plik.stat()
    except OSError:
        # Brak pliku nie jest powodem, zeby strona sie nie otworzyla.
        return f"/static/{nazwa}"
    wersja = (stan.st_mtime_ns, stan.st_size)
    zapamietane = _ODCISKI.get(nazwa)
    if zapamietane is None or zapamietane[0] != wersja:
        try:
            skrot = hashlib.sha256(plik.read_bytes()).hexdigest()[:10]
        except OSError:
            return f"/static/{nazwa}"
        zapamietane = (wersja, f"/static/{nazwa}?v={skrot}")
        _ODCISKI[nazwa] = zapamietane
    return zapamietane[1]


templates.env.globals["zasob"] = _odcisk
# Platformy wirtualizacji (nazwa, producent, narzedzia goscia...) - szablony
# biora opis stad, zamiast wyliczac dostawcow w kazdym miejscu.
templates.env.globals["platformy"] = nutanix.DOSTAWCY

# Oznaczenie instancji jako GLOBAL, a nie wartosc doklejana przy kazdym
# renderowaniu: musi byc na kazdej stronie, takze na logowaniu i w pomocy,
# ktore maja wlasne, osobne wywolania. Jedna zapomniana strona to dokladnie
# ta strona, na ktorej ktos pomyli instancje.
templates.env.globals["instancja"] = get_settings().etykieta_instancji
templates.env.globals["instancja_barwa"] = get_settings().instancja_barwa

templates.env.filters["dt"] = _fmt_dt
templates.env.filters["ago"] = _fmt_ago
templates.env.filters["bytes"] = _fmt_bytes
templates.env.filters["pretty_json"] = _pretty_json
templates.env.filters["zmiany"] = changes.odmiana_zmian


def _fmt_czas(minuty) -> str:
    """Minuty jako "1 h 35 min" - ta sama postac w panelu i w eksporcie."""
    from ..services.helpdesk import formatuj_czas

    if _missing(minuty):
        return "-"
    try:
        return formatuj_czas(int(minuty))
    except (TypeError, ValueError):
        return "-"


templates.env.filters["czas"] = _fmt_czas


# --- kontekst tenanta -------------------------------------------------------

def resolve_tenant(
    request: Request,
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> TenantContext:
    """Ktora firme oglada to konto w tym zapytaniu.

    Superadmin i audytor globalny przelaczaja sie parametrem ?tenant=<slug>
    (zapamietanym w ciasteczku). Technik helpdesku tak samo, ale wylacznie
    miedzy firmami, ktore dostal. Zwykly uzytkownik ma swoja firme na sztywno.
    Audytor dostaje kontekst bez prawa zapisu - decyduje o tym
    tenant_context_for, wiec nie da sie tego tu przeoczyc."""
    if widzi_wszystkie_firmy(user):
        slug = request.query_params.get("tenant") or request.cookies.get("cmdb_tenant")
        tenant = None
        if slug:
            tenant = db.execute(select(Tenant).where(Tenant.slug == slug)).scalar_one_or_none()
        if tenant is None:
            tenant = db.execute(
                select(Tenant).where(Tenant.is_active.is_(True)).order_by(Tenant.name)
            ).scalars().first()
        if tenant is None:
            raise HTTPException(status_code=404, detail="brak zdefiniowanych firm")
        return tenant_context_for(user, tenant)

    # Technik helpdesku nie nalezy do zadnej firmy, a obsluguje kilka - wybiera
    # miedzy nimi tak samo jak superadmin, tyle ze lista konczy sie na tych,
    # ktore dostal. Poza ta liste nie da sie wyjsc parametrem w adresie:
    # nieznany slug nie jest bledem, tylko wraca do pierwszej dozwolonej firmy.
    firmy = firmy_konta(db, user)
    if not firmy:
        if user.tenant_id:
            raise HTTPException(status_code=403, detail="firma nieaktywna")
        raise HTTPException(status_code=403, detail="konto nie jest przypisane do firmy")

    slug = request.query_params.get("tenant") or request.cookies.get("cmdb_tenant")
    wybrana = next((t for t in firmy if t.slug == slug), None) if slug else None
    wybrana = wybrana or firmy[0]
    return tenant_context_for(
        user, wybrana, helpdesk=wybrana.id in firmy_helpdesku(db, user)
    )


def helpdesk_czeka(db: Session, user: PortalUser) -> int:
    """Liczba zgloszen czekajacych na odpowiedz tego konta.

    Technik liczy swoje firmy, superadmin wszystkie obslugiwane. Blad tutaj
    nie moze przewrocic strony: znacznik na belce jest dodatkiem, a nie
    trescia, dla ktorej ktos wszedl.
    """
    from ..services import helpdesk

    try:
        return helpdesk.ile_czeka(db, helpdesk.firmy_technika(db, user))
    except SQLAlchemyError:
        log.warning("nie policzylem czekajacych zgloszen", exc_info=True)
        return 0


def render(
    request: Request,
    template: str,
    user: PortalUser,
    ctx: TenantContext | None,
    db: Session,
    **extra,
) -> HTMLResponse:
    settings = get_settings()
    # Lista do przelacznika firm w pasku. Dla konta z jedna firma zostaje
    # pusta - nie ma miedzy czym wybierac.
    tenants = firmy_konta(db, user)
    if len(tenants) < 2:
        tenants = []
    widzi_helpdesk = bool(user.is_superadmin or firmy_helpdesku(db, user))
    payload = {
        "request": request,
        "user": user,
        "ctx": ctx,
        "motyw": motyw_z_ciasteczka(request),
        # Stopka na kazdej stronie: pytanie "na czym pracujemy" pada przy
        # kazdym zgloszeniu, a strona przed wdrozeniem i po nim wyglada
        # tak samo.
        "wersja_portalu": wersja.opis(),
        "csrf_token": issue_csrf_token(user.id),
        "all_tenants": tenants,
        "strona_po_zmianie_firmy": strona_po_zmianie_firmy(request.url.path),
        # Menu helpdesku widzi tylko ten, kto obsluguje zgloszenia - pozycja,
        # ktora kazdemu innemu odpowiada odmowa, jest gorsza niz jej brak.
        "helpdesk_widoczny": widzi_helpdesk,
        # Ile spraw czeka na NASZA odpowiedz. Liczba jest tu, a nie tylko na
        # ekranie zgloszen, bo technik siedzi caly dzien na innych stronach -
        # a wiadomosc od klienta nie przychodzi wtedy, gdy na nia patrzy.
        "czeka_w_helpdesku": (
            helpdesk_czeka(db, user) if widzi_helpdesk else 0
        ),
        # Prog braku kontaktu moze byc ustawiony per firma - szablony maja
        # pokazywac te wartosc, ktora faktycznie obowiazuje.
        "stale_after_hours": ustawienia.prog_bez_kontaktu(
            db.get(Tenant, ctx.tenant_id) if ctx else None
        ),
        **extra,
    }
    return templates.TemplateResponse(request, template, payload)


@router.get("/pomoc", response_class=HTMLResponse)
def pomoc(request: Request, user: PortalUser = Depends(require_user)) -> Response:
    """Samodzielny podręcznik dostępny dopiero po zalogowaniu do portalu."""
    return templates.TemplateResponse(request, "pomoc.html", {"user": user})


# Minimalna dlugosc hasla panelu. Ta sama wartosc obowiazuje przy zakladaniu
# konta w administracji (api/admin.py importuje ja stad), zeby nie dalo sie
# ustawic hasla slabszego niz przy zalozeniu konta.
MIN_DLUGOSC_HASLA = 12

# Dozwolone wartosci ciasteczka motywu. Pusta - motyw z ustawien systemu.
MOTYWY = {"jasny", "ciemny"}


def motyw_z_ciasteczka(request: Request) -> str:
    """Wybrany motyw, wstawiany do atrybutu data-theme.

    Renderuje go serwer, a nie JavaScript: inaczej przy kazdym wejsciu
    mignelaby wersja jasna, zanim skrypt zdazy ustawic atrybut. Wartosc
    trafia wprost do HTML, wiec przepuszczamy wylacznie znane nazwy.
    """
    wybrany = (request.cookies.get("cmdb_motyw") or "").strip().lower()
    return wybrany if wybrany in MOTYWY else ""


def _wpis_id(wpis) -> str | None:
    """Identyfikator wpisu slownika albo None - formularze podaja nazwy."""
    return wpis.id if wpis is not None else None


def _require_write(ctx: TenantContext) -> None:
    if not ctx.can_write:
        raise HTTPException(status_code=403, detail="konto ma uprawnienia tylko do odczytu")


# --- logowanie --------------------------------------------------------------

@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, user: PortalUser | None = Depends(current_user)) -> Response:
    if user is not None:
        return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
    komunikat = ("Hasło ustawione. Zaloguj się nowym hasłem."
                 if request.query_params.get("haslo") == "zmienione" else None)
    return templates.TemplateResponse(
        request, "login.html",
        {"request": request, "error": None, "komunikat": komunikat,
         "motyw": motyw_z_ciasteczka(request), "zewnetrzni": zewnetrzne.wlaczeni()},
    )


@router.get("/login/sposob")
def login_sposob(login: str = Query("", max_length=320), db: Session = Depends(get_db)) -> dict:
    """Jak zostanie sprawdzone haslo dla tego loginu - do podpowiedzi w formularzu.

    Odpowiedz zalezy wylacznie od domeny, nie od tego, czy konto istnieje,
    wiec nie da sie nia sprawdzac, kto ma konto.
    """
    return tozsamosc.sposob_logowania(db, login)


@router.post("/login")
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    settings = get_settings()
    ip = client_ip(request)

    def odmow(komunikat: str, kod: int = status.HTTP_401_UNAUTHORIZED):
        return templates.TemplateResponse(
            request,
            "login.html",
            {"request": request, "error": komunikat, "motyw": motyw_z_ciasteczka(request),
             "login": email, "zewnetrzni": zewnetrzne.wlaczeni()},
            status_code=kod,
        )

    do_kiedy = logowanie.zablokowane_do(db, email, ip)
    if do_kiedy is not None:
        # Nie sprawdzamy nawet hasla: inaczej blokada mowilaby, ktore haslo
        # jest poprawne, roznym czasem odpowiedzi.
        audit(db, None, action="login.blocked", target=email, ip=ip, actor=email)
        db.commit()
        return odmow(
            f"Logowanie zablokowane po nieudanych próbach. Spróbuj po "
            f"{do_kiedy.strftime('%Y-%m-%d %H:%M')} UTC.",
            status.HTTP_429_TOO_MANY_REQUESTS,
        )

    wynik = tozsamosc.uwierzytelnij(db, email, password)
    user = wynik.user
    if user is None and wynik.powod in ("katalog", "brak_dostepu", "lokalne_wylaczone"):
        # Awaria katalogu albo brak grupy to nie jest zgadywanie hasla -
        # nie liczymy tego do blokady, ale zostawiamy slad w audycie.
        audit(db, None, action=f"login.odmowa.{wynik.powod}", target=email, ip=ip, actor=email)
        db.commit()
        return odmow(tozsamosc.KOMUNIKATY[wynik.powod],
                     status.HTTP_503_SERVICE_UNAVAILABLE if wynik.powod == "katalog"
                     else status.HTTP_403_FORBIDDEN)
    if user is None:
        audit(db, None, action="login.failed", target=email, ip=ip, actor=email)
        db.commit()
        zalozona = logowanie.odnotuj_niepowodzenie(
            db, email, ip, settings.login_max_failures, settings.login_lockout_hours
        )
        if zalozona is not None:
            return odmow(
                f"Zbyt wiele nieudanych prób. Logowanie zablokowane do "
                f"{zalozona.strftime('%Y-%m-%d %H:%M')} UTC.",
                status.HTTP_429_TOO_MANY_REQUESTS,
            )
        # Komunikat jest ten sam dla zlego adresu i zlego hasla - inaczej
        # dalby sie uzyc do sprawdzania, ktore konta istnieja.
        return odmow(tozsamosc.KOMUNIKATY["haslo"])

    logowanie.wyczysc(db, email, ip)
    from .logowanie_ui import po_hasle

    return po_hasle(request, db, user, wynik.sposob)


@router.post("/logout")
def logout(request: Request) -> Response:
    settings = get_settings()
    response = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(settings.session_cookie, path="/")
    return response


@router.post("/konto/wyloguj-wszystkie")
def logout_all(request: Request, csrf_token: str = Form(""),
               user: PortalUser = Depends(require_user), db: Session = Depends(get_db)) -> Response:
    verify_csrf(request, user, csrf_token)
    from ..services import biometria

    user.session_version = PortalUser.session_version + 1
    biometria.odlacz_wszystkie(db, user.id, "wylogowanie ze wszystkich urządzeń")
    audit(db, None, action="session.revoke_all", actor=user.email, ip=client_ip(request))
    db.commit()
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(get_settings().session_cookie, path="/")
    return response


@router.post("/assets/{asset_id}/enrollment/unblock")
def unblock_enrollment(asset_id: str, request: Request, csrf_token: str = Form(""),
                      user: PortalUser = Depends(require_user),
                      ctx: TenantContext = Depends(resolve_tenant),
                      db: Session = Depends(get_db)) -> Response:
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)
    asset = db.execute(scoping.assets_query(ctx).where(Asset.id == asset_id).with_for_update()).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail="nie znaleziono maszyny")
    # Odblokowanie nie przywraca starych kluczy.
    for credential in db.execute(select(AgentCredential).where(
        AgentCredential.asset_id == asset.id, AgentCredential.revoked_at.is_(None)
    )).scalars():
        credential.revoked_at = utcnow()
    asset.enrollment_blocked = False
    audit(db, ctx, action="agent.enrollment_unblocked", target=asset.hostname, ip=client_ip(request))
    db.commit()
    return RedirectResponse(f"/assets/{asset.id}", status_code=303)


_CEL_PO_ZMIANIE_FIRMY = re.compile(
    r"/assets/[A-Za-z0-9-]{1,64}(#[a-z]{1,32})?"
    r"|/monitoring/[A-Za-z0-9-]{1,64}"
    r"|/wiedza/[ap]/[A-Za-z0-9-]{1,64}"
    r"|/wiedza/nowy\?przestrzen=[A-Za-z0-9-]{1,64}")

# Strony, ktore istnieja w kazdej firmie. Przelacznik w pasku zostawia na nich
# uzytkownika, zamiast odsylac go na pulpit.
_STRONY_FIRMY = (
    "/assets", "/do-zrobienia", "/duplikaty", "/helpdesk", "/jakosc", "/monitoring", "/pobierz",
    "/raporty", "/relacje", "/slowniki", "/tokens", "/wersje-agentow", "/wiedza",
    "/wirtualizacja", "/wykrywanie", "/zmiany",
)


def strona_po_zmianie_firmy(sciezka: str) -> str:
    """Strona, na ktorej zostaje przelacznik firm uzyty pod tym adresem.

    Karta maszyny czy artykul naleza do poprzedniej firmy, wiec z nich
    wracamy na liste tego samego dzialu. Filtry pomijamy z tego samego powodu.
    """
    return next(
        (s for s in _STRONY_FIRMY if sciezka == s or sciezka.startswith(s + "/")), "/"
    )


@router.get("/switch-tenant")
def switch_tenant(
    slug: str = Query(...),
    dalej: str = Query("", max_length=200),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    # Wybor jest ograniczony ta sama lista, ktorej uzywa resolve_tenant -
    # inaczej ciasteczko ustawione tu otwieraloby firme, ktorej zapytania
    # i tak nie pokaza, a uzytkownik widzialby pusty panel zamiast odmowy.
    tenant = next((t for t in firmy_konta(db, user) if t.slug == slug), None)
    if tenant is None:
        raise HTTPException(status_code=403, detail="to konto nie ma dostępu do tej firmy")
    # Dalej wylacznie na znana strone panelu, karte maszyny albo strone bazy
    # wiedzy - dowolny adres zrobilby z tej trasy otwarte przekierowanie.
    cel = dalej if dalej in _STRONY_FIRMY or _CEL_PO_ZMIANIE_FIRMY.fullmatch(dalej) else "/"
    response = RedirectResponse(cel, status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie("cmdb_tenant", tenant.slug, httponly=True, samesite="lax", path="/")
    return response


# --- dashboard --------------------------------------------------------------

@router.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    odswiez: bool = Query(False),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    stale_before = ustawienia.granica_aktywnosci(db.get(Tenant, ctx.tenant_id))
    tydzien_temu = pulpit.od_tygodnia()

    def ile(*warunki) -> int:
        return db.execute(
            select(func.count(Asset.id)).where(Asset.tenant_id == ctx.tenant_id, *warunki)
        ).scalar_one()

    total = ile()
    z_agentem = ile(Asset.zrodlo == ZRODLO_AGENT)
    # Wpisy reczne nie maja agenta - do liczby "bez kontaktu" nie wchodza.
    stale = ile(Asset.zrodlo == ZRODLO_AGENT, Asset.last_seen < stale_before)
    unassigned = ile(Asset.owner_id.is_(None))
    # Przyrost z ostatniego tygodnia: czy ewidencja rosnie, czy stoi.
    nowe = ile(Asset.first_seen >= tydzien_temu)
    nowe_z_agentem = ile(Asset.zrodlo == ZRODLO_AGENT, Asset.first_seen >= tydzien_temu)

    # Systemy operacyjne opisuja wylacznie sprzet z agentem. Monitor albo
    # przelacznik nie ma systemu i nie powinien powiekszac slupka "nieznany".
    by_os = db.execute(
        select(Asset.os_family, func.count(Asset.id))
        .where(Asset.tenant_id == ctx.tenant_id, Asset.zrodlo == ZRODLO_AGENT)
        .group_by(Asset.os_family)
    ).all()
    # Podzial na rodzaje odpowiada na pytanie "co my w ogole mamy" - przy
    # monitorach i sprzecie sieciowym sama liczba wpisow niczego nie mowi.
    by_typ = db.execute(
        select(Asset.typ, func.count(Asset.id))
        .where(Asset.tenant_id == ctx.tenant_id)
        .group_by(Asset.typ)
        .order_by(func.count(Asset.id).desc())
    ).all()
    typy = rodzaje.etykiety(db, ctx)

    # Zamiast przegladu wszystkich zasobow - maszyny, od ktorych trzeba
    # zaczac: najwiecej podatnosci z gotowa poprawka.
    podatne = pulpit.najbardziej_podatne(db, ctx.tenant_id, odswiez=odswiez)

    # Klasyczny pulpit wciaz pokazuje osobno zgloszenia agentow i wpisy reczne.
    recent = db.execute(
        scoping.assets_query(ctx)
        .where(Asset.zrodlo == ZRODLO_AGENT)
        .order_by(Asset.last_seen.desc()).limit(10)
    ).scalars().all()
    reczne = db.execute(
        scoping.assets_query(ctx)
        .where(Asset.zrodlo == ZRODLO_RECZNE)
        .order_by(Asset.last_seen.desc()).limit(10)
    ).scalars().all()
    changed = db.execute(
        scoping.assets_query(ctx)
        .where(Asset.last_change_at.is_not(None))
        .order_by(Asset.last_change_at.desc())
        .limit(10)
    ).scalars().all()

    return render(
        request,
        "dashboard.html",
        user,
        ctx,
        db,
        total=total,
        stale=stale,
        unassigned=unassigned,
        by_os=by_os,
        by_typ=by_typ,
        typy=typy,
        z_agentem=z_agentem,
        bez_agenta=total - z_agentem,
        nowe=nowe,
        nowe_z_agentem=nowe_z_agentem,
        wykres_typy=pulpit.rodzaje_sprzetu(by_typ, typy),
        wykres_systemy=pulpit.systemy(by_os),
        wersje=pulpit.wersje_agentow(db, ctx.tenant_id),
        nazwa_systemu=pulpit.nazwa_systemu,
        podatne=podatne,
        recent=recent,
        reczne=reczne,
        changed=changed,
        teraz=utcnow(),
        # Monitorowane uslugi trafiaja na pulpit, bo awaria uslugi jest
        # jedyna rzecza w tym panelu, ktora wymaga reakcji TERAZ - reszta
        # opisuje stan, ktory zaczekaja do jutra.
        uslugi=monitoring.podsumowanie(db, ctx.tenant_id),
    )


# --- maszyny ----------------------------------------------------------------

@router.get("/assets", response_class=HTMLResponse)
def asset_list(
    request: Request,
    q: str = Query("", max_length=200),
    os_family: str = Query("", max_length=32),
    owner: str = Query("", max_length=36),
    state: str = Query("", max_length=16),
    lifecycle: str = Query("", max_length=16),
    typ: str = Query("", max_length=32),
    lokalizacja: str = Query("", max_length=200),
    zrodlo: str = Query("", max_length=16),
    funkcja: str = Query("", max_length=32),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    granica = ustawienia.granica_aktywnosci(db.get(Tenant, ctx.tenant_id))
    stmt = scoping.assets_query(ctx)

    if q:
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Asset.hostname.ilike(pattern),
                Asset.fqdn.ilike(pattern),
                Asset.serial_number.ilike(pattern),
                Asset.primary_ip.ilike(pattern),
                Asset.role_label.ilike(pattern),
                Asset.lokalizacja.has(slowniki.pasuje_do_lokalizacji(pattern)),
            )
        )
    if os_family:
        stmt = stmt.where(Asset.os_family == os_family)
    if typ:
        stmt = stmt.where(Asset.typ == typ)
    if zrodlo in (ZRODLO_AGENT, ZRODLO_RECZNE):
        stmt = stmt.where(Asset.zrodlo == zrodlo)
    elif zrodlo == "bez_agenta":
        # Wszystko, co nie ma agenta: wpisy reczne i maszyny z wirtualizacji.
        stmt = stmt.where(Asset.zrodlo != ZRODLO_AGENT)
    if lokalizacja:
        stmt = stmt.where(Asset.lokalizacja_id == lokalizacja)
    # "Ktory agent co robi" - odpowiedz bez osobnej strony w menu, ktora
    # rosnie razem z liczba dodatkowych funkcjonalnosci.
    warunek_funkcji = funkcje_agenta.warunek_filtra(funkcja) if funkcja else None
    if warunek_funkcji is not None:
        stmt = stmt.where(warunek_funkcji)
    if owner == "none":
        stmt = stmt.where(Asset.owner_id.is_(None))
    elif owner:
        stmt = stmt.where(Asset.owner_id == owner)
    # Sprzet wpisany recznie nie ma agenta i nigdy sie nie odezwie - pytanie
    # o kontakt jest dla niego bez sensu, wiec nie trafia do zadnej z odpowiedzi.
    if state == "stale":
        stmt = stmt.where(Asset.zrodlo == ZRODLO_AGENT, Asset.last_seen < granica)
    elif state == "online":
        stmt = stmt.where(Asset.zrodlo == ZRODLO_AGENT, Asset.last_seen >= granica)
    elif (warunek_vm := nutanix.warunek_stanu_vm(state)) is not None:
        # Wlaczona/wylaczona wg platformy wirtualizacji - takze VM z agentem.
        stmt = stmt.where(warunek_vm)

    # Wycofane maszyny znikaja z domyslnej listy, ale zostaja w bazie razem
    # z cala historia - pokazujemy je na zadanie.
    if lifecycle == "wycofany":
        stmt = stmt.where(Asset.lifecycle == LIFECYCLE_WYCOFANY)
    elif lifecycle != "wszystkie":
        stmt = stmt.where(Asset.lifecycle == LIFECYCLE_AKTYWNY)

    assets = db.execute(stmt.order_by(Asset.hostname)).scalars().all()
    owners = db.execute(scoping.owners_query(ctx)).scalars().all()
    families = db.execute(
        select(Asset.os_family)
        .where(Asset.tenant_id == ctx.tenant_id, Asset.os_family.is_not(None))
        .distinct()
    ).scalars().all()

    return render(
        request,
        "assets.html",
        user,
        ctx,
        db,
        assets=assets,
        duplikaty_machine_id=duplicates.otwarte(db, ctx.tenant_id, [a.id for a in assets]),
        owners=owners,
        families=families,
        typy=rodzaje.etykiety(db, ctx),
        lokalizacje=slowniki.wpisy(db, ctx, "lokalizacja"),
        filters={"q": q, "os_family": os_family, "owner": owner,
                 "state": state, "lifecycle": lifecycle,
                 "typ": typ, "lokalizacja": lokalizacja, "zrodlo": zrodlo,
                 "funkcja": funkcja if warunek_funkcji is not None else ""},
        funkcje_katalog=funkcje_agenta.KATALOG,
        # Ile artykulow bazy wiedzy dotyczy kazdej maszyny - jedno zapytanie
        # dla calej listy, bez wzgledu na liczbe artykulow.
        wiedza_liczniki=wiedza_dopasowanie.liczniki(db, ctx.tenant_id, [a.id for a in assets]),
        # Stan i zasoby maszyn wirtualnych z odczytu platformy - tez jednym zapytaniem.
        wirtualne=nutanix.vm_zasobow(db, ctx.tenant_id, [a.id for a in assets]),
        liczba_wycofanych=db.execute(
            select(func.count(Asset.id)).where(
                Asset.tenant_id == ctx.tenant_id, Asset.lifecycle == LIFECYCLE_WYCOFANY
            )
        ).scalar_one(),
    )


# --- sprzet wpisywany recznie -----------------------------------------------
# Trasa /assets/nowy musi byc zadeklarowana PRZED /assets/{asset_id}, bo
# inaczej "nowy" zostaloby potraktowane jako identyfikator maszyny.

# Nazwa pola w formularzu -> kolumna i maksymalna dlugosc.
_POLA_RECZNE = {
    "nazwa": ("hostname", 255),
    "producent": ("manufacturer", 200),
    "model": ("model", 200),
    "numer_seryjny": ("serial_number", 128),
    "ip": ("primary_ip", 64),
    "uwagi": ("purchase_notes", None),
}


def _dane_recznego_sprzetu(dane: dict) -> dict:
    """Pola wspolne dla dodawania i edycji - jedno miejsce na obcinanie dlugosci.

    Przepisujemy WYLACZNIE to, co formularz faktycznie przyslal. Wczesniej
    brakujacy klucz dawal None, wiec usuniecie pola z jednego formularza
    zerowalo wartosc ustawiona w innym - i to bez sladu, bo zapis konczyl sie
    powodzeniem.
    """
    wynik = {}
    for nazwa, (kolumna, limit) in _POLA_RECZNE.items():
        if nazwa not in dane:
            continue
        wartosc = (dane.get(nazwa) or "").strip()
        wynik[kolumna] = (wartosc[:limit] if limit else wartosc) or None
    if "hostname" in wynik and wynik["hostname"] is None:
        wynik["hostname"] = ""
    return wynik


@router.get("/assets/nowy", response_class=HTMLResponse)
def formularz_nowego_sprzetu(
    request: Request,
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Sprzet, na ktorym agenta nie da sie zainstalowac.

    Drukarka, switch czy monitor nie zaraportuja sie same, a bez nich CMDB
    opisuje tylko czesc tego, co firma ma na stanie. Wpis reczny jest ubozszy
    (nie ma raportu, oprogramowania ani podatnosci), za to zna wszystko, co
    wpisal czlowiek: gdzie stoi, kto go uzywa i skad pochodzi.
    """
    _require_write(ctx)
    wynik = render(
        request,
        "asset_nowy.html",
        user,
        ctx,
        db,
        owners=db.execute(scoping.owners_query(ctx)).scalars().all(),
        typy=rodzaje.etykiety(db, ctx),
        podpowiedzi=slowniki.podpowiedzi(db, ctx),
        domyslny_typ="siec",
        # Zestawy pol WSZYSTKICH rodzajow ida do strony naraz, zeby zmiana
        # rodzaju przestawiala formularz od razu - bez przeladowania, ktore
        # skasowaloby to, co czlowiek zdazyl juz wpisac.
        pola_rodzajow=json.dumps(
            {klucz: [p.model_dump(exclude_none=True)
                     for p in rodzaje.schemat_pol(db, ctx, klucz).pola]
             for klucz in rodzaje.etykiety(db, ctx)},
            ensure_ascii=False),
        formaty=definicje_pol.FORMATY,
    )
    db.commit()          # schematy rodzajow zalozone z wzorca przy pierwszym wejsciu
    return wynik


@router.post("/assets/nowy")
async def utworz_sprzet(
    request: Request,
    nazwa: str = Form(...),
    typ: str = Form("siec"),
    producent: str = Form(""),
    model: str = Form(""),
    numer_seryjny: str = Form(""),
    ip: str = Form(""),
    lokalizacja_id: str = Form(""),
    owner_id: str = Form(""),
    uzytkownik_id: str = Form(""),
    dostawca_id: str = Form(""),
    uwagi: str = Form(""),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)

    if not rodzaje.wpis_rodzaju(db, ctx, typ):
        raise HTTPException(status_code=400, detail="nieznany rodzaj sprzętu")
    pola = _dane_recznego_sprzetu(
        {"nazwa": nazwa, "producent": producent, "model": model,
         "numer_seryjny": numer_seryjny, "ip": ip, "uwagi": uwagi}
    )
    if not pola["hostname"]:
        raise HTTPException(status_code=400, detail="nazwa jest wymagana")

    def osoba(identyfikator: str) -> str | None:
        if not identyfikator:
            return None
        znaleziona = scoping.get_owner(db, ctx, identyfikator)
        if znaleziona is None:
            raise HTTPException(status_code=400, detail="osoba spoza tej firmy")
        return znaleziona.id

    # Wpis reczny tez potrzebuje machine_id - kolumna jest wymagana i unikalna
    # w obrebie firmy. Przedrostek od razu mowi, ze to nie jest identyfikator
    # odczytany z plyty glownej, tylko klucz nadany przez system.
    try:
        lokalizacja = slowniki.wybierz(db, ctx, "lokalizacja", lokalizacja_id)
        dostawca = slowniki.wybierz(db, ctx, "dostawca", dostawca_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    sprzet = Asset(
        tenant_id=ctx.tenant_id,
        machine_id=f"reczne:{uuid4()}",
        typ=typ,
        zrodlo=ZRODLO_RECZNE,
        owner_id=osoba(owner_id),
        uzytkownik_id=osoba(uzytkownik_id),
        lokalizacja_id=_wpis_id(lokalizacja),
        dostawca_id=_wpis_id(dostawca),
        **pola,
    )
    db.add(sprzet)
    db.flush()
    formularz = {klucz[5:]: wartosc for klucz, wartosc in (await request.form()).items()
                 if klucz.startswith("pole_")}
    try:
        rodzaje.zapisz_atrybuty(db, ctx, sprzet, formularz)
    except definicje_pol.BladPola as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit(db, ctx, action="asset.dodany_recznie", target=sprzet.hostname,
          detail={"typ": typ}, ip=client_ip(request))
    db.commit()
    return RedirectResponse(f"/assets/{sprzet.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/assets/{asset_id}/dane")
async def zapisz_dane_sprzetu(
    asset_id: str,
    request: Request,
    nazwa: str = Form(...),
    typ: str = Form("siec"),
    producent: str = Form(""),
    model: str = Form(""),
    numer_seryjny: str = Form(""),
    ip: str = Form(""),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Edycja danych sprzetu wpisanego recznie.

    Dla maszyn z agentem tych pol nie ruszamy: przy najblizszym raporcie i tak
    wrocilyby wartosci odczytane z maszyny, a rozjazd miedzy tym, co widac
    w panelu, a tym co jest na sprzecie, jest gorszy niz brak edycji.
    """
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)

    sprzet = scoping.get_asset(db, ctx, asset_id)
    if sprzet is None:
        raise HTTPException(status_code=404, detail="nie znaleziono sprzętu")
    if sprzet.zrodlo != ZRODLO_RECZNE:
        raise HTTPException(
            status_code=400,
            detail="dane maszyny z agentem pochodzą z jej raportów i nie edytuje się ich ręcznie",
        )
    if not rodzaje.wpis_rodzaju(db, ctx, typ):
        raise HTTPException(status_code=400, detail="nieznany rodzaj sprzętu")

    pola = _dane_recznego_sprzetu(
        {"nazwa": nazwa, "producent": producent, "model": model,
         "numer_seryjny": numer_seryjny, "ip": ip}
    )
    if not pola["hostname"]:
        raise HTTPException(status_code=400, detail="nazwa jest wymagana")

    # Zmiana rodzaju UKRYWA pola poprzedniego, nie kasuje ich. Ostrzezenie
    # musi powstac przed zapisem, bo potem nie da sie juz powiedziec, ile ich
    # bylo - a bez tego zmiana rodzaju wyglada jak utrata danych.
    ukryte = rodzaje.ukryte_przy_zmianie(db, ctx, sprzet, typ)

    for klucz, wartosc in pola.items():
        setattr(sprzet, klucz, wartosc)

    # Zmiana rodzaju NIE rusza wartosci: ani nie zapisuje nowych, ani nie kasuje
    # starych. Formularz zostal narysowany dla dotychczasowego rodzaju, wiec
    # jego pola nie opisuja juz tego, czym sprzet ma byc - a pola nowego rodzaju
    # jeszcze nie istnialy, gdy strona powstawala. Zapisujemy je dopiero przy
    # nastepnej edycji, kiedy czlowiek widzi wlasciwy formularz.
    if typ != sprzet.typ:
        sprzet.typ = typ
    else:
        formularz = {klucz[5:]: wartosc
                     for klucz, wartosc in (await request.form()).items()
                     if klucz.startswith("pole_")}
        try:
            rodzaje.zapisz_atrybuty(db, ctx, sprzet, formularz)
        except definicje_pol.BladPola as exc:
            db.rollback()
            adres = (f"/assets/{asset_id}?blad="
                     + urllib.parse.quote(json.dumps(exc.bledy, ensure_ascii=False)))
            return RedirectResponse(adres, status_code=status.HTTP_303_SEE_OTHER)

    audit(db, ctx, action="asset.dane_zmienione", target=sprzet.hostname,
          detail={"rodzaj": typ, "ukryte_pola": ukryte} if ukryte else None,
          ip=client_ip(request))
    db.commit()
    adres = f"/assets/{sprzet.id}"
    if ukryte:
        adres += "?ukryte=" + urllib.parse.quote(", ".join(ukryte))
    return RedirectResponse(adres, status_code=status.HTTP_303_SEE_OTHER)


@router.post("/assets/{asset_id}/uwagi")
def zapisz_uwagi(
    asset_id: str,
    request: Request,
    uwagi: str = Form(""),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Uwagi maja wlasna zakladke i wlasny zapis.

    Wczesniej to samo pole stalo w dwoch formularzach - w danych sprzetu
    i w zakupie. Dwa miejsca na jedna wartosc rozjezdzaja sie przy pierwszym
    zapisie tego, ktore akurat bylo puste.
    """
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)
    asset = scoping.get_asset(db, ctx, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="nie znaleziono maszyny")
    asset.purchase_notes = uwagi.strip() or None
    audit(db, ctx, action="asset.uwagi", target=asset.hostname, ip=client_ip(request))
    db.commit()
    return RedirectResponse(f"/assets/{asset.id}#uwagi",
                            status_code=status.HTTP_303_SEE_OTHER)


@router.post("/assets/{asset_id}/usun")
def usun_sprzet(
    asset_id: str,
    request: Request,
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Kasuje wpis reczny. Maszyny z agentem sie wycofuje, a nie usuwa.

    Wpis reczny to sam tekst wpisany przez czlowieka - pomylke naprawia sie
    jego skasowaniem. Maszyna z agentem niesie historie raportow i zmian,
    ktorej nie wolno stracic, wiec ma cykl zycia (wycofana), a nie kasowanie.
    """
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)

    sprzet = scoping.get_asset(db, ctx, asset_id)
    if sprzet is None:
        raise HTTPException(status_code=404, detail="nie znaleziono sprzętu")
    if sprzet.zrodlo != ZRODLO_RECZNE:
        raise HTTPException(
            status_code=400,
            detail="maszynę z agentem można wycofać, ale nie usunąć - historia raportów zostaje",
        )
    nazwa = sprzet.hostname
    db.delete(sprzet)
    audit(db, ctx, action="asset.usuniety", target=nazwa, ip=client_ip(request))
    db.commit()
    return RedirectResponse("/assets", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/assets/{asset_id}", response_class=HTMLResponse)
def asset_detail(
    asset_id: str,
    request: Request,
    snapshot: str = Query("", max_length=36),
    ukryte: str = Query("", max_length=500),
    blad: str = Query("", max_length=2000),
    funkcja: str = Query("", max_length=32),
    nutanix_komunikat: str = Query("", max_length=32),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    asset = scoping.get_asset(db, ctx, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="nie znaleziono maszyny")
    try:
        bledy_pol = json.loads(blad) if blad else {}
    except json.JSONDecodeError:
        bledy_pol = {}
    if not isinstance(bledy_pol, dict):
        bledy_pol = {}

    if snapshot:
        current = scoping.get_snapshot(db, ctx, snapshot)
        if current is None or current.asset_id != asset.id:
            raise HTTPException(status_code=404, detail="nie znaleziono snapshotu")
    else:
        current = scoping.current_reading(db, ctx, asset.id)

    history = db.execute(
        select(InventorySnapshot)
        .where(InventorySnapshot.asset_id == asset.id)
        .order_by(InventorySnapshot.collected_at.desc())
        .limit(30)
    ).scalars().all()

    owners = db.execute(scoping.owners_query(ctx)).scalars().all()
    credentials = db.execute(
        select(AgentCredential)
        .where(AgentCredential.asset_id == asset.id)
        .order_by(AgentCredential.created_at.desc())
    ).scalars().all()

    klucze_zmian = changes.klucze_raportow(db, ctx.tenant_id, asset_id=asset.id)
    zmiany = changes.pogrupuj(
        changes.zmiany_raportow(db, ctx.tenant_id, klucze_zmian, asset_id=asset.id)
    )

    payload = current.payload if current else {}
    # Podatnosci liczymy przy wyswietleniu, a nie przy przyjeciu raportu:
    # dane o lukach zmieniaja sie niezaleznie od maszyny, wiec wynik zapisany
    # tydzien temu bylby nieaktualny mimo braku zmian na samej maszynie.
    podatnosci = cve.dopasuj(db, payload) if payload else None
    return render(
        request,
        "asset_detail.html",
        user,
        ctx,
        db,
        asset=asset,
        duplikat_machine_id=duplicates.otwarte(db, ctx.tenant_id, [asset.id]).get(asset.id),
        snapshot=current,
        podatnosci=podatnosci,
        grupy_luk=cve.grupy_luk(podatnosci) if podatnosci else [],
        dzisiaj=date.today(),
        history=history,
        owners=owners,
        typy=rodzaje.etykiety(db, ctx),
        podpowiedzi=slowniki.podpowiedzi(db, ctx),
        # Cztery podglady budowane tym samym sposobem - osoba przestala byc
        # przypadkiem szczegolnym, wiec nie ma powodu na osobna sciezke.
        # Pola wlasciwe dla rodzaju - tylko przy wpisie recznym. Maszyna
        # z agentem opisuje sie raportem i pola rodzaju jej nie dotycza.
        pola_rodzaju=(rodzaje.schemat_pol(db, ctx, asset.typ or "").pola
                      if asset.zrodlo == ZRODLO_RECZNE else []),
        wartosci_rodzaju=(rodzaje.widoczne(db, ctx, asset)
                          if asset.zrodlo == ZRODLO_RECZNE else []),
        rodzaje_listy=rodzaje.etykiety(db, ctx),
        formaty=definicje_pol.FORMATY,
        ukryte=ukryte,
        bledy_pol=bledy_pol,
        szczegoly_opiekuna=slowniki.szczegoly(db, ctx, asset.owner),
        szczegoly_uzytkownika=slowniki.szczegoly(db, ctx, asset.uzytkownik),
        szczegoly_lokalizacji=slowniki.szczegoly(db, ctx, asset.lokalizacja),
        szczegoly_dostawcy=slowniki.szczegoly(db, ctx, asset.dostawca),
        credentials=credentials,
        zmiany=zmiany,
        payload=payload,
        hardware=payload.get("hardware") or {},
        os_info=payload.get("os") or {},
        network=payload.get("network") or {},
        software=payload.get("software") or {},
        users_info=payload.get("users") or {},
        collector_errors=payload.get("errors") or [],
        # Usługi monitorowane pod tym zasobem. Pytanie "czy ten serwer
        # dziala" pada przy karcie maszyny, a nie na osobnej liscie.
        uslugi=db.execute(
            select(MonitorUslugi).where(
                MonitorUslugi.tenant_id == ctx.tenant_id,
                MonitorUslugi.asset_id == asset.id,
            ).order_by(MonitorUslugi.nazwa)
        ).scalars().all(),
        # Druga rola tego samego zasobu: maszyna moze nie tylko BYC
        # monitorowana, ale i sprawdzac cudze uslugi. Bez tej listy nie widac
        # przy niej, ze jej wylaczenie zgasi monitorowanie czegos innego.
        sprawdza=db.execute(
            select(MonitorUslugi).where(
                MonitorUslugi.tenant_id == ctx.tenant_id,
                MonitorUslugi.wykonawca_id == asset.id,
            ).order_by(MonitorUslugi.nazwa)
        ).scalars().all(),
        dni_do_konca=monitoring.dni_do_konca,
        **_zakladka_agenta(db, ctx, asset, payload, funkcja),
        nutanix_komunikat=_komunikat_nutanix(nutanix_komunikat, funkcja),
        wirtualizacja=nutanix.obiekt_zasobu(db, asset),
        sprzet_ome=ome_sprzet.obiekt_zasobu(db, asset),
        # Artykuly bazy wiedzy dotyczace tej maszyny, z powodem dopasowania.
        wiedza=_wiedza_maszyny(db, ctx, asset),
    )


def _wiedza_maszyny(db: Session, ctx: TenantContext, asset: Asset) -> list:
    from .wiedza_ui import artykuly_maszyny

    return artykuly_maszyny(db, ctx, asset)


def _komunikat_nutanix(kod: str, funkcja: str) -> str:
    from .nutanix_ui import komunikat
    return komunikat(kod, funkcja)


def _zakladka_agenta(db: Session, ctx: TenantContext, asset: Asset, payload: dict,
                     wybrana: str) -> dict:
    """Dane zakladki "Agent": stan, funkcje podstawowe i dodatkowe.

    Wpis reczny nie ma agenta, wiec nie ma tez tej zakladki - pusty slownik
    zamiast zestawu pustych wartosci, ktore szablon musialby i tak omijac.
    """
    if asset.zrodlo != ZRODLO_AGENT:
        return {"funkcje": []}
    row = db.get(DiscoveryPolicy, asset.id)
    stany = funkcje_agenta.stan(db, asset)
    if wybrana not in funkcje_agenta.KLUCZE:
        wybrana = funkcje_agenta.KATALOG[0].klucz
    procesy = (payload.get("software") or {}).get("processes")
    return {
        "funkcje": stany,
        "funkcje_grupy": funkcje_agenta.grupy(),
        "funkcja_wybrana": wybrana,
        "funkcje_czekaja": [s for s in stany if s.czeka],
        "polityka_skanera": ScanPolicy.model_validate(row.config) if row else ScanPolicy(),
        "rewizja_skanera": funkcje_agenta.wersja_skanera(row),
        "polityka_skanera_row": row,
        "interwal_raportowania": ustawienia.interwal_raportowania(db.get(Tenant, ctx.tenant_id)),
        "wersja_docelowa_agenta": upgrades.wersja_docelowa(db, asset),
        # None: raport nie niesie listy (agent zbiera ja wylaczona albo jest
        # starszy); lista, takze pusta: zbierana.
        "liczba_procesow": len(procesy) if isinstance(procesy, list) else None,
        "wirt": _wirtualizacja_agenta(db, asset, wybrana),
    }


def _wirtualizacja_agenta(db: Session, asset: Asset, wybrana: str) -> dict | None:
    """Podzakladka Prism Central / vCenter - jeden szablon dla obu dostawcow."""
    if wybrana not in nutanix.DOSTAWCY:
        return None
    return {"dostawca": wybrana, "opis": nutanix.DOSTAWCY[wybrana], "interwaly": nutanix.INTERWALY_MINUT,
            "polaczenia": [{"row": r, "nazwa": nutanix.nazwa_polaczenia(r),
                            "test_oczekuje": nutanix.test_oczekuje(r),
                            "odczyt_oczekuje": nutanix.odczyt_oczekuje(r)}
                           for r in nutanix.polaczenia(db, asset, wybrana)]}


@router.post("/assets/{asset_id}/owner")
def assign_owner(
    asset_id: str,
    request: Request,
    owner_id: str = Form(""),
    uzytkownik_id: str = Form(""),
    role_label: str = Form(""),
    lokalizacja_id: str = Form(""),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Opiekun, uzytkownik, rola i lokalizacja - dane, ktorych agent nie zna.

    Opiekun odpowiada za sprzet, uzytkownik przy nim siedzi. Rozdzielone, bo
    to zwykle dwie rozne osoby i dwa rozne pytania: "kto to naprawi" i "komu
    to zabraknie". Obie wskazuja na te sama liste osob firmy.
    """
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)

    asset = scoping.get_asset(db, ctx, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="nie znaleziono maszyny")

    def osoba(identyfikator: str) -> WpisSlownika | None:
        if not identyfikator:
            return None
        znaleziona = scoping.get_owner(db, ctx, identyfikator)
        if znaleziona is None:
            raise HTTPException(status_code=400, detail="osoba spoza tej firmy")
        return znaleziona

    new_owner = osoba(owner_id)
    new_user = osoba(uzytkownik_id)

    previous = asset.owner.wartosc if asset.owner else None
    poprzedni_uzytkownik = asset.uzytkownik.wartosc if asset.uzytkownik else None
    asset.owner_id = new_owner.id if new_owner else None
    asset.uzytkownik_id = new_user.id if new_user else None
    asset.role_label = role_label.strip() or None
    # Nowa lokalizacja od razu trafia do slownika firmy - inaczej kazdy
    # wpisywalby ja po swojemu i podpowiedzi nigdy by nie powstaly.
    try:
        wpis_lokalizacji = slowniki.wybierz(db, ctx, "lokalizacja", lokalizacja_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    asset.lokalizacja_id = _wpis_id(wpis_lokalizacji)

    audit(
        db,
        ctx,
        action="asset.owner_changed",
        target=asset.hostname,
        detail={
            "from": previous,
            "to": new_owner.wartosc if new_owner else None,
            "uzytkownik_z": poprzedni_uzytkownik,
            "uzytkownik_na": new_user.wartosc if new_user else None,
            "lokalizacja": wpis_lokalizacji.wartosc if wpis_lokalizacji else None,
        },
        ip=client_ip(request),
    )
    db.commit()
    return RedirectResponse(f"/assets/{asset.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/assets/{asset_id}/raw.json")
def asset_raw_json(
    asset_id: str,
    snapshot: str = Query("", max_length=36),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    asset = scoping.get_asset(db, ctx, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="nie znaleziono maszyny")
    current = (
        scoping.get_snapshot(db, ctx, snapshot)
        if snapshot
        else scoping.current_reading(db, ctx, asset.id)
    )
    if current is None or current.asset_id != asset.id:
        raise HTTPException(status_code=404, detail="brak snapshotu")
    return JSONResponse(current.payload)


@router.post("/assets/{asset_id}/credentials/{credential_id}/revoke")
def revoke_credential(
    asset_id: str,
    credential_id: str,
    request: Request,
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)

    asset = scoping.get_asset(db, ctx, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="nie znaleziono maszyny")
    credential = db.execute(
        select(AgentCredential).where(
            AgentCredential.id == credential_id,
            AgentCredential.asset_id == asset.id,
            AgentCredential.tenant_id == ctx.tenant_id,
        )
    ).scalar_one_or_none()
    if credential is None:
        raise HTTPException(status_code=404, detail="nie znaleziono poświadczenia")

    credential.revoked_at = utcnow()
    asset.enrollment_blocked = True
    audit(
        db,
        ctx,
        action="agent.credential_revoked",
        target=asset.hostname,
        detail={"prefix": credential.prefix},
        ip=client_ip(request),
    )
    db.commit()
    return RedirectResponse(f"/assets/{asset.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/assets/{asset_id}/lifecycle")
def zmien_cykl_zycia(
    asset_id: str,
    request: Request,
    akcja: str = Form(...),
    powod: str = Form(""),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Wycofanie zasobu albo przywrocenie go do uzytku.

    Wycofanie nie kasuje niczego - maszyna znika z domyslnych list, ale
    zostaje w bazie razem z cala historia. Inwentarz ma pamietac, co bylo,
    a nie tylko co jest.
    """
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)

    asset = scoping.get_asset(db, ctx, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="nie znaleziono maszyny")

    if akcja == "wycofaj":
        asset.lifecycle = LIFECYCLE_WYCOFANY
        asset.retired_at = utcnow()
        asset.retired_by = user.email
        asset.retired_reason = powod.strip() or None
    elif akcja == "przywroc":
        asset.lifecycle = LIFECYCLE_AKTYWNY
        asset.retired_at = None
        asset.retired_by = None
        asset.retired_reason = None
    else:
        raise HTTPException(status_code=400, detail="nieznana akcja")

    audit(db, ctx, action=f"asset.{akcja}", target=asset.hostname,
          detail={"powod": powod.strip() or None}, ip=client_ip(request))
    db.commit()
    return RedirectResponse(f"/assets/{asset.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/zmiany", response_class=HTMLResponse)
def historia_zmian(
    request: Request,
    kategoria: str = Query("", max_length=20),
    dni: int = Query(30, ge=1, le=365),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Os czasu zmian w calej firmie.

    To jest wlasciwy powod istnienia CMDB: nie "co jest na maszynach",
    tylko "co sie zmienilo i kiedy".
    """
    od = utcnow() - timedelta(days=dni)
    # Najpierw raporty, potem ich zmiany. Odwrotna kolejnosc (pobrac N zmian
    # i pogrupowac) urywalaby ostatni raport w polowie i pokazywala przy nim
    # liczbe mniejsza, niz bylo naprawde.
    klucze = changes.klucze_raportow(db, ctx.tenant_id, od, kategoria)
    grupy = changes.pogrupuj(
        changes.zmiany_raportow(db, ctx.tenant_id, klucze, kategoria)
    )

    kategorie = db.execute(
        select(AssetChange.category, func.count(AssetChange.id))
        .where(AssetChange.tenant_id == ctx.tenant_id, AssetChange.occurred_at >= od)
        .group_by(AssetChange.category)
        .order_by(func.count(AssetChange.id).desc())
    ).all()

    return render(
        request, "zmiany.html", user, ctx, db,
        grupy=grupy,
        limit_raportow=changes.LIMIT_RAPORTOW,
        kategorie=kategorie,
        filtry={"kategoria": kategoria, "dni": dni},
    )


@router.post("/duplikaty/scal")
def scal_duplikaty(
    request: Request,
    docelowy_id: str = Form(...),
    zrodlowy_id: str = Form(...),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Reczne polaczenie wpisu recznego z maszyna, ktora zglosil agent.

    Automat laczy tylko wtedy, gdy dowod jest jednoznaczny; tutaj decyduje
    czlowiek - miedzy innymi w przypadkach, w ktorych numer seryjny okazal sie
    wypelniaczem producenta albo pasowaly dwa wpisy naraz.
    """
    from ..services import scalanie

    verify_csrf(request, user, csrf_token)
    _require_write(ctx)
    docelowy = scoping.get_asset(db, ctx, docelowy_id)
    zrodlowy = scoping.get_asset(db, ctx, zrodlowy_id)
    if docelowy is None or zrodlowy is None:
        raise HTTPException(status_code=404, detail="nie znaleziono zasobu")
    try:
        scalanie.scal(db, ctx, docelowy, zrodlowy, sposob="recznie", ip=client_ip(request))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return RedirectResponse(f"/assets/{docelowy.id}", status_code=status.HTTP_303_SEE_OTHER)


def _ostrzezenia_machine_id(db: Session, ctx: TenantContext) -> list[dict]:
    otwarte = duplicates.otwarte(db, ctx.tenant_id)
    if not otwarte:
        return []
    maszyny = {a.id: a for a in db.execute(select(Asset).where(
        Asset.tenant_id == ctx.tenant_id, Asset.id.in_(list(otwarte)))).scalars()}
    return [{"asset": maszyny[asset_id], "wpis": wpis}
            for asset_id, wpis in sorted(otwarte.items(), key=lambda p: p[1].created_at, reverse=True)
            if asset_id in maszyny]


@router.post("/assets/{asset_id}/duplikat-sprawdzony")
def potwierdz_duplikat_machine_id(
    asset_id: str,
    request: Request,
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Zamyka ostrzezenie o wspolnym machine-id - wpis w audycie mowi, kto to zrobil."""
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)
    asset = scoping.get_asset(db, ctx, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="nie znaleziono maszyny")
    if asset.id in duplicates.otwarte(db, ctx.tenant_id, [asset.id]):
        audit(db, ctx, action=duplicates.AKCJA_SPRAWDZONY, target=asset.hostname,
              detail={"asset_id": asset.id, "machine_id": asset.machine_id},
              ip=client_ip(request))
        db.commit()
    return RedirectResponse(f"/assets/{asset.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/duplikaty", response_class=HTMLResponse)
def widok_duplikatow(
    request: Request,
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Zasoby, ktore wygladaja na te sama maszyne zgloszona dwa razy."""
    return render(
        request, "duplikaty.html", user, ctx, db,
        grupy=duplicates.znajdz_duplikaty(db, ctx.tenant_id),
        ostrzezenia_machine_id=_ostrzezenia_machine_id(db, ctx),
        zrodlo_reczne=ZRODLO_RECZNE,
        zrodlo_agent=ZRODLO_AGENT,
    )


# --- opiekunowie ------------------------------------------------------------
#
# Osoby sa kategoria slownika, wiec maja te sama karte i te same pola opisane
# schematem co lokalizacje i dostawcy. Wlasna lista i wlasny formularz znikly:
# byly drugim miejscem, w ktorym te same pojecia dzialaly inaczej.

@router.get("/owners")
def owner_list(user: PortalUser = Depends(require_user)) -> Response:
    """Stare odnosniki prowadza do slownika osob.

    Zaleznosc require_user zostaje: bez niej niezalogowany dostawalby
    przekierowanie do slownika zamiast na strone logowania.
    """
    return RedirectResponse("/slowniki?kategoria=osoba",
                            status_code=status.HTTP_303_SEE_OTHER)


# --- wersje agentow ---------------------------------------------------------

@router.get("/wersje-agentow", response_class=HTMLResponse)
def widok_wersji_agentow(
    request: Request,
    komunikat: str = Query("", max_length=500),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Gdzie aktualizacja agenta juz doszla, a gdzie jeszcze nie - i zlecanie.

    Wydania PUBLIKUJE operator systemu i tylko on: to on odpowiada za to, ze
    plik jest sprawdzony i podpisany. Ktora z opublikowanych wersji ma stanac
    na maszynie klienta, rozstrzyga juz ten, kto obsluguje jego zgloszenia.
    """
    from ..models import AgentRelease, GlobalAgentTarget, TenantAgentTarget

    _require_write(ctx)          # widok operacyjny - dla administratora firmy

    maszyny = db.execute(
        select(Asset).where(
            Asset.tenant_id == ctx.tenant_id,
            Asset.lifecycle == LIFECYCLE_AKTYWNY,
            # Wpis reczny nie ma agenta i nigdy go nie bedzie mial.
            Asset.zrodlo == ZRODLO_AGENT,
        ).order_by(Asset.os_family, Asset.hostname)
    ).scalars().all()

    wersje = {w.id: w for w in db.execute(select(AgentRelease)).scalars()}
    firmowe = {c.os_family: wersje.get(c.release_id) for c in db.execute(
        select(TenantAgentTarget).where(TenantAgentTarget.tenant_id == ctx.tenant_id)
    ).scalars()}
    oficjalne = {c.os_family: wersje.get(c.release_id)
                 for c in db.execute(select(GlobalAgentTarget)).scalars()}

    wiersze = []
    zalegaja = 0
    for maszyna in maszyny:
        system = (maszyna.os_family or "").lower()
        # Ustawienie maszyny ma pierwszenstwo przed firmowym, a firmowe przed
        # oficjalnym - tak samo jak przy wydawaniu wersji agentowi.
        cel = (wersje.get(maszyna.target_release_id)
               or firmowe.get(system) or oficjalne.get(system))
        rozna = bool(cel and maszyna.agent_version != cel.version)
        if rozna:
            zalegaja += 1
        wiersze.append({
            "maszyna": maszyna,
            "cel": cel,
            "rozna": rozna,
            "skad": ("ta maszyna" if maszyna.target_release_id
                     else "firma" if firmowe.get(system) else "wersja oficjalna"),
        })

    # Do wyboru tylko wydania, ktore wolno rozsylac. Lista z pozycjami
    # nie do rozeslania konczy sie bledem po klinieciu "Zlec" - a wtedy
    # technik nie wie, czy pomylil sie on, czy system.
    from ..services import release_trust

    do_wyboru = [
        wydanie for wydanie in sorted(
            wersje.values(), key=lambda w: (w.os_family or "", w.created_at),
            reverse=True,
        )
        if not release_trust.admission_problem(wydanie)
    ]

    return render(
        request, "wersje_agentow.html", user, ctx, db,
        wiersze=wiersze, zalegaja=zalegaja,
        firmowe=firmowe, oficjalne=oficjalne, do_wyboru=do_wyboru,
        komunikat=komunikat,
    )


@router.post("/wersje-agentow/cel")
async def zlec_wersje_agenta(
    request: Request,
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Ustawia wersje docelowa dla maszyny albo dla calej firmy.

    Zgloszenie "agent przestal wysylac dane" konczy sie wdrozeniem innej
    wersji - starszej, gdy zawiodla nowa, albo nowszej, gdy poprawka jest juz
    wydana. Dotad mogl to zrobic wylacznie superadmin z panelu globalnego,
    wiec kazda taka sprawa czekala na niego; teraz robi to ten, kto ja
    obsluguje - technik helpdesku albo administrator firmy.

    Czego tu nadal nie ma: PUBLIKOWANIA wydan. Kto wgrywa plik agenta,
    decyduje o tym, co uruchomi sie na maszynach klientow - i to zostaje
    u operatora systemu, bo za podpis i sprawdzenie pliku odpowiada on.
    """
    _require_write(ctx)
    formularz = await request.form()
    verify_csrf(request, user, formularz.get("csrf_token"))

    zakres = formularz.get("zakres", "maszyny")
    try:
        wydanie = upgrades.wydanie_do_rozeslania(db, formularz.get("release_id") or "")
        if zakres == "firma":
            objete = upgrades.ustaw_cel_firmy(
                db, ctx.tenant_id, formularz.get("os_family") or "", wydanie, user.email
            )
        else:
            objete = upgrades.ustaw_cel_maszyn(
                db, ctx.tenant_id, formularz.getlist("asset_id"), wydanie
            )
    except upgrades.BladCelu as blad:
        raise HTTPException(status_code=400, detail=str(blad)) from blad

    audit(db, ctx, action="agent.upgrade_requested",
          target=wydanie.version if wydanie else "(bez własnego ustawienia)",
          detail={"zakres": objete}, ip=client_ip(request))
    db.commit()

    opis = f"wersję {wydanie.version}" if wydanie else "powrót do wersji oficjalnej"
    komunikat = f"Zlecono {opis} dla: {objete}. Agent pobierze ją przy swoim najbliższym cyklu."
    return RedirectResponse(
        f"/wersje-agentow?komunikat={quote(komunikat)}", status_code=status.HTTP_303_SEE_OTHER
    )


# --- slowniki firmowe -------------------------------------------------------

# Ile pol schematu trafia do tabeli slownika. Szerzej tabela przestaje sie
# miescic, a kazdy rekord ma i tak wlasna karte z kompletem danych.
KOLUMNY_SLOWNIKA = 6


@router.get("/slowniki", response_class=HTMLResponse)
def widok_slownikow(
    request: Request,
    kategoria: str = Query("", max_length=32),
    wskazuje: str = Query("", max_length=64),
    pole: str = Query("", max_length=64),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Jeden slownik naraz, wybierany zakladka.

    Cztery kategorie zlozone jedna pod druga zmuszaly do przewijania przez
    trzy nieinteresujace, zeby dojsc do czwartej. Wybor trafia do adresu, wiec
    da sie go zapisac i wraca po zapisie rekordu.

    Kolumny tabeli biora sie ze SCHEMATU, a nie ze stalej listy: pokazujemy to,
    co ta firma u siebie prowadzi.
    """
    from ..services import schemat as definicje

    if kategoria not in KATEGORIE_SLOWNIKA:
        kategoria = next(iter(KATEGORIE_SLOWNIKA))
    schematy = {k: slowniki.schemat(db, ctx, k) for k in KATEGORIE_SLOWNIKA}
    rodzaje.zapewnij_startowe(db, ctx)
    opis = schematy[kategoria]
    pozycje = slowniki.wpisy(db, ctx)
    biezace = [w for w in pozycje if w.kategoria == kategoria]

    # Filtr "kto tu jest": lista zawezona do wpisow wskazujacych jeden rekord.
    # Adres da sie zapisac i przeslac dalej, a zdjecie filtru jest jednym
    # klinieciem - lista bez widocznego powodu, dla ktorego czegos brakuje,
    # wyglada jak utracone dane.
    filtr = slowniki.wpis(db, ctx, wskazuje) if wskazuje else None
    filtr_pole = None
    if filtr is not None:
        dozwolone = {w.id for w in
                     slowniki.wskazujace(db, ctx, kategoria, filtr, pole or None)}
        biezace = [w for w in biezace if w.id in dozwolone]
        # Etykieta pola, ktorym prowadzi to powiazanie - "Osoba na miejscu"
        # i "Lokalizacja" znacza co innego, a bez nazwy pola lista wyglada
        # na przypadkowa.
        filtr_pole = next((p.etykieta for p in
                           slowniki.pola_wskazujace(db, ctx, kategoria, filtr.kategoria)
                           if p.klucz == pole), None)

    # SZESC PIERWSZYCH pol schematu, bez zadnego wlasnego doboru. Kolejnosc
    # w schemacie jest jedynym kryterium, wiec o tym, co widac w tabeli,
    # decyduje administrator - przestawiajac pola w edytorze albo usuwajac te,
    # ktorych nie potrzebuje. Wczesniej odsiewalismy pola etykiety i notatki
    # "madrzej"; skutek byl taki, ze przestawienie kolejnosci nie zmienialo
    # tabeli i nie dalo sie dojsc, dlaczego.
    kolumny = opis.pola[:KOLUMNY_SLOWNIKA]

    komorki = {}
    for w in biezace:
        czytelne = {p["klucz"]: p["wartosc"] for p in slowniki.szczegoly(db, ctx, w, z_kluczem=True)}
        komorki[w.id] = czytelne

    wynik = render(
        request, "slowniki.html", user, ctx, db,
        kategorie=KATEGORIE_SLOWNIKA, kategoria=kategoria, schemat=opis,
        kolumny=kolumny, komorki=komorki,
        # Biezaca kategoria idzie po filtrze; pozostale sluza tylko zakladkom.
        wpisy={k: (biezace if k == kategoria else [w for w in pozycje if w.kategoria == k])
               for k in KATEGORIE_SLOWNIKA},
        braki={w.id: definicje.braki(schematy[w.kategoria], w.atrybuty) for w in pozycje},
        uzycia={w.id: slowniki.uzycie_wpisu(db, ctx, w) for w in biezace},
        filtr=filtr, filtr_pole=filtr_pole,
    )
    db.commit()          # schemat zalozony z wzorca przy pierwszym wejsciu
    return wynik


@router.post("/slowniki")
def dodaj_do_slownika(
    request: Request,
    kategoria: str = Form(...),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)
    if kategoria not in KATEGORIE_SLOWNIKA:
        raise HTTPException(status_code=400, detail="nieznana kategoria słownika")
    dodana = slowniki.nowy_szkic(db, ctx, kategoria)
    cel = dodana.id
    audit(db, ctx, action="slownik.dodany", target=kategoria + ":" + dodana.wartosc,
          ip=client_ip(request))
    db.commit()
    return RedirectResponse("/slowniki/wpis/" + cel, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/slowniki/wpis/{wpis_id}", response_class=HTMLResponse)
def karta_wpisu(
    wpis_id: str,
    request: Request,
    blad: str = Query("", max_length=2000),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Karta wpisu z formularzem zbudowanym ze schematu firmy."""
    from ..services import schemat as definicje

    wpis = slowniki.wpis(db, ctx, wpis_id)
    if wpis is None:
        raise HTTPException(status_code=404, detail="nie znaleziono wpisu słownika")
    opis = slowniki.schemat(db, ctx, wpis.kategoria)
    try:
        bledy = json.loads(blad) if blad else {}
    except json.JSONDecodeError:
        bledy = {}
    wynik = render(
        request, "slownik_wpis.html", user, ctx, db,
        wpis=wpis, schemat=opis, grupy=opis.grupy(), formaty=definicje.FORMATY,
        braki=definicje.braki(opis, wpis.atrybuty),
        uzycie=slowniki.uzycie_wpisu(db, ctx, wpis),
        powiazania=slowniki.powiazania(db, ctx, wpis),
        osoby=db.execute(scoping.owners_query(ctx)).scalars().all(),
        powiazane={k: slowniki.wpisy(db, ctx, k) for k in KATEGORIE_SLOWNIKA},
        kategorie=KATEGORIE_SLOWNIKA,
        bledy=bledy if isinstance(bledy, dict) else {},
    )
    db.commit()
    return wynik


@router.post("/slowniki/wpis/{wpis_id}")
async def zapisz_wpis_slownika(
    wpis_id: str,
    request: Request,
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Swiadoma edycja w karcie slownika - tu pola wymagane obowiazuja."""
    from ..services import schemat as definicje

    formularz = await request.form()
    verify_csrf(request, user, str(formularz.get("csrf_token", "")))
    _require_write(ctx)
    wpis = slowniki.wpis(db, ctx, wpis_id)
    if wpis is None:
        raise HTTPException(status_code=404, detail="nie znaleziono wpisu słownika")
    dane = {klucz[5:]: wartosc for klucz, wartosc in formularz.items()
            if klucz.startswith("pole_")}
    try:
        slowniki.zapisz_wpis(db, ctx, wpis, dane)
    except definicje.BladPola as exc:
        db.rollback()
        # Bledy wracaja przy polach, ktorych dotycza: komunikat "cos jest nie
        # tak" nie mowi, ktore z jedenastu pol nalezy poprawic.
        adres = "/slowniki/wpis/" + wpis_id + "?blad=" + urllib.parse.quote(
            json.dumps(exc.bledy, ensure_ascii=False))
        return RedirectResponse(adres, status_code=status.HTTP_303_SEE_OTHER)
    audit(db, ctx, action="slownik.zapisany", target=wpis.kategoria + ":" + wpis.wartosc,
          ip=client_ip(request))
    db.commit()
    return RedirectResponse("/slowniki/wpis/" + wpis_id, status_code=status.HTTP_303_SEE_OTHER)


@router.post("/slowniki/{wpis_id}/usun")
def usun_ze_slownika(
    wpis_id: str,
    request: Request,
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)
    wpis = slowniki.usun(db, ctx, wpis_id)
    if wpis is None:
        raise HTTPException(status_code=404, detail="nie znaleziono wpisu słownika")
    audit(db, ctx, action="slownik.usuniety", target=wpis.kategoria + ":" + wpis.wartosc,
          ip=client_ip(request))
    db.commit()
    return RedirectResponse("/slowniki", status_code=status.HTTP_303_SEE_OTHER)


# --- schemat slownika (tylko administrator firmy) ---------------------------

@router.get("/slowniki/{kategoria}/schemat", response_class=HTMLResponse)
def widok_schematu(
    kategoria: str,
    request: Request,
    blad: str = Query("", max_length=500),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Pola slownika. Schemat rzadzi tym, co widza wszyscy w firmie."""
    from ..services import schemat as definicje

    _require_write(ctx)
    if kategoria not in KATEGORIE_SLOWNIKA:
        raise HTTPException(status_code=404, detail="nieznana kategoria słownika")
    opis = slowniki.schemat(db, ctx, kategoria)
    limity = {"pola": definicje.MAKS_POL, "opcje": definicje.MAKS_OPCJI}
    uzycia = {p.klucz: slowniki.uzycie_pola(db, ctx, kategoria, p.klucz) for p in opis.pola}
    wynik = render(
        request, "slownik_schemat.html", user, ctx, db,
        kategoria=kategoria, kategorie=KATEGORIE_SLOWNIKA, schemat=opis,
        definicja=json.dumps(opis.model_dump(exclude_none=True), ensure_ascii=False, indent=2),
        typy=definicje.TYPY, formaty=definicje.FORMATY, role=definicje.ROLE,
        limity=limity, uzycia=uzycia, blad=blad,
        # Slownik pojec dla edytora w przegladarce - te same typy, formaty
        # i role, ktore sprawdza serwer. Jedno zrodlo, dwa miejsca uzycia.
        slownik_edytora=json.dumps({
            "typy": list(definicje.TYPY),
            "formaty": {n: o["przyklad"] for n, o in definicje.FORMATY.items()},
            "role": definicje.ROLE,
            "cele": ["osoba"] + list(KATEGORIE_SLOWNIKA),
        }, ensure_ascii=False),
        uzycia_json=json.dumps(uzycia),
        limity_json=json.dumps(limity),
    )
    db.commit()
    return wynik


@router.post("/slowniki/{kategoria}/schemat")
def zapisz_schemat_slownika(
    kategoria: str,
    request: Request,
    definicja: str = Form(...),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Podmiana calego schematu. Pola z wartosciami nie daja sie usunac."""
    from pydantic import ValidationError

    from ..services import schemat as definicje

    verify_csrf(request, user, csrf_token)
    _require_write(ctx)
    if kategoria not in KATEGORIE_SLOWNIKA:
        raise HTTPException(status_code=404, detail="nieznana kategoria słownika")

    poprzedni = slowniki.schemat(db, ctx, kategoria)
    try:
        tresc = json.loads(definicja)
        tresc["kategoria"] = kategoria
        nowy = definicje.Schemat.model_validate(tresc)
    except (json.JSONDecodeError, ValidationError, TypeError, AttributeError) as exc:
        db.rollback()
        return _blad_schematu(kategoria, str(exc)[:400])

    # Pole z wartosciami sie nie usuwa: kasowanie danych i kasowanie pola to
    # dwie osobne decyzje. Wgrany schemat nie moze byc droga na skroty do tej
    # pierwszej, bo formularz jej broni.
    znikaja = {p.klucz for p in poprzedni.pola} - {p.klucz for p in nowy.pola}
    for klucz in sorted(znikaja):
        ile = slowniki.uzycie_pola(db, ctx, kategoria, klucz)
        if ile:
            db.rollback()
            return _blad_schematu(
                kategoria,
                "pole '" + klucz + "' ma wartości w " + str(ile)
                + " wpisach - najpierw je wyczyść")

    slowniki.zapisz_schemat(db, ctx, kategoria, nowy)
    audit(db, ctx, action="slownik.schemat", target=kategoria,
          detail={"pola": len(nowy.pola), "usuniete": sorted(znikaja)},
          ip=client_ip(request))
    db.commit()
    return RedirectResponse("/slowniki/" + kategoria + "/schemat",
                            status_code=status.HTTP_303_SEE_OTHER)


def _blad_schematu(kategoria: str, tresc: str) -> RedirectResponse:
    return RedirectResponse(
        "/slowniki/" + kategoria + "/schemat?blad=" + urllib.parse.quote(tresc),
        status_code=status.HTTP_303_SEE_OTHER)


@router.post("/slowniki/{kategoria}/schemat/wyczysc")
def wyczysc_pole_schematu(
    kategoria: str,
    request: Request,
    klucz: str = Form(...),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Kasuje wartosci jednego pola - krok, ktory dopiero umozliwia jego usuniecie."""
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)
    if kategoria not in KATEGORIE_SLOWNIKA:
        raise HTTPException(status_code=404, detail="nieznana kategoria słownika")
    ile = slowniki.wyczysc_pole(db, ctx, kategoria, klucz)
    audit(db, ctx, action="slownik.pole_wyczyszczone", target=kategoria + ":" + klucz,
          detail={"wpisow": ile}, ip=client_ip(request))
    db.commit()
    return RedirectResponse("/slowniki/" + kategoria + "/schemat",
                            status_code=status.HTTP_303_SEE_OTHER)


# --- pola wlasciwe dla rodzaju sprzetu --------------------------------------

@router.get("/rodzaje/{klucz}/pola", response_class=HTMLResponse)
def widok_pol_rodzaju(
    klucz: str,
    request: Request,
    blad: str = Query("", max_length=500),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Zestaw pol jednego rodzaju sprzetu - ten sam edytor co przy slownikach."""
    _require_write(ctx)
    wpis = rodzaje.wpis_rodzaju(db, ctx, klucz)
    if wpis is None:
        raise HTTPException(status_code=404, detail="nieznany rodzaj sprzętu")
    opis = rodzaje.schemat_pol(db, ctx, klucz)
    limity = {"pola": definicje_pol.MAKS_POL, "opcje": definicje_pol.MAKS_OPCJI}
    uzycia = {p.klucz: rodzaje.uzycie_pola(db, ctx, klucz, p.klucz) for p in opis.pola}
    wynik = render(
        request, "rodzaj_pola.html", user, ctx, db,
        rodzaj=wpis, klucz=klucz, schemat=opis, limity=limity, uzycia=uzycia,
        sprzetu=rodzaje.uzycie(db, ctx, klucz), blad=blad,
        definicja=json.dumps(opis.model_dump(exclude_none=True), ensure_ascii=False, indent=2),
        slownik_edytora=json.dumps({
            "typy": list(definicje_pol.TYPY),
            "formaty": {n: o["przyklad"] for n, o in definicje_pol.FORMATY.items()},
            "role": {},
            "cele": ["osoba"] + list(KATEGORIE_SLOWNIKA),
        }, ensure_ascii=False),
        uzycia_json=json.dumps(uzycia),
        limity_json=json.dumps(limity),
    )
    db.commit()
    return wynik


@router.post("/rodzaje/{klucz}/pola")
def zapisz_pola_rodzaju(
    klucz: str,
    request: Request,
    definicja: str = Form(...),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Ta sama zasada co przy slownikach: pola z wartosciami sie nie usuwa."""
    from pydantic import ValidationError

    verify_csrf(request, user, csrf_token)
    _require_write(ctx)
    if rodzaje.wpis_rodzaju(db, ctx, klucz) is None:
        raise HTTPException(status_code=404, detail="nieznany rodzaj sprzętu")

    poprzedni = rodzaje.schemat_pol(db, ctx, klucz)
    try:
        tresc = json.loads(definicja)
        tresc["kategoria"] = definicje_pol.KATEGORIA_SPRZETU
        nowy = definicje_pol.Schemat.model_validate(tresc)
    except (json.JSONDecodeError, ValidationError, TypeError, AttributeError) as exc:
        db.rollback()
        return _blad_pol_rodzaju(klucz, str(exc)[:400])

    znikaja = {p.klucz for p in poprzedni.pola} - {p.klucz for p in nowy.pola}
    for pole in sorted(znikaja):
        ile = rodzaje.uzycie_pola(db, ctx, klucz, pole)
        if ile:
            db.rollback()
            return _blad_pol_rodzaju(
                klucz, "pole '" + pole + "' ma wartości przy " + str(ile)
                + " sprzętach - najpierw je wyczyść")

    rodzaje.zapisz_schemat_pol(db, ctx, klucz, nowy)
    audit(db, ctx, action="rodzaj.pola", target=klucz,
          detail={"pola": len(nowy.pola), "usuniete": sorted(znikaja)},
          ip=client_ip(request))
    db.commit()
    return RedirectResponse("/rodzaje/" + klucz + "/pola",
                            status_code=status.HTTP_303_SEE_OTHER)


def _blad_pol_rodzaju(klucz: str, tresc: str) -> RedirectResponse:
    return RedirectResponse(
        "/rodzaje/" + klucz + "/pola?blad=" + urllib.parse.quote(tresc),
        status_code=status.HTTP_303_SEE_OTHER)


@router.post("/rodzaje/{klucz}/pola/wyczysc")
def wyczysc_pole_rodzaju(
    klucz: str,
    request: Request,
    pole: str = Form(...),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)
    if rodzaje.wpis_rodzaju(db, ctx, klucz) is None:
        raise HTTPException(status_code=404, detail="nieznany rodzaj sprzętu")
    ile = rodzaje.wyczysc_pole(db, ctx, klucz, pole)
    audit(db, ctx, action="rodzaj.pole_wyczyszczone", target=klucz + ":" + pole,
          detail={"sprzetu": ile}, ip=client_ip(request))
    db.commit()
    return RedirectResponse("/rodzaje/" + klucz + "/pola",
                            status_code=status.HTTP_303_SEE_OTHER)


# --- wlasne konto -----------------------------------------------------------

@router.get("/konto", response_class=HTMLResponse)
def widok_konta(
    request: Request,
    zmienione: str = Query("", max_length=8),
    blad: str = Query("", max_length=200),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Wlasne konto - kazdy zalogowany, takze superadmin i audytor.

    Kontekst firmy jest tu opcjonalny: konto globalne zadnej firmy nie ma,
    a haslo zmienic musi. Dlatego widok nie zalezy od resolve_tenant.
    """
    from ..services.biometria import urzadzenia_konta as biometria_konta
    from .logowanie_ui import dane_mfa_konta, dane_zewnetrzne_konta

    ctx = None
    if user.tenant_id:
        tenant = db.get(Tenant, user.tenant_id)
        if tenant is not None:
            ctx = tenant_context_for(user, tenant)
    return render(
        request,
        "konto.html",
        user,
        ctx,
        db,
        zmienione=bool(zmienione),
        blad=blad,
        min_dlugosc_hasla=MIN_DLUGOSC_HASLA,
        mfa=dane_mfa_konta(db, user, bool(request.query_params.get("mfa_konfiguracja"))),
        komunikat_mfa=(request.query_params.get("mfa", "")
                       or request.query_params.get("info", ""))[:300],
        zewn=dane_zewnetrzne_konta(db, user),
        urzadzenia=biometria_konta(db, user.id),
    )


@router.post("/konto/haslo")
def zmien_wlasne_haslo(
    request: Request,
    obecne: str = Form(...),
    nowe: str = Form(...),
    powtorzone: str = Form(...),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Zmiana wlasnego hasla - po podaniu dotychczasowego.

    Stare haslo jest wymagane nawet przy zalogowanej sesji: bez tego
    pozostawiona bez opieki przegladarka wystarcza, zeby przejac konto
    na stale. Zaden administrator nie moze tego kroku ominac dla siebie.
    """
    verify_csrf(request, user, csrf_token)

    def odmow(komunikat: str) -> Response:
        return RedirectResponse(
            f"/konto?blad={quote(komunikat)}", status_code=status.HTTP_303_SEE_OTHER
        )

    if user.zrodlo != "lokalne":
        return odmow("To konto loguje się hasłem domenowym - zmień je w Windows lub u działu IT.")
    if not verify_password(obecne, user.password_hash):
        audit(db, None, action="haslo.zmiana_odrzucona", target=user.email,
              ip=client_ip(request), actor=user.email)
        db.commit()
        return odmow("Dotychczasowe hasło jest nieprawidłowe.")
    if nowe != powtorzone:
        return odmow("Powtórzone hasło różni się od nowego.")
    if len(nowe) < MIN_DLUGOSC_HASLA:
        return odmow(f"Hasło musi mieć co najmniej {MIN_DLUGOSC_HASLA} znaków.")
    if nowe == obecne:
        return odmow("Nowe hasło musi różnić się od dotychczasowego.")

    from ..services import biometria

    user.session_version = PortalUser.session_version + 1
    user.password_hash = hash_password(nowe)
    biometria.odlacz_wszystkie(db, user.id, "zmiana hasła")
    audit(db, None, action="haslo.zmienione", target=user.email,
          ip=client_ip(request), actor=user.email)
    db.commit()
    response = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(get_settings().session_cookie, path="/")
    return response


# --- tokeny rejestracyjne ---------------------------------------------------

@router.get("/pobierz", response_class=HTMLResponse)
def strona_pobierania(
    request: Request,
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Gotowe polecenia instalacyjne dla maszyn tej firmy.

    Tokenu nie da sie tu wypisac - w bazie sa wylacznie jego skroty, a wartosc
    jawna pokazujemy raz, przy wydaniu. Zamiast tego jest miejsce na wklejenie
    i odsylacz do strony tokenow.
    """
    adres_serwera = download.adres_publiczny(request)
    aplikacja = mobilna.opis()
    # Adres w kodzie QR niesie podpisany klucz wystawiony osobie, ktora ten kod
    # oglada: telefon nie ma sesji portalu, a przekierowanie na logowanie i tak
    # nie wrocilo by pod adres pliku.
    adres_apk = (
        f"{adres_serwera}/pobierz/aplikacja.apk"
        f"?klucz={quote(sign_download_key(user.id, user.session_version))}"
        if aplikacja is not None else ""
    )
    return render(
        request, "pobierz.html", user, ctx, db,
        adres_serwera=adres_serwera,
        paczka_linux=pakiet.opis(pakiet.katalog_paczki()),
        wydanie_windows=upgrades.wersja_dla_firmy(db, ctx.tenant_id, "windows"),
        aplikacja=aplikacja,
        adres_apk=adres_apk,
        kod_qr=Markup(qr.svg(adres_apk)) if adres_apk else "",
    )


@router.get("/pobierz/aplikacja.apk")
def pobierz_aplikacje(
    request: Request,
    klucz: str = Query("", max_length=500),
    db: Session = Depends(get_db),
) -> Response:
    """Plik aplikacji Android - z sesji portalu albo z klucza z kodu QR.

    Dwie drogi, bo sa dwa urzadzenia: komputer, na ktorym ktos jest zalogowany
    w portalu, i telefon, ktory wlasnie zeskanowal kod. Klucz jest podpisany,
    wazny pol godziny i przypisany do konta - wiec nie jest to publiczny adres
    pliku, tylko krotkie przeniesienie uprawnienia na drugi ekran.
    """
    konto = current_user(request, db)
    if konto is None and klucz:
        dane = load_download_key(klucz)
        if dane is not None:
            kandydat = db.get(PortalUser, dane["uid"])
            if (kandydat is not None and kandydat.is_active
                    and dane.get("sv") == kandydat.session_version):
                konto = kandydat
    if konto is None:
        raise LoginRequired()

    aplikacja = mobilna.opis()
    sciezka = mobilna.plik()
    if aplikacja is None or not sciezka.is_file():
        raise HTTPException(status_code=404, detail="na tym serwerze nie ma pliku aplikacji")

    audit(db, None, action="aplikacja.pobrana", target=aplikacja.wersja,
          ip=client_ip(request), actor=konto.email)
    db.commit()
    return FileResponse(
        sciezka,
        filename=aplikacja.nazwa_pobrania,
        media_type="application/vnd.android.package-archive",
        headers={"X-Content-Type-Options": "nosniff"},
    )


@router.get("/tokens", response_class=HTMLResponse)
def token_list(
    request: Request,
    issued: str = Query("", max_length=200),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    tokens = db.execute(scoping.tokens_query(ctx)).scalars().all()
    agents = db.execute(
        select(AgentCredential, Asset)
        .join(Asset, Asset.id == AgentCredential.asset_id)
        .where(AgentCredential.tenant_id == ctx.tenant_id)
        .order_by(AgentCredential.created_at.desc())
        .limit(200)
    ).all()
    return render(
        request, "tokens.html", user, ctx, db, tokens=tokens, agents=agents, issued=issued
    )


@router.post("/tokens")
def token_create(
    request: Request,
    name: str = Form(...),
    expires_days: int = Form(0),
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)

    token = generate_token("ent")
    expires_at = utcnow() + timedelta(days=expires_days) if expires_days > 0 else None
    db.add(
        EnrollmentToken(
            tenant_id=ctx.tenant_id,
            name=name.strip() or "token rejestracyjny",
            prefix=token.prefix,
            token_hash=token.token_hash,
            expires_at=expires_at,
            created_by=user.email,
        )
    )
    audit(
        db,
        ctx,
        action="token.created",
        target=name,
        detail={"prefix": token.prefix, "expires_days": expires_days},
        ip=client_ip(request),
    )
    db.commit()
    # Wartosc jawna pokazujemy jeden raz - w bazie jest tylko skrot.
    return RedirectResponse(
        f"/tokens?issued={token.plaintext}", status_code=status.HTTP_303_SEE_OTHER
    )


@router.post("/tokens/{token_id}/revoke")
def token_revoke(
    token_id: str,
    request: Request,
    csrf_token: str = Form(""),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    verify_csrf(request, user, csrf_token)
    _require_write(ctx)

    token = db.execute(
        scoping.tokens_query(ctx).where(EnrollmentToken.id == token_id)
    ).scalar_one_or_none()
    if token is None:
        raise HTTPException(status_code=404, detail="nie znaleziono tokenu")
    token.revoked_at = utcnow()
    audit(
        db, ctx, action="token.revoked", target=token.name, detail={"prefix": token.prefix},
        ip=client_ip(request),
    )
    db.commit()
    return RedirectResponse("/tokens", status_code=status.HTTP_303_SEE_OTHER)


# --- audyt i eksport --------------------------------------------------------

@router.get("/audit")
def audit_view(
    # Audyt ma jedno miejsce: panel administratora glownego. Ten adres zostaje
    # dla starych zakladek i od razu ustawia filtr na biezaca firme. Dziennik
    # mowi, kto, kiedy i skad zmienil co w firmie - lacznie z adresami IP -
    # wiec pozostale konta dostaja 403, jak w calym /admin.
    user: PortalUser = Depends(require_superadmin),
    ctx: TenantContext = Depends(resolve_tenant),
) -> Response:
    return RedirectResponse(f"/admin/audyt?firma={quote(ctx.tenant_slug)}",
                            status_code=status.HTTP_303_SEE_OTHER)


@router.get("/export/assets.json")
def export_assets(
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    assets = db.execute(scoping.assets_query(ctx).order_by(Asset.hostname)).scalars().all()
    data = [
        {
            "id": a.id,
            "hostname": a.hostname,
            "fqdn": a.fqdn,
            "os_family": a.os_family,
            "os_name": a.os_name,
            "os_version": a.os_version,
            "manufacturer": a.manufacturer,
            "model": a.model,
            "serial_number": a.serial_number,
            "primary_ip": a.primary_ip,
            "role_label": a.role_label,
            "owner": {"name": a.owner.full_name, "email": a.owner.email} if a.owner else None,
            "first_seen": naive_utc(a.first_seen).isoformat() if a.first_seen else None,
            "last_seen": naive_utc(a.last_seen).isoformat() if a.last_seen else None,
            "facts": a.facts,
        }
        for a in assets
    ]
    return JSONResponse(
        {"tenant": ctx.tenant_slug, "generated_at": utcnow().isoformat(), "assets": data}
    )


__all__ = ["router", "LoginRequired"]


@router.get("/podatnosci/cve/{numer}", response_class=HTMLResponse)
def szczegoly_podatnosci(
    numer: str,
    request: Request,
    zrodlo: str = Query("", max_length=64),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Okno szczegolow CVE: opis, ocena, waga dystrybucji, slabosc (CWE).

    Dane sa globalne (katalogi CVE, nie maszyny firm), wiec wystarczy
    zalogowanie. Z naglowkiem X-Fragment zwracamy sama tresc okna - wstawia
    ja skrypt karty maszyny; bez niego pelna strone (dziala bez JavaScriptu).
    """
    from ..services import cve as uslugi_cve

    dane = uslugi_cve.szczegoly_cve(db, numer, zrodlo or None)
    if dane is None:
        raise HTTPException(status_code=404, detail="nieznany numer CVE")
    if request.headers.get("X-Fragment"):
        return templates.TemplateResponse(request, "_cve_szczegoly.html", {"p": dane})
    return render(request, "cve_szczegoly.html", user, None, db, p=dane)
