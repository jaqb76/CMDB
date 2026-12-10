"""Panel WWW: logowanie, lista maszyn, szczegóły, opiekunowie, tokeny.

Widoki renderowane po stronie serwera (Jinja2) - bez SPA i bez publicznego
API przeglądarkowego, dzięki czemu powierzchnia ataku jest minimalna.
Każde zapytanie o dane przechodzi przez services.scoping - nie ma ścieżki,
która czytałaby maszyny bez filtra tenant_id.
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
# ChainableUndefined: brak sekcji w raporcie (np. maszyna jeszcze nie raportowała)
# nie może wywalać całego widoku - '{{ a.b.c }}' renderuje się pusto zamiast rzucać.
templates.env.undefined = ChainableUndefined
log = logging.getLogger(__name__)
router = APIRouter(tags=["ui"])


# --- filtry szablonów -------------------------------------------------------

def _missing(value) -> bool:
    return value is None or isinstance(value, Undefined)


def _na_date(value):
    """Daty z raportów agenta są w JSON-ie napisami ISO, a nie datami.

    Filtry dostawały więc raz obiekt daty (kolumny bazy), a raz napis
    (treść raportu) - i na napisie wywracały się błędem o brakującym
    tzinfo. Rozpoznajemy oba przypadki tutaj, zamiast w każdym szablonie.
    """
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return value


def _fmt_dt(value):
    """Chwila jako element <time> - przeglądarka przelicza ją na strefę czytającego.

    Serwer liczy wszystko w UTC i tak to zapisuje, bo strefa serwera nie może
    wpływać na dane. Ale człowiek ogląda raport w swojej strefie i "16:25 UTC"
    zmusza go do liczenia w pamięci - a przy sprawdzaniu, czy agent zgłosił się
    po ostatniej zmianie, łatwo się wtedy pomylić o dwie godziny.

    W atrybucie datetime zostaje zapis UTC z oznaczeniem strefy, więc jest
    jednoznaczny; app.js podmienia sama treść. Bez JavaScriptu widać nadal
    poprawną godzinę UTC - gorzej, ale nie blednie.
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
        return "przed chwilą"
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
    """Adres pliku statycznego ze znacznikiem jego treści.

    Bez tego przeglądarka trzyma poprzedni arkusz stylów tak długo, jak uzna
    za stosowne - poprawka wyglądu była wdrożona na serwerze, a użytkownik
    dalej oglądał stary układ i nie miał powodu podejrzewać pamięci
    podręcznej. Znacznik zmienia się razem z plikiem, więc nowa wersja jest
    dla przeglądarki innym adresem i pobiera ją natychmiast.

    Skrót liczymy raz na wersje pliku. Kluczem pamięci jest czas modyfikacji
    i rozmiar, więc podmiana arkusza albo skryptu jest widoczna bez restartu
    procesu - inaczej poprawka wyglądu wyglądała na nieskuteczna, bo adres
    z ?v= się nie zmieniał i przeglądarka podawała plik ze swojej pamięci.
    """
    plik = STATIC_DIR / nazwa
    try:
        stan = plik.stat()
    except OSError:
        # Brak pliku nie jest powodem, żeby strona się nie otworzyła.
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
# Platformy wirtualizacji (nazwa, producent, narzędzia gościa...) - szablony
# biorą opis stąd, zamiast wyliczać dostawców w każdym miejscu.
templates.env.globals["platformy"] = nutanix.DOSTAWCY

# Oznaczenie instancji jako GLOBAL, a nie wartość doklejana przy każdym
# renderowaniu: musi być na każdej stronie, także na logowaniu i w pomocy,
# które mają własne, osobne wywołania. Jedna zapomniana strona to dokładnie
# ta strona, na której ktoś pomyli instancje.
templates.env.globals["instancja"] = get_settings().etykieta_instancji
templates.env.globals["instancja_barwa"] = get_settings().instancja_barwa

templates.env.filters["dt"] = _fmt_dt
templates.env.filters["ago"] = _fmt_ago
templates.env.filters["bytes"] = _fmt_bytes
templates.env.filters["pretty_json"] = _pretty_json
templates.env.filters["zmiany"] = changes.odmiana_zmian


def _fmt_czas(minuty) -> str:
    """Minuty jako "1 h 35 min" - ta sama postać w panelu i w eksporcie."""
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
    """Którą firmę ogląda to konto w tym zapytaniu.

    Superadmin i audytor globalny przełączają się parametrem ?tenant=<slug>
    (zapamiętanym w ciasteczku). Technik helpdesku tak samo, ale wyłącznie
    między firmami, które dostał. Zwykły użytkownik ma swoją firmę na sztywno.
    Audytor dostaje kontekst bez prawa zapisu - decyduje o tym
    tenant_context_for, więc nie da się tego tu przeoczyć."""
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

    # Technik helpdesku nie należy do żadnej firmy, a obsługuje kilka - wybiera
    # między nimi tak samo jak superadmin, tyle że lista kończy się na tych,
    # które dostał. Poza tą listę nie da się wyjść parametrem w adresie:
    # nieznany slug nie jest błędem, tylko wraca do pierwszej dozwolonej firmy.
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
    """Liczba zgłoszeń czekających na odpowiedź tego konta.

    Technik liczy swoje firmy, superadmin wszystkie obsługiwane. Błąd tutaj
    nie może przewrócić strony: znacznik na belce jest dodatkiem, a nie
    treścią, dla której ktoś wszedł.
    """
    from ..services import helpdesk

    try:
        return helpdesk.ile_czeka(db, helpdesk.firmy_technika(db, user))
    except SQLAlchemyError:
        log.warning("nie policzyłem czekających zgłoszeń", exc_info=True)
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
    # Lista do przełącznika firm w pasku. Dla konta z jedną firmą zostaje
    # pusta - nie ma między czym wybierać.
    tenants = firmy_konta(db, user)
    if len(tenants) < 2:
        tenants = []
    widzi_helpdesk = bool(user.is_superadmin or firmy_helpdesku(db, user))
    payload = {
        "request": request,
        "user": user,
        "ctx": ctx,
        "motyw": motyw_z_ciasteczka(request),
        # Stopka na każdej stronie: pytanie "na czym pracujemy" pada przy
        # każdym zgłoszeniu, a strona przed wdrożeniem i po nim wygląda
        # tak samo.
        "wersja_portalu": wersja.opis(),
        "csrf_token": issue_csrf_token(user.id),
        "all_tenants": tenants,
        # Menu helpdesku widzi tylko ten, kto obsługuje zgłoszenia - pozycja,
        # która każdemu innemu odpowiada odmowa, jest gorsza niż jej brak.
        "helpdesk_widoczny": widzi_helpdesk,
        # Ile spraw czeka na NASZA odpowiedź. Liczba jest tu, a nie tylko na
        # ekranie zgłoszeń, bo technik siedzi cały dzień na innych stronach -
        # a wiadomość od klienta nie przychodzi wtedy, gdy na nią patrzy.
        "czeka_w_helpdesku": (
            helpdesk_czeka(db, user) if widzi_helpdesk else 0
        ),
        # Próg braku kontaktu może być ustawiony per firma - szablony mają
        # pokazywać te wartość, która faktycznie obowiązuje.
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


# Minimalna długość hasła panelu. Ta sama wartość obowiązuje przy zakładaniu
# konta w administracji (api/admin.py importuje ją stąd), żeby nie dało się
# ustawić hasła słabszego niż przy założeniu konta.
MIN_DLUGOSC_HASLA = 12

# Dozwolone wartości ciasteczka motywu. Pusta - motyw z ustawień systemu.
MOTYWY = {"jasny", "ciemny"}


def motyw_z_ciasteczka(request: Request) -> str:
    """Wybrany motyw, wstawiany do atrybutu data-theme.

    Renderuje go serwer, a nie JavaScript: inaczej przy każdym wejściu
    mignęłaby wersja jasna, zanim skrypt zdąży ustawić atrybut. Wartość
    trafia wprost do HTML, więc przepuszczamy wyłącznie znane nazwy.
    """
    wybrany = (request.cookies.get("cmdb_motyw") or "").strip().lower()
    return wybrany if wybrany in MOTYWY else ""


def _wpis_id(wpis) -> str | None:
    """Identyfikator wpisu słownika albo None - formularze podają nazwy."""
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
    """Jak zostanie sprawdzone hasło dla tego loginu - do podpowiedzi w formularzu.

    Odpowiedź zależy wyłącznie od domeny, nie od tego, czy konto istnieje,
    więc nie da się nią sprawdzać, kto ma konto.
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
        # Nie sprawdzamy nawet hasła: inaczej blokada mówiłaby, które hasło
        # jest poprawne, różnym czasem odpowiedzi.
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
        # Awaria katalogu albo brak grupy to nie jest zgadywanie hasła -
        # nie liczymy tego do blokady, ale zostawiamy ślad w audycie.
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
        # Komunikat jest ten sam dla złego adresu i złego hasła - inaczej
        # dałby się użyć do sprawdzania, które konta istnieją.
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


_KARTA_MASZYNY = re.compile(r"^/assets/[A-Za-z0-9-]{1,64}(#[a-z]{1,32})?$")


@router.get("/switch-tenant")
def switch_tenant(
    slug: str = Query(...),
    dalej: str = Query("", max_length=200),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    # Wybór jest ograniczony ta sama lista, której używa resolve_tenant -
    # inaczej ciasteczko ustawione tu otwierałoby firmę, której zapytania
    # i tak nie pokażą, a użytkownik widziałby pusty panel zamiast odmowy.
    tenant = next((t for t in firmy_konta(db, user) if t.slug == slug), None)
    if tenant is None:
        raise HTTPException(status_code=403, detail="to konto nie ma dostępu do tej firmy")
    # Dalej wyłącznie na kartę maszyny - dowolny adres zrobiłby z tej trasy
    # otwarte przekierowanie.
    cel = dalej if _KARTA_MASZYNY.match(dalej) else "/"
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
    # Wpisy ręczne nie mają agenta - do liczby "bez kontaktu" nie wchodzą.
    stale = ile(Asset.zrodlo == ZRODLO_AGENT, Asset.last_seen < stale_before)
    unassigned = ile(Asset.owner_id.is_(None))
    # Przyrost z ostatniego tygodnia: czy ewidencja rośnie, czy stoi.
    nowe = ile(Asset.first_seen >= tydzien_temu)
    nowe_z_agentem = ile(Asset.zrodlo == ZRODLO_AGENT, Asset.first_seen >= tydzien_temu)

    # Systemy operacyjne opisują wyłącznie sprzęt z agentem. Monitor albo
    # przełącznik nie ma systemu i nie powinien powiększać słupka "nieznany".
    by_os = db.execute(
        select(Asset.os_family, func.count(Asset.id))
        .where(Asset.tenant_id == ctx.tenant_id, Asset.zrodlo == ZRODLO_AGENT)
        .group_by(Asset.os_family)
    ).all()
    # Podział na rodzaje odpowiada na pytanie "co my w ogóle mamy" - przy
    # monitorach i sprzęcie sieciowym sama liczba wpisów niczego nie mówi.
    by_typ = db.execute(
        select(Asset.typ, func.count(Asset.id))
        .where(Asset.tenant_id == ctx.tenant_id)
        .group_by(Asset.typ)
        .order_by(func.count(Asset.id).desc())
    ).all()
    typy = rodzaje.etykiety(db, ctx)

    # Zamiast przeglądu wszystkich zasobów - maszyny, od których trzeba
    # zacząć: najwięcej podatności z gotową poprawką.
    podatne = pulpit.najbardziej_podatne(db, ctx.tenant_id, odswiez=odswiez)

    # Klasyczny pulpit wciąż pokazuje osobno zgłoszenia agentów i wpisy ręczne.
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
        # Monitorowane usługi trafiają na pulpit, bo awaria usługi jest
        # jedyną rzeczą w tym panelu, która wymaga reakcji TERAZ - reszta
        # opisuje stan, który zaczekają do jutra.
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
                Asset.lokalizacja.has(WpisSlownika.wartosc.ilike(pattern)),
            )
        )
    if os_family:
        stmt = stmt.where(Asset.os_family == os_family)
    if typ:
        stmt = stmt.where(Asset.typ == typ)
    if zrodlo in (ZRODLO_AGENT, ZRODLO_RECZNE):
        stmt = stmt.where(Asset.zrodlo == zrodlo)
    elif zrodlo == "bez_agenta":
        # Wszystko, co nie ma agenta: wpisy ręczne i maszyny z wirtualizacji.
        stmt = stmt.where(Asset.zrodlo != ZRODLO_AGENT)
    if lokalizacja:
        stmt = stmt.where(Asset.lokalizacja_id == lokalizacja)
    # "Który agent co robi" - odpowiedź bez osobnej strony w menu, która
    # rośnie razem z liczbą dodatkowych funkcjonalności.
    warunek_funkcji = funkcje_agenta.warunek_filtra(funkcja) if funkcja else None
    if warunek_funkcji is not None:
        stmt = stmt.where(warunek_funkcji)
    if owner == "none":
        stmt = stmt.where(Asset.owner_id.is_(None))
    elif owner:
        stmt = stmt.where(Asset.owner_id == owner)
    # Sprzęt wpisany ręcznie nie ma agenta i nigdy się nie odezwie - pytanie
    # o kontakt jest dla niego bez sensu, więc nie trafia do żadnej z odpowiedzi.
    if state == "stale":
        stmt = stmt.where(Asset.zrodlo == ZRODLO_AGENT, Asset.last_seen < granica)
    elif state == "online":
        stmt = stmt.where(Asset.zrodlo == ZRODLO_AGENT, Asset.last_seen >= granica)
    elif (warunek_vm := nutanix.warunek_stanu_vm(state)) is not None:
        # Wlaczona/wylaczona wg platformy wirtualizacji - także VM z agentem.
        stmt = stmt.where(warunek_vm)

    # Wycofane maszyny znikają z domyślnej listy, ale zostają w bazie razem
    # z całą historią - pokazujemy je na żądanie.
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
        owners=owners,
        families=families,
        typy=rodzaje.etykiety(db, ctx),
        lokalizacje=slowniki.wpisy(db, ctx, "lokalizacja"),
        filters={"q": q, "os_family": os_family, "owner": owner,
                 "state": state, "lifecycle": lifecycle,
                 "typ": typ, "lokalizacja": lokalizacja, "zrodlo": zrodlo,
                 "funkcja": funkcja if warunek_funkcji is not None else ""},
        funkcje_katalog=funkcje_agenta.KATALOG,
        # Ile artykułów bazy wiedzy dotyczy każdej maszyny - jedno zapytanie
        # dla całej listy, bez względu na liczbę artykułów.
        wiedza_liczniki=wiedza_dopasowanie.liczniki(db, ctx.tenant_id, [a.id for a in assets]),
        # Stan i zasoby maszyn wirtualnych z odczytu platformy - też jednym zapytaniem.
        wirtualne=nutanix.vm_zasobow(db, ctx.tenant_id, [a.id for a in assets]),
        liczba_wycofanych=db.execute(
            select(func.count(Asset.id)).where(
                Asset.tenant_id == ctx.tenant_id, Asset.lifecycle == LIFECYCLE_WYCOFANY
            )
        ).scalar_one(),
    )


# --- sprzęt wpisywany ręcznie -----------------------------------------------
# Trasa /assets/nowy musi być zadeklarowana PRZED /assets/{asset_id}, bo
# inaczej "nowy" zostałoby potraktowane jako identyfikator maszyny.

# Nazwa pola w formularzu -> kolumna i maksymalna długość.
_POLA_RECZNE = {
    "nazwa": ("hostname", 255),
    "producent": ("manufacturer", 200),
    "model": ("model", 200),
    "numer_seryjny": ("serial_number", 128),
    "ip": ("primary_ip", 64),
    "uwagi": ("purchase_notes", None),
}


def _dane_recznego_sprzetu(dane: dict) -> dict:
    """Pola wspólne dla dodawania i edycji - jedno miejsce na obcinanie długości.

    Przepisujemy WYŁĄCZNIE to, co formularz faktycznie przysłał. Wcześniej
    brakujący klucz dawał None, więc usunięcie pola z jednego formularza
    zerowało wartość ustawiona w innym - i to bez śladu, bo zapis kończył się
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
    """Sprzęt, na którym agenta nie da się zainstalować.

    Drukarka, switch czy monitor nie zaraportują się same, a bez nich CMDB
    opisuje tylko część tego, co firma ma na stanie. Wpis ręczny jest uboższy
    (nie ma raportu, oprogramowania ani podatności), za to zna wszystko, co
    wpisał człowiek: gdzie stoi, kto go używa i skąd pochodzi.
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
        # Zestawy pól WSZYSTKICH rodzajów idą do strony naraz, żeby zmiana
        # rodzaju przestawiała formularz od razu - bez przeładowania, które
        # skasowałoby to, co człowiek zdążył już wpisać.
        pola_rodzajow=json.dumps(
            {klucz: [p.model_dump(exclude_none=True)
                     for p in rodzaje.schemat_pol(db, ctx, klucz).pola]
             for klucz in rodzaje.etykiety(db, ctx)},
            ensure_ascii=False),
        formaty=definicje_pol.FORMATY,
    )
    db.commit()          # schematy rodzajów założone z wzorca przy pierwszym wejściu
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

    # Wpis ręczny też potrzebuje machine_id - kolumna jest wymagana i unikalna
    # w obrębie firmy. Przedrostek od razu mówi, że to nie jest identyfikator
    # odczytany z płyty głównej, tylko klucz nadany przez system.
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
    """Edycja danych sprzętu wpisanego ręcznie.

    Dla maszyn z agentem tych pól nie ruszamy: przy najbliższym raporcie i tak
    wróciłyby wartości odczytane z maszyny, a rozjazd między tym, co widać
    w panelu, a tym co jest na sprzęcie, jest gorszy niż brak edycji.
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

    # Zmiana rodzaju UKRYWA pola poprzedniego, nie kasuje ich. Ostrzeżenie
    # musi powstać przed zapisem, bo potem nie da się już powiedzieć, ile ich
    # było - a bez tego zmiana rodzaju wygląda jak utrata danych.
    ukryte = rodzaje.ukryte_przy_zmianie(db, ctx, sprzet, typ)

    for klucz, wartosc in pola.items():
        setattr(sprzet, klucz, wartosc)

    # Zmiana rodzaju NIE rusza wartości: ani nie zapisuje nowych, ani nie kasuje
    # starych. Formularz został narysowany dla dotychczasowego rodzaju, więc
    # jego pola nie opisują już tego, czym sprzęt ma być - a pola nowego rodzaju
    # jeszcze nie istniały, gdy strona powstawała. Zapisujemy je dopiero przy
    # następnej edycji, kiedy człowiek widzi właściwy formularz.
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
    """Uwagi mają własną zakładkę i własny zapis.

    Wcześniej to samo pole stało w dwóch formularzach - w danych sprzętu
    i w zakupie. Dwa miejsca na jedną wartość rozjeżdżają się przy pierwszym
    zapisie tego, które akurat było puste.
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
    """Kasuje wpis ręczny. Maszyny z agentem się wycofuje, a nie usuwa.

    Wpis ręczny to sam tekst wpisany przez człowieka - pomyłkę naprawia się
    jego skasowaniem. Maszyna z agentem niesie historie raportów i zmian,
    której nie wolno stracić, więc ma cykl życia (wycofana), a nie kasowanie.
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
    # Podatności liczymy przy wyświetleniu, a nie przy przyjęciu raportu:
    # dane o lukach zmieniają się niezależnie od maszyny, więc wynik zapisany
    # tydzień temu byłby nieaktualny mimo braku zmian na samej maszynie.
    podatnosci = cve.dopasuj(db, payload) if payload else None
    return render(
        request,
        "asset_detail.html",
        user,
        ctx,
        db,
        asset=asset,
        snapshot=current,
        podatnosci=podatnosci,
        dzisiaj=date.today(),
        history=history,
        owners=owners,
        typy=rodzaje.etykiety(db, ctx),
        podpowiedzi=slowniki.podpowiedzi(db, ctx),
        # Cztery podglądy budowane tym samym sposobem - osoba przestała być
        # przypadkiem szczególnym, więc nie ma powodu na osobną ścieżkę.
        # Pola właściwe dla rodzaju - tylko przy wpisie ręcznym. Maszyna
        # z agentem opisuje się raportem i pola rodzaju jej nie dotyczą.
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
        # działa" pada przy karcie maszyny, a nie na osobnej liście.
        uslugi=db.execute(
            select(MonitorUslugi).where(
                MonitorUslugi.tenant_id == ctx.tenant_id,
                MonitorUslugi.asset_id == asset.id,
            ).order_by(MonitorUslugi.nazwa)
        ).scalars().all(),
        # Druga rola tego samego zasobu: maszyna może nie tylko BYĆ
        # monitorowana, ale i sprawdzać cudze usługi. Bez tej listy nie widać
        # przy niej, że jej wyłączenie zgasi monitorowanie czegoś innego.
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
        # Artykuły bazy wiedzy dotyczące tej maszyny, z powodem dopasowania.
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
    """Dane zakładki "Agent": stan, funkcje podstawowe i dodatkowe.

    Wpis ręczny nie ma agenta, więc nie ma też tej zakładki - pusty słownik
    zamiast zestawu pustych wartości, które szablon musiałby i tak omijać.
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
        # None: raport nie niesie listy (agent zbiera ją wyłączona albo jest
        # starszy); lista, także pusta: zbierana.
        "liczba_procesow": len(procesy) if isinstance(procesy, list) else None,
        "wirt": _wirtualizacja_agenta(db, asset, wybrana),
    }


def _wirtualizacja_agenta(db: Session, asset: Asset, wybrana: str) -> dict | None:
    """Podzakładka Prism Central / vCenter - jeden szablon dla obu dostawców."""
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
    """Opiekun, użytkownik, rola i lokalizacja - dane, których agent nie zna.

    Opiekun odpowiada za sprzęt, użytkownik przy nim siedzi. Rozdzielone, bo
    to zwykle dwie różne osoby i dwa różne pytania: "kto to naprawi" i "komu
    to zabraknie". Obie wskazują na tę samą listę osób firmy.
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
    # Nowa lokalizacja od razu trafia do słownika firmy - inaczej każdy
    # wpisywałby ją po swojemu i podpowiedzi nigdy by nie powstały.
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
    """Wycofanie zasobu albo przywrócenie go do użytku.

    Wycofanie nie kasuje niczego - maszyna znika z domyślnych list, ale
    zostaje w bazie razem z całą historią. Inwentarz ma pamiętać, co było,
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
    """Os czasu zmian w całej firmie.

    To jest właściwy powód istnienia CMDB: nie "co jest na maszynach",
    tylko "co się zmieniło i kiedy".
    """
    od = utcnow() - timedelta(days=dni)
    # Najpierw raporty, potem ich zmiany. Odwrotna kolejność (pobrać N zmian
    # i pogrupować) urywałaby ostatni raport w połowie i pokazywała przy nim
    # liczbę mniejsza, niż było naprawdę.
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
    """Ręczne połączenie wpisu ręcznego z maszyną, która zgłosił agent.

    Automat łączy tylko wtedy, gdy dowód jest jednoznaczny; tutaj decyduje
    człowiek - między innymi w przypadkach, w których numer seryjny okazał się
    wypełniaczem producenta albo pasowały dwa wpisy naraz.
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


@router.get("/duplikaty", response_class=HTMLResponse)
def widok_duplikatow(
    request: Request,
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Zasoby, które wyglądają na tę samą maszynę zgłoszoną dwa razy."""
    return render(
        request, "duplikaty.html", user, ctx, db,
        grupy=duplicates.znajdz_duplikaty(db, ctx.tenant_id),
        zrodlo_reczne=ZRODLO_RECZNE,
        zrodlo_agent=ZRODLO_AGENT,
    )


# --- opiekunowie ------------------------------------------------------------
#
# Osoby są kategorią słownika, więc mają tę samą kartę i te same pola opisane
# schematem co lokalizacje i dostawcy. Własna lista i własny formularz znikły:
# były drugim miejscem, w którym te same pojęcia działały inaczej.

@router.get("/owners")
def owner_list(user: PortalUser = Depends(require_user)) -> Response:
    """Stare odnośniki prowadza do słownika osób.

    Zależność require_user zostaje: bez niej niezalogowany dostawałby
    przekierowanie do słownika zamiast na stronę logowania.
    """
    return RedirectResponse("/slowniki?kategoria=osoba",
                            status_code=status.HTTP_303_SEE_OTHER)


# --- wersje agentów ---------------------------------------------------------

@router.get("/wersje-agentow", response_class=HTMLResponse)
def widok_wersji_agentow(
    request: Request,
    komunikat: str = Query("", max_length=500),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Gdzie aktualizacja agenta już doszła, a gdzie jeszcze nie - i zlecanie.

    Wydania PUBLIKUJE operator systemu i tylko on: to on odpowiada za to, że
    plik jest sprawdzony i podpisany. Która z opublikowanych wersji ma stanąć
    na maszynie klienta, rozstrzyga już ten, kto obsługuje jego zgłoszenia.
    """
    from ..models import AgentRelease, GlobalAgentTarget, TenantAgentTarget

    _require_write(ctx)          # widok operacyjny - dla administratora firmy

    maszyny = db.execute(
        select(Asset).where(
            Asset.tenant_id == ctx.tenant_id,
            Asset.lifecycle == LIFECYCLE_AKTYWNY,
            # Wpis ręczny nie ma agenta i nigdy go nie będzie miał.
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
        # Ustawienie maszyny ma pierwszeństwo przed firmowym, a firmowe przed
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

    # Do wyboru tylko wydania, które wolno rozsyłać. Lista z pozycjami
    # nie do rozesłania kończy się błędem po kliknięciu "Zlec" - a wtedy
    # technik nie wie, czy pomylił się on, czy system.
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
    """Ustawia wersje docelowa dla maszyny albo dla całej firmy.

    Zgłoszenie "agent przestał wysyłać dane" kończy się wdrożeniem innej
    wersji - starszej, gdy zawiodła nowa, albo nowszej, gdy poprawka jest już
    wydana. Dotąd mógł to zrobić wyłącznie superadmin z panelu globalnego,
    więc każda taka sprawa czekała na niego; teraz robi to ten, kto ją
    obsługuje - technik helpdesku albo administrator firmy.

    Czego tu nadal nie ma: PUBLIKOWANIA wydań. Kto wgrywa plik agenta,
    decyduje o tym, co uruchomi się na maszynach klientów - i to zostaje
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

    opis = f"wersje {wydanie.version}" if wydanie else "powrót do wersji oficjalnej"
    komunikat = f"Zlecono {opis} dla: {objete}. Agent pobierze ją przy swoim najbliższym cyklu."
    return RedirectResponse(
        f"/wersje-agentow?komunikat={quote(komunikat)}", status_code=status.HTTP_303_SEE_OTHER
    )


# --- słowniki firmowe -------------------------------------------------------

# Ile pól schematu trafia do tabeli słownika. Szerzej tabela przestaje się
# mieścić, a każdy rekord ma i tak własną kartę z kompletem danych.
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
    """Jeden słownik naraz, wybierany zakładka.

    Cztery kategorie złożone jedna pod drugą zmuszały do przewijania przez
    trzy nieinteresujące, żeby dojść do czwartej. Wybór trafia do adresu, więc
    da się go zapisać i wraca po zapisie rekordu.

    Kolumny tabeli biorą się ze SCHEMATU, a nie ze stałej listy: pokazujemy to,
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

    # Filtr "kto tu jest": lista zawężona do wpisów wskazujących jeden rekord.
    # Adres da się zapisać i przesłać dalej, a zdjęcie filtru jest jednym
    # kliknięciem - lista bez widocznego powodu, dla którego czegoś brakuje,
    # wygląda jak utracone dane.
    filtr = slowniki.wpis(db, ctx, wskazuje) if wskazuje else None
    filtr_pole = None
    if filtr is not None:
        dozwolone = {w.id for w in
                     slowniki.wskazujace(db, ctx, kategoria, filtr, pole or None)}
        biezace = [w for w in biezace if w.id in dozwolone]
        # Etykieta pola, którym prowadzi to powiązanie - "Osoba na miejscu"
        # i "Lokalizacja" znaczą co innego, a bez nazwy pola lista wygląda
        # na przypadkowa.
        filtr_pole = next((p.etykieta for p in
                           slowniki.pola_wskazujace(db, ctx, kategoria, filtr.kategoria)
                           if p.klucz == pole), None)

    # SZEŚĆ PIERWSZYCH pól schematu, bez żadnego własnego doboru. Kolejność
    # w schemacie jest jedynym kryterium, więc o tym, co widać w tabeli,
    # decyduje administrator - przestawiając pola w edytorze albo usuwając te,
    # których nie potrzebuje. Wcześniej odsiewaliśmy pola etykiety i notatki
    # „mądrzej”; skutek był taki, że przestawienie kolejności nie zmieniało
    # tabeli i nie dało się dojść, dlaczego.
    kolumny = opis.pola[:KOLUMNY_SLOWNIKA]

    komorki = {}
    for w in biezace:
        czytelne = {p["klucz"]: p["wartosc"] for p in slowniki.szczegoly(db, ctx, w, z_kluczem=True)}
        komorki[w.id] = czytelne

    wynik = render(
        request, "slowniki.html", user, ctx, db,
        kategorie=KATEGORIE_SLOWNIKA, kategoria=kategoria, schemat=opis,
        kolumny=kolumny, komorki=komorki,
        # Bieżąca kategoria idzie po filtrze; pozostałe służą tylko zakładkom.
        wpisy={k: (biezace if k == kategoria else [w for w in pozycje if w.kategoria == k])
               for k in KATEGORIE_SLOWNIKA},
        braki={w.id: definicje.braki(schematy[w.kategoria], w.atrybuty) for w in pozycje},
        uzycia={w.id: slowniki.uzycie_wpisu(db, ctx, w) for w in biezace},
        filtr=filtr, filtr_pole=filtr_pole,
    )
    db.commit()          # schemat założony z wzorca przy pierwszym wejściu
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
    """Świadoma edycja w karcie słownika - tu pola wymagane obowiązują."""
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
        # Błędy wracają przy polach, których dotyczą: komunikat "coś jest nie
        # tak" nie mówi, które z jedenastu pól należy poprawić.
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


# --- schemat słownika (tylko administrator firmy) ---------------------------

@router.get("/slowniki/{kategoria}/schemat", response_class=HTMLResponse)
def widok_schematu(
    kategoria: str,
    request: Request,
    blad: str = Query("", max_length=500),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Pola słownika. Schemat rządzi tym, co widzą wszyscy w firmie."""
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
        # Słownik pojęć dla edytora w przeglądarce - te same typy, formaty
        # i role, które sprawdza serwer. Jedno źródło, dwa miejsca użycia.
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
    """Podmiana całego schematu. Pola z wartościami nie dają się usunąć."""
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

    # Pole z wartościami się nie usuwa: kasowanie danych i kasowanie pola to
    # dwie osobne decyzje. Wgrany schemat nie może być drogą na skróty do tej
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
    """Kasuje wartości jednego pola - krok, który dopiero umożliwia jego usunięcie."""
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


# --- pola właściwe dla rodzaju sprzętu --------------------------------------

@router.get("/rodzaje/{klucz}/pola", response_class=HTMLResponse)
def widok_pol_rodzaju(
    klucz: str,
    request: Request,
    blad: str = Query("", max_length=500),
    user: PortalUser = Depends(require_user),
    ctx: TenantContext = Depends(resolve_tenant),
    db: Session = Depends(get_db),
) -> Response:
    """Zestaw pól jednego rodzaju sprzętu - ten sam edytor co przy słownikach."""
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
    """Ta sama zasada co przy słownikach: pola z wartościami się nie usuwa."""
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


# --- własne konto -----------------------------------------------------------

@router.get("/konto", response_class=HTMLResponse)
def widok_konta(
    request: Request,
    zmienione: str = Query("", max_length=8),
    blad: str = Query("", max_length=200),
    user: PortalUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Własne konto - każdy zalogowany, także superadmin i audytor.

    Kontekst firmy jest tu opcjonalny: konto globalne żadnej firmy nie ma,
    a hasło zmienić musi. Dlatego widok nie zależy od resolve_tenant.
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
    """Zmiana własnego hasła - po podaniu dotychczasowego.

    Stare hasło jest wymagane nawet przy zalogowanej sesji: bez tego
    pozostawiona bez opieki przeglądarka wystarcza, żeby przejąć konto
    na stale. Żaden administrator nie może tego kroku ominąć dla siebie.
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
        return odmow("Nowe hasło musi się różnić od dotychczasowego.")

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

    Tokenu nie da się tu wypisać - w bazie są wyłącznie jego skróty, a wartość
    jawna pokazujemy raz, przy wydaniu. Zamiast tego jest miejsce na wklejenie
    i odsyłacz do strony tokenów.
    """
    adres_serwera = download.adres_publiczny(request)
    aplikacja = mobilna.opis()
    # Adres w kodzie QR niesie podpisany klucz wystawiony osobie, która ten kod
    # ogląda: telefon nie ma sesji portalu, a przekierowanie na logowanie i tak
    # nie wróciłoby pod adres pliku.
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

    Dwie drogi, bo są dwa urządzenia: komputer, na którym ktoś jest zalogowany
    w portalu, i telefon, który właśnie zeskanował kod. Klucz jest podpisany,
    ważny pół godziny i przypisany do konta - więc nie jest to publiczny adres
    pliku, tylko krótkie przeniesienie uprawnienia na drugi ekran.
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
    # Wartość jawna pokazujemy jeden raz - w bazie jest tylko skrót.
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
    # Audyt ma jedno miejsce: panel administratora głównego. Ten adres zostaje
    # dla starych zakładek i od razu ustawia filtr na bieżącą firmę. Dziennik
    # mówi, kto, kiedy i skąd zmienił co w firmie - łącznie z adresami IP -
    # więc pozostałe konta dostają 403, jak w całym /admin.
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
    """Okno szczegółów CVE: opis, ocena, waga dystrybucji, słabość (CWE).

    Dane są globalne (katalogi CVE, nie maszyny firm), więc wystarczy
    zalogowanie. Z nagłówkiem X-Fragment zwracamy sama treść okna - wstawia
    ją skrypt karty maszyny; bez niego pełną stronę (działa bez JavaScriptu).
    """
    from ..services import cve as uslugi_cve

    dane = uslugi_cve.szczegoly_cve(db, numer, zrodlo or None)
    if dane is None:
        raise HTTPException(status_code=404, detail="nieznany numer CVE")
    if request.headers.get("X-Fragment"):
        return templates.TemplateResponse(request, "_cve_szczegoly.html", {"p": dane})
    return render(request, "cve_szczegoly.html", user, None, db, p=dane)
