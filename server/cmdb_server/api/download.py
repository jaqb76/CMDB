"""Wydawanie instalatorów agenta po HTTPS.

Żeby postawić agenta na nowej maszynie, nie powinno być potrzebne klonowanie
repozytorium - często prywatnego, a poświadczeń do niego nie chcemy rozdawać
po serwerowni. Serwer wydaje więc sam to, co jest do instalacji potrzebne.

Podział na to, co publiczne, a co za tokenem:

- skrypt startowy jest publiczny; nie ma w nim nic tajnego, a wymaganie tokenu
  do jego pobrania oznaczałoby podawanie go dwa razy w jednym poleceniu,
- właściwe pliki agenta wymagają tokenu firmowego, tego samego, którym maszyna
  się rejestruje. Kto go nie ma, nie zainstaluje agenta - i nie zobaczy, jakie
  wersje są w tej instalacji używane.
"""
from __future__ import annotations

import logging
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse, PlainTextResponse
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from sqlalchemy import select

from ..models import AgentRelease, EnrollmentToken, Tenant
from ..services import architektura, pakiet, upgrades
from ..services.auth import require_enrollment_token_do_pobrania

log = logging.getLogger(__name__)
router = APIRouter(prefix="/download", tags=["download"])

KATALOG_BOOTSTRAP = Path(__file__).resolve().parent.parent / "bootstrap"
ZNACZNIK_ADRESU = "@@ADRES_SERWERA@@"


def adres_publiczny(request: Request) -> str:
    """Adres, pod którym klienci widzą ten serwer."""
    ustawiony = get_settings().public_url.strip().rstrip("/")
    if ustawiony:
        return ustawiony
    return str(request.base_url).rstrip("/")


def _skrypt(nazwa: str) -> str:
    """Treść skryptu startowego.

    W obrazie produkcyjnym skrypty leżą obok kodu serwera. W repozytorium
    część z nich żyje w katalogu agenta - stamtąd je bierzemy, żeby nie
    trzymać dwóch kopii tego samego pliku.
    """
    kandydaci = [
        KATALOG_BOOTSTRAP / nazwa,
        Path(__file__).resolve().parents[3] / "agent" / "packaging" / nazwa,
    ]
    zrodlo = get_settings().agent_source_dir
    if zrodlo:
        kandydaci.insert(1, Path(zrodlo) / "packaging" / nazwa)

    for sciezka in kandydaci:
        try:
            return sciezka.read_text(encoding="utf-8")
        except OSError:
            continue
    log.error("brak skryptu startowego %s (szukano w: %s)", nazwa, kandydaci)
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=f"skrypt {nazwa} jest niedostępny na tym serwerze",
    )


@router.get("/install.sh", response_class=PlainTextResponse)
def skrypt_instalacyjny(request: Request) -> PlainTextResponse:
    """Skrypt startowy dla Linuksa, z wpisanym adresem tego serwera."""
    return PlainTextResponse(
        content=_skrypt("install.sh").replace(ZNACZNIK_ADRESU, adres_publiczny(request)),
        media_type="text/x-shellscript; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/install.ps1", response_class=PlainTextResponse)
def skrypt_instalacyjny_windows(request: Request) -> PlainTextResponse:
    """Skrypt startowy dla Windows, z wpisanym adresem tego serwera.

    Windows nie miał odpowiednika install.sh: pod /download/agent-windows.exe
    leży SAM AGENT, bo to jego podmienia samoaktualizacja. Uruchomiony wprost
    wypisywał tylko składnie i nie instalował niczego.
    """
    return PlainTextResponse(
        content=_skrypt("install.ps1").replace(ZNACZNIK_ADRESU, adres_publiczny(request)),
        media_type="text/plain; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/uninstall-agent.ps1", response_class=PlainTextResponse)
def deinstalator_windows() -> PlainTextResponse:
    """Skrypt odinstalowania dla Windows.

    Wydawany tak samo jak instalator: kto zainstalował agenta jednym
    poleceniem, musi umieć go usunąć tak samo - bez szukania po repozytorium.
    """
    return PlainTextResponse(_skrypt("uninstall-agent.ps1"))


@router.get("/uninstall-agent.sh", response_class=PlainTextResponse)
def deinstalator_linux() -> PlainTextResponse:
    """Skrypt odinstalowania dla Linuksa."""
    return PlainTextResponse(_skrypt("uninstall-agent.sh"))


@router.get("/install-agent.ps1", response_class=PlainTextResponse)
def wlasciwy_instalator_windows() -> PlainTextResponse:
    """Właściwy instalator dla Windows, pobierany przez skrypt startowy."""
    return PlainTextResponse(
        content=_skrypt("install-agent.ps1"),
        media_type="text/plain; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/agent-linux.tar.gz")
def paczka_linux(
    db: Session = Depends(get_db),
    auth: tuple[EnrollmentToken, Tenant] = Depends(require_enrollment_token_do_pobrania),
) -> FileResponse:
    """Źródła agenta dla Linuksa.

    Źródła, a nie plik wykonywalny: PyInstaller nie kompiluje na inna
    architekturę, więc jeden build nie obsłużyłby zarazem serwerów x86
    i Raspberry Pi. Agent stoi na samej bibliotece standardowej, więc
    działa wszędzie tam, gdzie jest Python.
    """
    _, tenant = auth
    # Wersja obowiązująca te firmę - tak samo jak przy pliku dla Windows.
    wydanie = upgrades.wersja_dla_firmy(db, tenant.id, "linux", pakiet.ARCH_ZRODLA)
    if wydanie is None:
        # Nikt nie ustawił jeszcze polityki. Instalacje nowej maszyny lepiej
        # przeprowadzić na najnowszej dostępnej wersji, niż odmówić - o tym,
        # do czego maszyna się PO instalacji aktualizuje, decyduje już
        # ustawienie firmy albo wersja aktywna.
        wydanie = db.execute(
            select(AgentRelease)
            .where(AgentRelease.os_family == "linux",
                   AgentRelease.arch == pakiet.ARCH_ZRODLA)
            .order_by(AgentRelease.created_at.desc())
        ).scalars().first()
    if wydanie is None:
        log.error("brak paczki źródeł agenta w magazynie wydań")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="paczka agenta dla Linuksa nie została przygotowana na tym serwerze",
        )

    sciezka = upgrades.sciezka_pliku(wydanie)
    if not sciezka.is_file():
        log.error("brak pliku paczki %s w magazynie (%s)", wydanie.version, sciezka)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="plik paczki jest niedostępny na serwerze",
        )

    log.info("firma %s pobiera źródła agenta %s", tenant.slug, wydanie.version)
    return FileResponse(
        path=sciezka,
        media_type="application/gzip",
        filename=wydanie.filename,
        headers={
            "X-CMDB-SHA256": wydanie.sha256,
            "X-CMDB-Version": wydanie.version,
            "Cache-Control": "no-store",
        },
    )


@router.get("/agent-windows-tray.exe")
def ikona_windows(
    db: Session = Depends(get_db),
    auth: tuple[EnrollmentToken, Tenant] = Depends(require_enrollment_token_do_pobrania),
) -> FileResponse:
    """Wariant z ikoną w zasobniku - dodatek do agenta, nie zamiennik.

    Instalator kopiuje go, jeśli leży obok agenta. Przy instalacji z serwera
    agent jest pobierany do katalogu tymczasowego, więc bez tego endpointu
    ikona nie miałaby skąd się tam wziąć i nigdy nie była instalowana.

    Osobny endpoint, a nie drugi plik przy tym samym wydaniu, bo magazyn
    trzyma jeden plik na wpis - ikona jest więc zapisana jako wpis o własnej
    "architekturze" i nigdy nie trafia do samoaktualizacji.
    """
    _, tenant = auth
    wydanie = upgrades.wersja_ikony(db, tenant.id)
    if wydanie is None:
        # Brak ikony nie jest błędem instalacji - agent działa bez niej.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="dla tej firmy nie wgrano wariantu z ikoną w zasobniku",
        )

    sciezka = upgrades.sciezka_pliku(wydanie)
    if not sciezka.is_file():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="plik jest niedostępny na serwerze",
        )

    log.info("firma %s pobiera ikonę agenta %s", tenant.slug, wydanie.version)
    return FileResponse(
        path=sciezka,
        media_type="application/octet-stream",
        filename=wydanie.filename,
        headers={
            "X-CMDB-SHA256": wydanie.sha256,
            "X-CMDB-Version": wydanie.version,
            "Cache-Control": "no-store",
        },
    )


@router.get("/agent-windows.exe")
def instalator_windows(
    db: Session = Depends(get_db),
    auth: tuple[EnrollmentToken, Tenant] = Depends(require_enrollment_token_do_pobrania),
) -> FileResponse:
    """Plik agenta dla Windows w wersji obowiązującej te firmę.

    Nie ma tu parametru wskazującego wydanie - serwer wydaje dokładnie to,
    co sam uznaje za wersje docelowa dla tej firmy. Nie da się więc tym
    endpointem wyciągnąć dowolnego pliku z magazynu.
    """
    _, tenant = auth
    wydanie = upgrades.wersja_dla_firmy(db, tenant.id, "windows")
    if wydanie is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="dla tej firmy nie ustawiono wersji agenta dla Windows",
        )

    sciezka = upgrades.sciezka_pliku(wydanie)
    if not sciezka.is_file():
        log.error("brak pliku wersji %s w magazynie (%s)", wydanie.version, sciezka)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="plik wersji jest niedostępny na serwerze",
        )

    log.info("firma %s pobiera agenta dla Windows %s", tenant.slug, wydanie.version)
    return FileResponse(
        path=sciezka,
        media_type="application/octet-stream",
        filename=wydanie.filename,
        headers={
            "X-CMDB-SHA256": wydanie.sha256,
            "X-CMDB-Version": wydanie.version,
            "Cache-Control": "no-store",
        },
    )
