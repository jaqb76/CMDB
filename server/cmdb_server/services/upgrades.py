"""Ustalanie wersji agenta oczekiwanej na danej maszynie.

Zasada działania całego mechanizmu: komunikacja jest jednostronna. Serwer
nigdy nie łączy się z agentem ani niczego mu nie wysyła. Agent przy swoim
cyklicznym przebiegu sam pyta, jaka wersja jest oczekiwana, i sam pobiera
plik po HTTPS - tym samym połączeniem, którym raportuje.
"""
from __future__ import annotations

import logging
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (
    AgentRelease,
    AgentUpgradeLog,
    Asset,
    GlobalAgentTarget,
    TenantAgentTarget,
    utcnow,
)
from . import architektura, pakiet, release_trust

log = logging.getLogger(__name__)


def wersja_docelowa(db: Session, asset: Asset) -> AgentRelease | None:
    """Wersja oczekiwana na tej maszynie, albo None.

    Kolejność od najwęższego do najszerszego:
        1. ustawienie na tej maszynie      - wyjątek, np. jedna maszyna próbna
        2. ustawienie dla firmy            - np. wersja próbna w jednej firmie
        3. wersja oficjalna dla systemu    - wszystkie pozostałe firmy

    Dzięki temu da się trzymać wersje próbna w jednej organizacji, podczas
    gdy reszta pracuje na wersji uznanej za oficjalna.

    Niezależnie od źródła wydanie MUSI być zbudowane dla systemu tej maszyny.
    Agent jest osobnym plikiem dla Windows i dla Linuksa - wysłanie nie tego
    co trzeba kończyłoby się plikiem, którego maszyna nie ma jak uruchomić.
    """
    system = (asset.os_family or "").lower()

    if asset.target_release_id:
        wydanie = db.get(AgentRelease, asset.target_release_id)
        if wydanie is None:
            log.warning("maszyna %s wskazuje nieistniejącą wersję agenta", asset.hostname)
        elif _pasuje(wydanie, asset):
            return wydanie
        else:
            log.warning(
                "maszyna %s (%s/%s) ma ustawioną wersję dla %s/%s - pomijam",
                asset.hostname, system or "?", asset.arch or "?",
                wydanie.os_family, wydanie.arch,
            )

    cel = db.execute(
        select(TenantAgentTarget).where(
            TenantAgentTarget.tenant_id == asset.tenant_id,
            TenantAgentTarget.os_family == system,
        )
    ).scalar_one_or_none()
    if cel is not None:
        wydanie = db.get(AgentRelease, cel.release_id)
        if wydanie is not None and _pasuje(wydanie, asset):
            return wydanie

    # Firma bez własnego ustawienia korzysta z wersji uznanej za oficjalna.
    # To ten poziom sprawia, że można trzymać wersje próbna w jednej firmie,
    # nie ruszając pozostałych.
    return wersja_oficjalna(db, asset)


def wersja_oficjalna(db: Session, asset: Asset) -> AgentRelease | None:
    """Wersja oznaczona jako aktywna dla systemu tej maszyny."""
    system = (asset.os_family or "").lower()
    if not system:
        return None
    cel = db.execute(
        select(GlobalAgentTarget).where(GlobalAgentTarget.os_family == system)
    ).scalar_one_or_none()
    if cel is None:
        return None
    wydanie = db.get(AgentRelease, cel.release_id)
    return wydanie if wydanie is not None and _pasuje(wydanie, asset) else None


def wersja_dla_firmy(
    db: Session, tenant_id: str, os_family: str, arch: str = "x86_64"
) -> AgentRelease | None:
    """Wersja obowiązująca w firmie dla danego systemu - bez konkretnej maszyny.

    Używane przy pobieraniu instalatora: maszyny jeszcze nie ma w bazie, więc
    nie da się odpytać o wersje docelowa dla niej. Zostają dwa szersze poziomy:
    ustawienie firmy, a w razie jego braku wersja oficjalna.
    """
    system = (os_family or "").lower()
    if not system:
        return None

    cel = db.execute(
        select(TenantAgentTarget).where(
            TenantAgentTarget.tenant_id == tenant_id,
            TenantAgentTarget.os_family == system,
        )
    ).scalar_one_or_none()
    if cel is not None:
        wydanie = db.get(AgentRelease, cel.release_id)
        if wydanie is not None and _zgodne(wydanie, system, arch):
            return wydanie

    cel = db.execute(
        select(GlobalAgentTarget).where(GlobalAgentTarget.os_family == system)
    ).scalar_one_or_none()
    if cel is None:
        return None
    wydanie = db.get(AgentRelease, cel.release_id)
    return wydanie if wydanie is not None and _zgodne(wydanie, system, arch) else None


def _zgodne(wydanie: AgentRelease, os_family: str, arch: str | None) -> bool:
    """Czy wydanie pasuje do pary system + architektura."""
    system = (os_family or "").lower()
    if not system or (wydanie.os_family or "").lower() != system:
        return False
    if (system == "windows" or getattr(wydanie, "provenance", None) is not None) and not release_trust.distributable(wydanie):
        return False

    # Paczka źródeł nie jest zbudowana pod żadną architekturę - agent stoi na
    # samej bibliotece standardowej, więc ta sama paczka działa na Raspberry Pi
    # i na serwerze x86. Wymaganie zgodności architektury odcinałoby ją od
    # wszystkich maszyn.
    if (wydanie.arch or "") == pakiet.ARCH_ZRODLA:
        return True

    # Wariant z ikoną w zasobniku nie jest architektura procesora, więc nie
    # przechodzi przez normalizacje. Pasuje wyłącznie wtedy, gdy pytamy o niego
    # wprost - maszyna zgłasza się jako x86_64 i nigdy go nie dostanie jako
    # aktualizacji agenta.
    if (wydanie.arch or "") == architektura.ARCH_TRAY:
        return arch == architektura.ARCH_TRAY

    znormalizowana = architektura.normalizuj(arch)
    if not znormalizowana:
        return False
    return (wydanie.arch or "") == znormalizowana


def czy_zrodla(wydanie: AgentRelease | None) -> bool:
    """Czy wydanie jest paczka źródeł, a nie plikiem wykonywalnym.

    Agent musi to wiedzieć, zanim cokolwiek pobierze: instalacja ze źródeł
    to podmiana katalogu, a instalacja pliku - podmiana jednego pliku.
    Pomylenie tych dwóch rzeczy kończy się maszyna z agentem nie do
    uruchomienia.
    """
    return wydanie is not None and (wydanie.arch or "") == pakiet.ARCH_ZRODLA


def _pasuje(wydanie: AgentRelease, asset: Asset) -> bool:
    """Ostatnia bariera przed wysłaniem pliku, którego maszyna nie uruchomi.

    Sprawdzamy system ORAZ architekturę. Sama rodzina systemu nie wystarcza:
    ELF dla x86-64 i dla ARM64 to oba "linux", a Raspberry Pi nie uruchomi
    pliku zbudowanego na serwerze x86.

    Maszyna, która nie zgłosiła systemu albo architektury, nie dostaje nic -
    starszy agent lepiej niech zostanie na swojej wersji, niż ma pobrać plik,
    którego nie da się wykonać.
    """
    return _zgodne(wydanie, asset.os_family or "", asset.arch)


def czy_wymaga_aktualizacji(asset: Asset, wydanie: AgentRelease | None) -> bool:
    """Porównujemy dokładną wersję, a nie kolejność.

    Celowo: pozwala to także cofnąć flotę do wersji wcześniejszej, gdy nowa
    okaże się wadliwa. Numer wersji agenta nie jest tu porównywany
    semantycznie, bo wystarczy odpowiedź na pytanie "czy to ta, która ma być".
    """
    if wydanie is None:
        return False
    return (asset.agent_version or "") != wydanie.version


# Stany opisujące nieudana probe. "zlecona" i "pobrana" opisują przebieg
# w toku, więc ich nie ruszamy.
NIEPOWODZENIA = {"odrzucona", "blad"}


def wyczysc_nieaktualne_niepowodzenie(asset: Asset, wydanie: AgentRelease | None) -> bool:
    """Kasuje ślad po próbie, która dotyczyła innej wersji niż obecna.

    Znacznik przy maszynie ma odpowiadać na pytanie "czy z tą maszyną jest
    teraz coś nie tak". Gdy agent doszedł do wersji docelowej, odpowiedź brzmi
    "nie" - niezależnie od tego, ile prób się wcześniej nie udało. Historia
    zostaje w AgentUpgradeLog, bo tam opisuje zdarzenia, a nie stan.
    """
    if asset.upgrade_status not in NIEPOWODZENIA:
        return False
    if wydanie is not None and (asset.agent_version or "") != wydanie.version:
        # Nie ma czego proponować z innego powodu niż zgodność wersji
        # (np. wydanie wycofane) - niepowodzenie nadal może być aktualne.
        return False
    asset.upgrade_status = None
    asset.upgrade_detail = None
    asset.upgrade_updated_at = utcnow()
    return True


def sciezka_pliku(wydanie: AgentRelease) -> Path:
    return Path(get_settings().release_dir) / wydanie.storage_name


def zapisz_wynik(
    db: Session,
    asset: Asset,
    wydanie: AgentRelease | None,
    status: str,
    detail: str | None = None,
) -> None:
    """Odnotowuje przebieg aktualizacji przy maszynie i w dzienniku."""
    asset.upgrade_status = status
    asset.upgrade_detail = (detail or "")[:1000] or None
    asset.upgrade_updated_at = utcnow()

    db.add(
        AgentUpgradeLog(
            tenant_id=asset.tenant_id,
            asset_id=asset.id,
            release_id=wydanie.id if wydanie else None,
            from_version=asset.agent_version,
            to_version=wydanie.version if wydanie else None,
            status=status,
            detail=(detail or "")[:1000] or None,
        )
    )


def wersja_ikony(db: Session, tenant_id: str) -> AgentRelease | None:
    """Wariant z ikoną w zasobniku dla tej firmy.

    Ikona NIE podlega polityce wersji i nie da się jej wskazać jako aktywnej:
    tabela wersji oficjalnych ma UNIQUE(os_family), a to miejsce należy do
    agenta - on jest rozsyłany samoaktualizacja, ikona nie. Próba szukania
    ikony przez ten sam mechanizm kończyła się trafieniem na wpis wskazujący
    agenta i odmowa, bo architektura się nie zgadzała.

    Bierzemy więc ikonę w TEJ SAMEJ wersji co agent obowiązujący firmę, żeby
    obie części pochodziły z jednego budowania. Gdy takiej nie ma - najnowsza
    dostępna, bo stara ikona jest użyteczniejsza niż żadna: czyta plik statusu,
    którego format jest stabilny.
    """
    zapytanie = select(AgentRelease).where(
        AgentRelease.os_family == "windows",
        AgentRelease.arch == architektura.ARCH_TRAY,
    )

    agent = wersja_dla_firmy(db, tenant_id, "windows")
    if agent is not None:
        zgodna = db.execute(
            zapytanie.where(AgentRelease.version == agent.version)
        ).scalars().first()
        if zgodna is not None:
            return zgodna
        log.info(
            "brak ikony w wersji %s - wydaje najnowsza dostępna", agent.version
        )

    return db.execute(
        zapytanie.order_by(AgentRelease.created_at.desc())
    ).scalars().first()


# --- zlecanie wersji docelowej ----------------------------------------------
#
# Te dwie funkcje używa i panel administracyjny, i panel firmy. Nie chodzi
# o oszczędność linijek: reguła "ustawienie firmowe kasuje ustawienia
# poszczególnych maszyn" jest nieoczywista i w dwóch kopiach rozjechałaby się
# przy pierwszej poprawce - a rozjazd znaczy maszyny, które zostają na wersji,
# której nikt już nie chce.

SYSTEMY_AGENTA = ("windows", "linux")


class BladCelu(ValueError):
    """Zlecenie, którego nie da się wykonać. Treść idzie do użytkownika."""


def wydanie_do_rozeslania(db: Session, release_id: str) -> AgentRelease | None:
    """Wydanie wskazane w formularzu, po sprawdzeniu, czy wolno je rozsyłać.

    Pusty identyfikator znaczy "bez własnego ustawienia" i jest poprawna
    odpowiedzią - tak się zdejmuje przypięcie do wersji.
    """
    if not (release_id or "").strip():
        return None
    wydanie = db.get(AgentRelease, release_id.strip())
    if wydanie is None:
        raise BladCelu("nie znaleziono wskazanej wersji")
    problem = release_trust.admission_problem(wydanie)
    if problem:
        raise BladCelu(f"Nie można rozesłać wydania: {problem}")
    return wydanie


def ustaw_cel_firmy(
    db: Session, tenant_id: str, system: str, wydanie: AgentRelease | None, kto: str
) -> str:
    """Cel dla wszystkich maszyn firmy działających na wskazanym systemie."""
    system = (system or "").strip().lower()
    if system not in SYSTEMY_AGENTA:
        raise BladCelu("nieznany system operacyjny")
    if wydanie is not None and wydanie.os_family != system:
        raise BladCelu(
            f"wersja {wydanie.version} jest dla {wydanie.os_family}, a cel dotyczy {system}"
        )

    cel = db.execute(
        select(TenantAgentTarget).where(
            TenantAgentTarget.tenant_id == tenant_id,
            TenantAgentTarget.os_family == system,
        )
    ).scalar_one_or_none()

    if wydanie is None:
        # Brak własnego ustawienia znaczy "korzystaj z wersji oficjalnej".
        if cel is not None:
            db.delete(cel)
    elif cel is None:
        db.add(TenantAgentTarget(
            tenant_id=tenant_id, os_family=system, release_id=wydanie.id, updated_by=kto
        ))
    else:
        cel.release_id = wydanie.id
        cel.updated_at = utcnow()
        cel.updated_by = kto

    # Ustawienia poszczególnych maszyn tego systemu kasujemy, żeby nie
    # przesłaniały decyzji podjętej dla całej firmy.
    maszyny = db.execute(
        select(Asset).where(Asset.tenant_id == tenant_id, Asset.os_family == system)
    ).scalars().all()
    for maszyna in maszyny:
        maszyna.target_release_id = None
        maszyna.upgrade_status = "zlecona" if wydanie else None
        maszyna.upgrade_detail = None
        maszyna.upgrade_updated_at = utcnow()
    return f"wszystkie maszyny {system} ({len(maszyny)})"


def ustaw_cel_maszyn(
    db: Session, tenant_id: str, wybrane: list[str], wydanie: AgentRelease | None
) -> str:
    """Cel dla wskazanych maszyn jednej firmy."""
    from ..models import ZRODLO_AGENT

    wybrane = [identyfikator for identyfikator in wybrane if identyfikator]
    if not wybrane:
        raise BladCelu("nie wskazano żadnej maszyny")

    maszyny = db.execute(
        select(Asset).where(Asset.tenant_id == tenant_id, Asset.id.in_(wybrane))
    ).scalars().all()
    # Maszyna spoza firmy nie jest tu błędem walidacji, tylko probe sięgnięcia
    # po cudzy sprzęt - i tak ma zostać nazwana.
    if len(maszyny) != len(set(wybrane)):
        raise BladCelu("maszyna spoza tej firmy")

    reczne = [m.hostname for m in maszyny if m.zrodlo != ZRODLO_AGENT]
    if reczne:
        raise BladCelu(
            "wpis ręczny nie ma agenta, więc nie da się mu zlecić wersji: "
            + ", ".join(reczne[:5])
        )

    if wydanie is not None:
        niezgodne = [m.hostname for m in maszyny if (m.os_family or "") != wydanie.os_family]
        if niezgodne:
            raise BladCelu(
                f"wersja jest dla {wydanie.os_family}, a wskazano maszyny "
                f"innego systemu: {', '.join(niezgodne[:5])}"
            )

    for maszyna in maszyny:
        maszyna.target_release_id = wydanie.id if wydanie else None
        maszyna.upgrade_status = "zlecona" if wydanie else None
        maszyna.upgrade_detail = None
        maszyna.upgrade_updated_at = utcnow()
    return f"{len(maszyny)} maszyn"
