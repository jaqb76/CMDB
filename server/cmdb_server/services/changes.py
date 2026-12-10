"""Wykrywanie zmian między kolejnymi raportami maszyny.

To jest właściwy powód, dla którego stawia się CMDB: nie "co jest na
maszynie", tylko "co się na niej zmieniło i kiedy". Sam spis sprzętu daje
każdy skrypt inwentaryzacyjny.

Porównujemy wyłącznie rzeczy, których zmiana coś znaczy. Lista procesów
i zalogowanych sesji jest z definicji zmienna przy każdym odczycie i
zasypałaby historie szumem - te sekcje są pomijane tak samo, jak przy
deduplikacji raportów.
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Callable, Iterable

from sqlalchemy import String, cast, func, select
from sqlalchemy.orm import Session

log = logging.getLogger(__name__)

# Ile zmian jednego rodzaju zapisujemy przy jednym raporcie. Pierwsza
# instalacja agenta na maszynie z setkami programów nie ma sensu rozpisywać
# na setki wpisów - liczy się, że maszyna pojawiła się w systemie.
LIMIT_NA_SEKCJE = 60


def _pobierz(payload: dict, sciezka: str) -> Any:
    """Wartość spod ścieżki 'a.b.c', albo None."""
    biezacy: Any = payload
    for czesc in sciezka.split("."):
        if not isinstance(biezacy, dict):
            return None
        biezacy = biezacy.get(czesc)
    return biezacy


def _tekst(wartosc: Any) -> str | None:
    if wartosc is None:
        return None
    return str(wartosc)[:400]


# --- opis tego, co porównujemy ---------------------------------------------
#
# Każda pozycja to lista obiektów rozpoznawanych po kluczu. Zmiana pola
# z "sledzone" liczy się jako modyfikacja; pojawienie się i zniknięcie
# obiektu - jako dodanie i usunięcie.

LISTY: list[dict] = [
    {
        "path": "software.packages",
        "category": "software",
        "klucz": lambda p: (p.get("name") or "").lower(),
        "etykieta": lambda p: f"{p.get('name')} {p.get('version') or ''}".strip(),
        "sledzone": ["version"],
    },
    {
        "path": "software.services",
        "category": "software",
        "klucz": lambda p: (p.get("name") or "").lower(),
        "etykieta": lambda p: p.get("display_name") or p.get("name") or "",
        "sledzone": ["start_mode", "account"],
    },
    {
        "path": "software.updates",
        "category": "software",
        "klucz": lambda p: (p.get("id") or "").upper(),
        "etykieta": lambda p: p.get("id") or "",
        "sledzone": [],
    },
    {
        "path": "users.local_accounts",
        "category": "users",
        "klucz": lambda p: (p.get("name") or "").lower(),
        "etykieta": lambda p: p.get("name") or "",
        "sledzone": ["enabled", "locked"],
    },
    {
        "path": "users.administrators",
        "category": "users",
        "klucz": lambda p: (p.get("name") or "").lower(),
        "etykieta": lambda p: p.get("name") or "",
        "sledzone": [],
    },
    {
        "path": "hardware.memory.modules",
        "category": "hardware",
        "klucz": lambda p: (p.get("slot") or p.get("serial_number") or "").lower(),
        "etykieta": lambda p: f"{p.get('slot') or '?'} — {_gb(p.get('capacity_bytes'))}",
        "sledzone": ["capacity_bytes", "speed_mhz"],
    },
    {
        "path": "hardware.storage.physical_disks",
        "category": "hardware",
        "klucz": lambda p: (p.get("serial_number") or p.get("model") or "").lower(),
        "etykieta": lambda p: f"{p.get('model') or '?'} — {_gb(p.get('size_bytes'))}",
        "sledzone": ["size_bytes", "status"],
    },
    {
        "path": "network.interfaces",
        "category": "network",
        "klucz": lambda p: (p.get("mac_address") or p.get("name") or "").lower(),
        "etykieta": lambda p: p.get("name") or p.get("mac_address") or "",
        "sledzone": ["ip_addresses", "dhcp_enabled"],
    },
]

# Pojedyncze wartości, których zmiana jest istotna sama w sobie.
SKALARY: list[tuple[str, str, str]] = [
    ("os.name", "os", "system operacyjny"),
    ("os.version", "os", "wersja systemu"),
    ("os.build", "os", "numer kompilacji systemu"),
    ("hardware.cpu.model", "hardware", "procesor"),
    ("hardware.cpu.logical_cores", "hardware", "liczba rdzeni logicznych"),
    ("hardware.memory.total_bytes", "hardware", "pamięć RAM"),
    ("hardware.system.manufacturer", "hardware", "producent"),
    ("hardware.system.model", "hardware", "model"),
    ("hardware.system.serial_number", "hardware", "numer seryjny"),
    ("hardware.firmware.version", "hardware", "wersja BIOS/UEFI"),
    ("agent.version", "os", "wersja agenta"),
]


def _gb(bajty: Any) -> str:
    try:
        return f"{int(bajty) / 1024 ** 3:.0f} GB"
    except (TypeError, ValueError):
        return "?"


def _wartosc_pola(obiekt: dict, pole: str) -> str | None:
    wartosc = obiekt.get(pole)
    if isinstance(wartosc, list):
        return ", ".join(str(x) for x in wartosc) or None
    if pole.endswith("_bytes"):
        return _gb(wartosc)
    return _tekst(wartosc)


def _porownaj_liste(stary: dict, nowy: dict, opis: dict) -> Iterable[dict]:
    poprzednie = _pobierz(stary, opis["path"]) or []
    biezace = _pobierz(nowy, opis["path"]) or []
    if not isinstance(poprzednie, list) or not isinstance(biezace, list):
        return

    klucz: Callable = opis["klucz"]
    etykieta: Callable = opis["etykieta"]

    mapa_stara = {klucz(p): p for p in poprzednie if isinstance(p, dict) and klucz(p)}
    mapa_nowa = {klucz(p): p for p in biezace if isinstance(p, dict) and klucz(p)}

    for k in mapa_nowa.keys() - mapa_stara.keys():
        yield {
            "category": opis["category"],
            "action": "dodano",
            "path": opis["path"],
            "label": etykieta(mapa_nowa[k])[:400],
            "old_value": None,
            "new_value": None,
        }

    for k in mapa_stara.keys() - mapa_nowa.keys():
        yield {
            "category": opis["category"],
            "action": "usunieto",
            "path": opis["path"],
            "label": etykieta(mapa_stara[k])[:400],
            "old_value": None,
            "new_value": None,
        }

    for k in mapa_stara.keys() & mapa_nowa.keys():
        for pole in opis["sledzone"]:
            stara = _wartosc_pola(mapa_stara[k], pole)
            nowa = _wartosc_pola(mapa_nowa[k], pole)
            if stara != nowa:
                yield {
                    "category": opis["category"],
                    "action": "zmieniono",
                    "path": f"{opis['path']}.{pole}",
                    "label": f"{etykieta(mapa_nowa[k])}: {pole}"[:400],
                    "old_value": stara,
                    "new_value": nowa,
                }


def _porownaj_skalary(stary: dict, nowy: dict) -> Iterable[dict]:
    for sciezka, kategoria, etykieta in SKALARY:
        stara = _pobierz(stary, sciezka)
        nowa = _pobierz(nowy, sciezka)
        if sciezka.endswith("_bytes"):
            stara_tekst, nowa_tekst = _gb(stara), _gb(nowa)
        else:
            stara_tekst, nowa_tekst = _tekst(stara), _tekst(nowa)
        if stara_tekst == nowa_tekst:
            continue
        # Pojawienie się wartości tam, gdzie jej nie było, to nie jest zmiana
        # wartości - to uzupełnienie danych przez nowszą wersję agenta.
        akcja = "zmieniono" if stara_tekst and nowa_tekst else "dodano" if nowa_tekst else "usunieto"
        yield {
            "category": kategoria,
            "action": akcja,
            "path": sciezka,
            "label": etykieta,
            "old_value": stara_tekst,
            "new_value": nowa_tekst,
        }


def wykryj_zmiany(poprzedni: dict | None, biezacy: dict) -> list[dict]:
    """Zwraca listę zmian między dwoma raportami.

    Brak poprzedniego raportu (pierwszy raport maszyny) daje pustą listę -
    rozpisywanie kilkuset zainstalowanych programów na osobne wpisy
    "dodano" nie niesie informacji; liczy się, że maszyna pojawiła się
    w systemie, a to widać po first_seen.
    """
    if not poprzedni:
        return []

    zmiany: list[dict] = []
    for opis in LISTY:
        z_sekcji = list(_porownaj_liste(poprzedni, biezacy, opis))
        if len(z_sekcji) > LIMIT_NA_SEKCJE:
            log.info(
                "sekcja %s zmieniła się w %d miejscach - zapisuje %d",
                opis["path"], len(z_sekcji), LIMIT_NA_SEKCJE,
            )
            z_sekcji = z_sekcji[:LIMIT_NA_SEKCJE]
        zmiany.extend(z_sekcji)

    zmiany.extend(_porownaj_skalary(poprzedni, biezacy))
    return zmiany


# --- historia zmian widziana jako raporty -----------------------------------
#
# Jeden raport agenta potrafi wywołać kilkanaście zmian naraz: podniesiona
# wersja agenta, dwa nowe interfejsy wirtualne, kilka usług. Wypisane osobno
# wyglądają jak kilkanaście zdarzeń, choć zdarzenie było jedno - i zasypują
# listę tak, że zmiana, na której komuś zależy, ginie między szumem.
#
# Grupujemy po snapshot_id: wszystkie zmiany z jednego raportu mają ten sam.
# Starsze wpisy mogą go nie mieć (zapis sprzed wprowadzenia kolumny), więc
# dla nich kluczem zastępczym jest maszyna i chwila raportu.

# Ile raportów pokazujemy na jednej stronie. Limit jest na RAPORTACH, a nie
# na zmianach: przycięcie po zmianach urwałoby ostatni raport w połowie
# i pokazało przy nim liczbę mniejsza, niż było naprawdę.
LIMIT_RAPORTOW = 200


def _klucz_raportu(model):
    """Wyrażenie SQL identyfikujące raport, z którego pochodzi zmiana."""
    return func.coalesce(
        model.snapshot_id,
        model.asset_id + ":" + cast(model.occurred_at, String),
    )


def klucze_raportow(
    db: Session,
    tenant_id: str,
    od: datetime | None = None,
    kategoria: str = "",
    asset_id: str = "",
    limit: int = LIMIT_RAPORTOW,
) -> list[str]:
    """Klucze najnowszych raportów, które w ogóle coś zmieniły.

    Bez ``od`` sięga wstecz bez ograniczenia - karta maszyny nie ma filtra
    czasu, a historia jednej maszyny i tak mieści się w limicie raportów.
    """
    from ..models import AssetChange

    klucz = _klucz_raportu(AssetChange)
    stmt = (
        select(klucz.label("klucz"), func.max(AssetChange.occurred_at).label("kiedy"))
        .where(AssetChange.tenant_id == tenant_id)
        .group_by(klucz)
        .order_by(func.max(AssetChange.occurred_at).desc())
        .limit(limit)
    )
    if od is not None:
        stmt = stmt.where(AssetChange.occurred_at >= od)
    if kategoria:
        stmt = stmt.where(AssetChange.category == kategoria)
    if asset_id:
        stmt = stmt.where(AssetChange.asset_id == asset_id)
    return [wiersz.klucz for wiersz in db.execute(stmt)]


def zmiany_raportow(
    db: Session,
    tenant_id: str,
    klucze: list[str],
    kategoria: str = "",
    asset_id: str = "",
) -> list[tuple]:
    """Wszystkie zmiany należące do wskazanych raportów, wraz z maszyną."""
    from ..models import Asset, AssetChange

    if not klucze:
        return []
    klucz = _klucz_raportu(AssetChange)
    stmt = (
        select(AssetChange, Asset)
        .join(Asset, Asset.id == AssetChange.asset_id)
        .where(AssetChange.tenant_id == tenant_id, klucz.in_(klucze))
        .order_by(AssetChange.occurred_at.desc(), AssetChange.category, AssetChange.label)
    )
    if kategoria:
        stmt = stmt.where(AssetChange.category == kategoria)
    if asset_id:
        stmt = stmt.where(AssetChange.asset_id == asset_id)
    return list(db.execute(stmt).all())


def pogrupuj(wiersze: Iterable[tuple]) -> list[dict]:
    """Zmiany jako lista raportów: [(AssetChange, Asset), ...] -> grupy.

    Kolejność grup bierze się z kolejności wierszy (najnowsze pierwsze).
    Klucza szukamy w słowniku, a nie porównaniem z poprzednim wierszem:
    dwie maszyny mogą zaraportować w tej samej sekundzie i ich zmiany
    przeplotłyby się ze sobą.
    """
    grupy: dict[str, dict] = {}
    for zmiana, maszyna in wiersze:
        klucz = zmiana.snapshot_id or f"{zmiana.asset_id}:{zmiana.occurred_at}"
        grupa = grupy.get(klucz)
        if grupa is None:
            grupa = {
                "klucz": klucz,
                "kiedy": zmiana.occurred_at,
                "maszyna": maszyna,
                "zmiany": [],
                "licznik": {},
            }
            grupy[klucz] = grupa
        grupa["zmiany"].append(zmiana)
        licznik = grupa["licznik"].setdefault(
            zmiana.category, {"dodano": 0, "usunieto": 0, "zmieniono": 0}
        )
        if zmiana.action in licznik:
            licznik[zmiana.action] += 1

    wynik = list(grupy.values())
    for grupa in wynik:
        grupa["liczba"] = len(grupa["zmiany"])
        # Kategorie od najliczniejszej: pierwsze słowo w podsumowaniu ma mówić,
        # czego ten raport dotyczył przede wszystkim.
        grupa["podsumowanie"] = sorted(
            (
                {"kategoria": kategoria, **liczby, "razem": sum(liczby.values())}
                for kategoria, liczby in grupa["licznik"].items()
            ),
            key=lambda pozycja: (-pozycja["razem"], pozycja["kategoria"]),
        )
    return wynik


def odmiana_zmian(ile: int) -> str:
    """1 zmiana / 2 zmiany / 5 zmian - liczebnik po polsku.

    Napis "1 zmian" w podsumowaniu wygląda jak usterka, a pojawiałby się
    przy każdym raporcie z pojedynczą zmianą, czyli najczęściej.
    """
    if ile == 1:
        return "1 zmiana"
    reszta_setkowa = ile % 100
    if 12 <= reszta_setkowa <= 14:
        return f"{ile} zmian"
    return f"{ile} zmiany" if ile % 10 in (2, 3, 4) else f"{ile} zmian"
