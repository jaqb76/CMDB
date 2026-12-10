"""Wykrywanie zasobów, które wyglądają na tę samą maszynę.

Najczęstsza przyczyna to klonowanie maszyn wirtualnych: kopia dziedziczy
UUID z SMBIOS, więc zgłasza się pod tym samym identyfikatorem. Agent odrzuca
znane wartości śmieciowe wpisywane seryjnie przez producentów, ale kopii
zrobionej z działającego systemu nie da się odróżnić po samym UUID.

Sygnałem są więc cechy, które w normalnej sytuacji są niepowtarzalne:
numer seryjny obudowy i adresy sprzętowe kart sieciowych. Nie kasujemy
niczego automatycznie - to raport dla człowieka, a rozwiązaniem jest
wycofanie jednego z zasobów.
"""
from __future__ import annotations

from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import LIFECYCLE_AKTYWNY, Asset


def znajdz_duplikaty(db: Session, tenant_id: str) -> list[dict]:
    """Grupy zasobów tej samej firmy o wspólnej cesze niepowtarzalnej."""
    maszyny = db.execute(
        select(Asset).where(
            Asset.tenant_id == tenant_id, Asset.lifecycle == LIFECYCLE_AKTYWNY
        )
    ).scalars().all()

    wedlug_cechy: dict[tuple[str, str], list[Asset]] = defaultdict(list)
    for maszyna in maszyny:
        numer = (maszyna.serial_number or "").strip()
        if numer:
            wedlug_cechy[("numer seryjny", numer)].append(maszyna)
        for mak in set((maszyna.facts or {}).get("mac_addresses") or []):
            if mak:
                wedlug_cechy[("adres MAC", str(mak).upper())].append(maszyna)

    grupy: list[dict] = []
    juz_zgloszone: set[frozenset] = set()
    for (rodzaj, wartosc), zasoby in wedlug_cechy.items():
        if len(zasoby) < 2:
            continue
        # Ta sama para maszyn może mieć wspólny i numer seryjny, i adres MAC -
        # zgłaszamy ją raz, z pierwszą znalezioną przyczyną.
        klucz = frozenset(z.id for z in zasoby)
        if klucz in juz_zgloszone:
            continue
        juz_zgloszone.add(klucz)
        grupy.append(
            {
                "rodzaj": rodzaj,
                "wartosc": wartosc,
                "maszyny": sorted(zasoby, key=lambda z: z.hostname),
            }
        )

    grupy.sort(key=lambda g: (g["rodzaj"], g["wartosc"]))
    return grupy
