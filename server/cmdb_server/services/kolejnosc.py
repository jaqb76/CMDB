"""Kolejnosc alfabetyczna nazw pokazywanych ludziom.

Sortowania nie zostawiamy bazie: obraz postgres:alpine porownuje napisy bajt
po bajcie, wiec "eKlepsydra" ladowala za "Zielen", a nazwy na polskie litery
na samym koncu. Wynik zalezalby od obrazu bazy, a nie od nas.
"""
from __future__ import annotations

from collections.abc import Iterable

from ..models import Tenant

# Litera z ogonkiem stoi zaraz po swojej podstawowej: l < ł < m, z < ź < ż.
_POLSKIE = str.maketrans({
    litera: podstawa + znacznik
    for litera, podstawa, znacznik in (
        ("ą", "a", "\U0010fffe"), ("ć", "c", "\U0010fffe"), ("ę", "e", "\U0010fffe"),
        ("ł", "l", "\U0010fffe"), ("ń", "n", "\U0010fffe"), ("ó", "o", "\U0010fffe"),
        ("ś", "s", "\U0010fffe"), ("ź", "z", "\U0010fffe"), ("ż", "z", "\U0010ffff"),
    )
})


def klucz_nazwy(nazwa: str | None) -> str:
    """Klucz sortowania bez rozrozniania wielkosci liter."""
    return (nazwa or "").casefold().translate(_POLSKIE)


def firmy_alfabetycznie(firmy: Iterable[Tenant]) -> list[Tenant]:
    return sorted(firmy, key=lambda firma: klucz_nazwy(firma.name))
