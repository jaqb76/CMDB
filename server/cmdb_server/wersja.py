"""Która wersja portalu właśnie chodzi.

Pytanie "na czym pracujemy" pada przy każdym zgłoszeniu błędu, a odpowiedź
"chyba najnowsza" jest bezużyteczna: ta sama strona wygląda tak samo przed
wdrożeniem i po nim. Numer w stopce zamienia to w fakt.

Źródła, w kolejności wiarygodności:

1. ``CMDB_WERSJA`` ze środowiska - wpisywana przy budowaniu obrazu, więc
   opisuje dokładnie ten obraz, który działa,
2. odczyt z repozytorium - tylko w developmencie; obraz produkcyjny nie
   zawiera katalogu ``.git``.

Wersji pakietu tu nie ma świadomie: ``0.1.0`` nie zmieniło się od początku
projektu, więc wyglądałoby jak numer wydania, nie mówiąc o niczym. Napis
"nieznana" od razu widać i wiadomo, co zrobić - zbudować obraz z ``CMDB_WERSJA``.

Nigdy nie zgadujemy. Gdy nie wiadomo, mówimy "nieznana" - fałszywy numer
w stopce jest gorszy od jego braku, bo na jego podstawie ktoś stwierdzi,
że poprawka jest wdrożona.
"""
from __future__ import annotations

import os
import subprocess
from functools import lru_cache
from pathlib import Path

NIEZNANA = "nieznana"


def _ze_srodowiska() -> str | None:
    wartosc = (os.environ.get("CMDB_WERSJA") or "").strip()
    return wartosc or None


def _z_repozytorium() -> str | None:
    korzen = Path(__file__).resolve().parents[2]
    if not (korzen / ".git").exists():
        return None
    # Skrót commita i jego data, a nie "git describe": najbliższym tagiem
    # w tym repozytorium jest wydanie AGENTA, więc opis wyglądałby jak numer
    # wersji agenta doklejony do portalu - i mylił przy każdym zgłoszeniu.
    try:
        wynik = subprocess.run(
            ["git", "log", "-1", "--format=%h (%cs)"],
            cwd=korzen, capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    opis = wynik.stdout.strip()
    if wynik.returncode != 0 or not opis:
        return None
    brudne = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=korzen, capture_output=True, text=True, timeout=5, check=False,
    )
    # Niezacommitowane zmiany znaczą, że to, co chodzi, nie jest już tym
    # commitem - stopka ma o tym mówić, a nie udawać czystego wydania.
    return opis + (" + zmiany lokalne" if brudne.stdout.strip() else "")


@lru_cache(maxsize=1)
def opis() -> str:
    """Napis do stopki. Liczony raz - w czasie życia procesu się nie zmienia."""
    return _ze_srodowiska() or _z_repozytorium() or NIEZNANA
