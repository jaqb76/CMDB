"""Ustawienia obowiązujące dla danej firmy.

Firmy różnią się charakterem: flota laptopów handlowców bywa offline
tygodniami, a serwerownia odzywa się co godzinę i tydzień ciszy oznacza
awarie. Jedna wartość dla wszystkich albo zalewa fałszywymi alarmami,
albo przemilcza prawdziwe.

Puste ustawienie firmy znaczy "jak w konfiguracji serwera" - nie kopiujemy
wartości domyślnej do każdej firmy, bo zmiana globalna przestałaby wtedy
cokolwiek zmieniać.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from ..config import get_settings
from ..models import Tenant, utcnow


def interwal_raportowania(firma: Tenant | None) -> int:
    domyslny = get_settings().report_interval_seconds
    if firma is None or not firma.report_interval_seconds:
        return domyslny
    return firma.report_interval_seconds


def prog_bez_kontaktu(firma: Tenant | None) -> int:
    domyslny = get_settings().stale_after_hours
    if firma is None or not firma.stale_after_hours:
        return domyslny
    return firma.stale_after_hours


def retencja_raportow(firma: Tenant | None) -> int:
    domyslna = get_settings().snapshot_retention
    if firma is None or firma.snapshot_retention is None:
        return domyslna
    return firma.snapshot_retention


def granica_aktywnosci(firma: Tenant | None) -> datetime:
    """Moment, przed którym brak kontaktu oznacza agenta nieaktywnego."""
    return utcnow() - timedelta(hours=prog_bez_kontaktu(firma))
