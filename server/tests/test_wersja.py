"""Wersja portalu w stopce.

Pytanie "na czym pracujemy" pada przy każdym zgłoszeniu błędu, a strona przed
wdrożeniem i po nim wygląda tak samo. Ważniejsze od samego pokazania numeru
jest to, ŻEBY NIE ZMYŚLAĆ: fałszywy numer kazałby uznać poprawkę za wdrożona.
"""
from __future__ import annotations

from cmdb_server import wersja

from .test_tenant_isolation import _login

HASLO = "bardzo-dlugie-haslo"


def _zalogowany(client, tenant, make_user, email="admin@firma-a.pl"):
    make_user(tenant["id"], email, HASLO)
    _login(client, email, HASLO)


def test_stopka_pokazuje_wersje(client, tenant_a, make_user):
    _zalogowany(client, tenant_a, make_user)
    strona = client.get("/").text
    assert "wersja " + wersja.opis() in strona


def test_wersja_ze_srodowiska_ma_pierwszenstwo(monkeypatch):
    """Obraz produkcyjny nie ma katalogu .git - numer wpisuje się przy
    budowaniu i to on opisuje działający obraz."""
    wersja.opis.cache_clear()
    monkeypatch.setenv("CMDB_WERSJA", "2026.09.01-abc1234")
    try:
        assert wersja.opis() == "2026.09.01-abc1234"
    finally:
        wersja.opis.cache_clear()


def test_pusta_zmienna_nie_daje_pustej_stopki(monkeypatch):
    """Zmienna ustawiona na pusto to brak informacji, a nie wersja o pustej
    nazwie - stopka ma wtedy sięgnąć po następne źródło."""
    wersja.opis.cache_clear()
    monkeypatch.setenv("CMDB_WERSJA", "   ")
    try:
        assert wersja.opis().strip()
    finally:
        wersja.opis.cache_clear()


def test_nieznana_zamiast_zgadywania(monkeypatch):
    """Gdy nie ma ani zmiennej, ani repozytorium, mówimy o tym wprost.

    Wersja pakietu nie jest tu ratunkiem: "0.1.0" nie zmieniło się od początku
    projektu, więc wyglądałoby jak numer wydania, nie mówiąc o niczym."""
    wersja.opis.cache_clear()
    monkeypatch.delenv("CMDB_WERSJA", raising=False)
    monkeypatch.setattr(wersja, "_z_repozytorium", lambda: None)
    try:
        assert wersja.opis() == wersja.NIEZNANA
    finally:
        wersja.opis.cache_clear()


def test_health_podaje_wersje(client):
    """Czy wdrożenie doszło, musi dać się sprawdzić bez logowania do panelu
    i bez dostępu do serwera - inaczej jedynym dowodem jest 'chyba widać'."""
    dane = client.get("/api/v1/health").json()
    assert dane["wersja"] == wersja.opis()
