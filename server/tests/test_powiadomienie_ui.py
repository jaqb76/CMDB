"""Powiadomienie o wysylce na tablicy helpdesku, w prawdziwym Chromium.

Serwer oddaje tablice, zanim mail wyjdzie. Reszta dzieje sie w skrypcie strony,
wiec test na samym HTML nie powiedzialby, czy technik zobaczy wynik.
Bez playwright test jest pomijany; w CI ma osobny krok.
"""
from __future__ import annotations

import smtplib

from cmdb_server.models import WPIS_DO_KLIENTA
from cmdb_server.services import helpdesk_wysylka

from .test_helpdesk_ui import (  # noqa: F401 - smtp to fixture
    HASLO, AtrapaSMTP, _csrf, _firma, _skrzynka, _technik, _zgloszenie, smtp,
)
from .test_tenant_isolation import _login
from .test_wiedza_edytor_ui import ADRES, przegladarka  # noqa: F401 - fixture


def _odpowiedz_w_toku(client, tenant_a, monkeypatch):
    """Zapisuje odpowiedz, ale wysylke odklada. Zwraca (zgloszenie, adres, wyslij)."""
    odlozone = []
    prawdziwa = helpdesk_wysylka.wyslij_w_tle
    monkeypatch.setattr(helpdesk_wysylka, "wyslij_w_tle",
                        lambda *a, **k: odlozone.append((a, k)))
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)
    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    odp = client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_DO_KLIENTA, "tresc": "Sprawdzam.",
    }, follow_redirects=False)
    (a, k), = odlozone
    return zgloszenie_id, odp.headers["location"], lambda: prawdziwa(*a, **k)


def test_powiadomienie_czeka_na_wynik_i_znika(client, tenant_a, smtp, monkeypatch, przegladarka):  # noqa: F811
    s = przegladarka
    zgloszenie_id, cel, wyslij = _odpowiedz_w_toku(client, tenant_a, monkeypatch)

    s.goto(ADRES + cel)
    toast = s.locator("[data-toast]")
    assert "wysyłam mail" in toast.inner_text()
    karta = f'[data-hd-zgloszenie="{zgloszenie_id}"]'
    assert s.locator(f'[data-hd-status="nowe"] {karta}').count() == 1

    wyslij()
    s.wait_for_selector('[data-toast="wyslane"]')
    assert "mail wysłany do jan@bongo.pl" in toast.inner_text()
    # Karta przechodzi do swojej kolumny bez przeladowania strony.
    s.wait_for_selector(f'[data-hd-status="oczekuje"] {karta}')
    assert s.url == ADRES + "/helpdesk"
    toast.wait_for(state="detached", timeout=10000)
    assert s.bledy == []


def test_blad_wysylki_zostaje_do_zamkniecia(client, tenant_a, monkeypatch, przegladarka):  # noqa: F811
    s = przegladarka
    monkeypatch.setattr(helpdesk_wysylka, "_polaczenie",
                        lambda konfiguracja: AtrapaSMTP(blad=smtplib.SMTPException("odmowa")))
    _, cel, wyslij = _odpowiedz_w_toku(client, tenant_a, monkeypatch)

    s.goto(ADRES + cel)
    wyslij()
    s.wait_for_selector('[data-toast="blad"]')
    s.wait_for_timeout(7500)
    toast = s.locator("[data-toast]")
    assert "NIE wyszedł" in toast.inner_text() and "odmowa" in toast.inner_text()
    s.click("[data-toast-zamknij]")
    assert toast.count() == 0
    assert s.bledy == []
