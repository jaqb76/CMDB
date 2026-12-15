"""Edytor bazy wiedzy w prawdziwym Chromium: tabele, pliki, podglad.

Wymaga playwright z przegladarka (pip install playwright; playwright install
chromium). Bez niego testy sa pomijane - CI ich nie uruchamia.

Przegladarka laduje strony spod http://cmdb.test, a kazde jej zapytanie
trafia do aplikacji testowej (TestClient) - z ta sama sesja, wiec dziala
podglad renderowany przez serwer i zapis formularza z plikami.
"""
from __future__ import annotations

import re

import pytest
from sqlalchemy import select

from cmdb_server.db import SessionLocal
from cmdb_server.models import WiedzaArtykul, WiedzaZalacznik

from .test_wiedza import _dodaj_plik, formularz, zaloguj

sync_playwright = pytest.importorskip("playwright.sync_api").sync_playwright

ADRES = "http://cmdb.test"


BLEDY_HTTP: list[str] = []
# Ciala wyslanych formularzy. Playwright nie przekazuje bajtow plikow
# z formularza multipart (czesc jest, ale pusta) - zapis pliku po stronie
# serwera sprawdza test_wiedza.py, tutaj sprawdzamy, co wysyla przegladarka.
WYSLANE: list[bytes] = []


def _przekaz(client):
    def obsluz(route):
        zadanie = route.request
        naglowki = {k: v for k, v in zadanie.headers.items() if k.lower() in ("content-type", "accept")}
        if zadanie.method == "POST":
            WYSLANE.append(zadanie.post_data_buffer or b"")
        # Zapytania po przekierowaniu z podstawionej odpowiedzi Playwright juz
        # nie przechwytuje - przy nawigacji przekierowanie wykonuje TestClient.
        odp = client.request(zadanie.method, zadanie.url[len(ADRES):], content=zadanie.post_data_buffer,
                             headers=naglowki, follow_redirects=zadanie.is_navigation_request())
        if odp.status_code >= 400:
            BLEDY_HTTP.append(f"{zadanie.method} {zadanie.url} -> {odp.status_code} {odp.text[:300]}")
        wynik = {k: v for k, v in odp.headers.items() if k.lower() not in ("content-length", "content-encoding")}
        if "location" in wynik:
            wynik["location"] = re.sub(r"^https?://testserver", ADRES, wynik["location"])
        route.fulfill(status=odp.status_code, body=odp.content, headers=wynik)
    return obsluz


@pytest.fixture
def przegladarka(client):
    with sync_playwright() as p:
        b = p.chromium.launch()
        kontekst = b.new_context(viewport={"width": 1600, "height": 1000})
        kontekst.route(f"{ADRES}/**", _przekaz(client))
        strona = kontekst.new_page()
        strona.bledy = []
        strona.on("pageerror", lambda e: strona.bledy.append(str(e)))
        strona.on("dialog", lambda d: d.accept())
        BLEDY_HTTP.clear()
        WYSLANE.clear()
        yield strona
        b.close()
        print("\n".join(BLEDY_HTTP))


def _pusty_edytor(s, adres):
    s.goto(ADRES + adres)
    s.wait_for_selector(".kb-wizualny")
    s.evaluate("document.querySelector('.kb-wizualny').innerHTML = '<p><br></p>'")
    s.locator(".kb-wizualny").click()


def _markdown(s):
    return s.evaluate("KbWklej.doMarkdown(document.querySelector('.kb-wizualny'))")


def _siatka(s):
    return s.evaluate("""Array.from(document.querySelectorAll('.kb-wizualny table tr'))
        .map(tr => Array.from(tr.children).map(c => c.nodeName + ':' + c.textContent))""")


def test_tabela_wiersze_kolumny(client, tenant_a, make_user, przegladarka):
    s = przegladarka
    zaloguj(client, tenant_a, make_user)
    _pusty_edytor(s, "/wiedza/nowy")
    tab = s.locator("[data-kb-tabela-narzedzia]")
    assert tab.is_hidden()
    s.click('button[data-wiz="tabela"]')
    tab.wait_for(state="visible")

    s.locator(".kb-wizualny table tbody td").first.click()
    s.keyboard.type("A1")
    s.click('[data-kb-tab="kolumna-prawo"]')
    s.keyboard.type("B1")
    g = _siatka(s)
    assert [len(w) for w in g] == [4, 4, 4], g
    assert g[0][1] == "TH:Kolumna" and g[1][0] == "TD:A1" and g[1][1] == "TD:B1", g

    s.click('[data-kb-tab="wiersz-pod"]')
    s.keyboard.type("C")
    g = _siatka(s)
    assert len(g) == 4 and g[2][1] == "TD:C", g

    s.click('[data-kb-tab="wiersz-nad"]')
    g = _siatka(s)
    assert len(g) == 5 and g[2] == ["TD:"] * 4 and g[3][1] == "TD:C", g

    s.click('[data-kb-tab="usun-wiersz"]')
    s.click('[data-kb-tab="kolumna-lewo"]')
    assert [len(w) for w in _siatka(s)] == [5] * 4

    s.click('[data-kb-tab="usun-kolumne"]')
    g = _siatka(s)
    assert [len(w) for w in g] == [4] * 4 and g[1][:2] == ["TD:A1", "TD:B1"], g

    # naglowek: wiersz "nad" laduje pod naglowkiem, usuniecie odmowione
    s.locator(".kb-wizualny table th").first.click()
    s.click('[data-kb-tab="wiersz-nad"]')
    g = _siatka(s)
    assert len(g) == 5 and g[0][0].startswith("TH:") and g[1] == ["TD:"] * 4, g
    s.locator(".kb-wizualny table th").first.click()
    s.click('[data-kb-tab="usun-wiersz"]')
    assert len(_siatka(s)) == 5
    assert "nagłówek" in s.locator("[data-kb-komunikat]").inner_text()

    wynik = _markdown(s)
    assert "| A1 | B1 |" in wynik and wynik.count("\n|") >= 5, wynik

    s.click('[data-kb-tryb="md"]')
    assert tab.is_hidden()
    assert "| A1 | B1 |" in s.locator("#kb-tresc").input_value()
    assert not s.bledy, s.bledy


def test_szeroka_tabela_w_artykule(client, tenant_a, make_user, przegladarka):
    """Tabela zajmuje cala kolumne, tekst zostaje w 80 znakach."""
    s = przegladarka
    csrf = zaloguj(client, tenant_a, make_user)
    kolumny = " | ".join(f"Kolumna numer {i}" for i in range(9))
    tresc = ("Akapit " * 60 + "\n\n| " + kolumny + " |\n|" + " --- |" * 9 + "\n| "
             + " | ".join("x" * 12 for _ in range(9)) + " |\n")
    r = client.post("/wiedza/nowy", data=formularz(csrf, tresc=tresc), follow_redirects=False)
    assert r.status_code == 303, r.text[:500]
    s.set_viewport_size({"width": 1720, "height": 1000})
    s.goto(ADRES + r.headers["location"])
    w = s.evaluate("""(() => { const t = document.querySelector('.kb-tresc table'), p = document.querySelector('.kb-tresc > p');
        return {tabela: t.getBoundingClientRect().width, akapit: p.getBoundingClientRect().width,
                th: t.querySelector('th').getBoundingClientRect().height}; })()""")
    assert w["tabela"] > w["akapit"] + 100, w
    assert w["th"] < 90, w


def test_podglad_w_edytorze_wizualnym(client, tenant_a, make_user, przegladarka):
    s = przegladarka
    zaloguj(client, tenant_a, make_user)
    _pusty_edytor(s, "/wiedza/nowy")
    przycisk = s.locator("[data-kb-podglad-przycisk]")
    assert przycisk.is_visible()
    s.keyboard.type("Tekst do podglądu")
    przycisk.click()
    podglad = s.locator("[data-kb-podglad]")
    podglad.wait_for(state="visible")
    assert "Tekst do podglądu" in podglad.inner_text()
    assert s.locator(".kb-wizualny").is_hidden()
    assert s.locator('button[data-wiz="bold"]').is_disabled()
    assert przycisk.inner_text() == "Wróć do edycji"
    przycisk.click()
    assert podglad.is_hidden() and s.locator(".kb-wizualny").is_visible()
    assert not s.locator('button[data-wiz="bold"]').is_disabled()

    # w trybie Markdown tez
    s.click('[data-kb-tryb="md"]')
    assert przycisk.is_visible()
    przycisk.click()
    podglad.wait_for(state="visible")
    assert "Tekst do podglądu" in podglad.inner_text() and s.locator("#kb-tresc").is_hidden()
    assert not s.bledy, s.bledy


def test_plik_z_edytora_zapisuje_sie_jako_zalacznik_z_odnosnikiem(
        client, tenant_a, make_user, przegladarka, tmp_path):
    s = przegladarka
    csrf = zaloguj(client, tenant_a, make_user)
    r = client.post("/wiedza/nowy", data=formularz(csrf, tresc="Początek"), follow_redirects=False)
    artykul_id = r.headers["location"].split("/wiedza/a/")[1].split("?")[0]
    plik = tmp_path / "plan sieci.pdf"
    plik.write_bytes(b"%PDF-1.4 plan")

    _pusty_edytor(s, f"/wiedza/a/{artykul_id}/edycja")
    s.keyboard.type("Plan: ")
    with s.expect_file_chooser() as wybor:
        s.click('button[data-wiz="plik"]')
    wybor.value.set_files(str(plik))
    s.wait_for_selector('.kb-wizualny a[href="kb-obraz:0"]')
    assert "[plan sieci.pdf](kb-obraz:0)" in _markdown(s)
    # przelaczenie na Markdown pokazuje odnosnik
    s.click('[data-kb-tryb="md"]')
    assert "[plan sieci.pdf](kb-obraz:0)" in s.locator("#kb-tresc").input_value()
    s.click('[data-kb-tryb="wiz"]')
    s.wait_for_selector('.kb-wizualny a[href="kb-obraz:0"]')

    s.click(".kb-narzedzia [data-kb-zapisz]")
    okno = s.locator("[data-kb-okno-zapisu]")
    okno.wait_for(state="visible")
    s.locator("#kb-opis-zmiany").fill("dodany plan")
    with s.expect_navigation():
        s.click("[data-kb-zapisz-potwierdz]")
    formularz_ = WYSLANE[-1]
    assert b"dodany plan" in formularz_
    assert b"Plan: [plan sieci.pdf](kb-obraz:0)" in formularz_
    assert b'name="obrazy"; filename="plan sieci.pdf"' in formularz_

    # Usuniecie z edycji: pytanie, bo tresc odwoluje sie do pliku.
    assert _dodaj_plik(client, csrf, artykul_id, "plan sieci.pdf", b"%PDF-1.4 plan",
                       "application/pdf").status_code == 303
    with SessionLocal() as db:
        zal = db.execute(select(WiedzaZalacznik)).scalar_one()
    s.goto(f"{ADRES}/wiedza/a/{artykul_id}")
    assert s.locator(f'.kb-tresc a[href="/wiedza/zalacznik/{zal.id}"]').count() == 1
    assert s.locator('#zalaczniki input[type="file"]').count() == 0
    assert s.locator(f'#zalaczniki a[href="/wiedza/zalacznik/{zal.id}"]').count() == 1

    dialogi = []
    s.on("dialog", lambda d: dialogi.append(d.message))
    s.goto(f"{ADRES}/wiedza/a/{artykul_id}/edycja")
    # "wstaw link" istniejacego zalacznika
    s.locator(".kb-wizualny").click()
    s.keyboard.press("End")
    s.click("[data-kb-wstaw-zalacznik]:not([data-obraz])")
    assert _markdown(s).count(f"(/wiedza/zalacznik/{zal.id})") == 2
    s.check(f'input[name="usun_zalacznik"][value="{zal.id}"]')
    s.click(".kb-zapis [data-kb-zapisz]")
    with s.expect_navigation():
        s.locator("#kb-opis-zmiany").press("Enter")
    assert dialogi and "plan sieci.pdf" in dialogi[0]
    with SessionLocal() as db:
        assert db.execute(select(WiedzaZalacznik)).first() is None
    assert not s.bledy, s.bledy


def test_pelny_ekran(client, tenant_a, make_user, przegladarka):
    s = przegladarka
    zaloguj(client, tenant_a, make_user)
    _pusty_edytor(s, "/wiedza/nowy")
    obszar = s.locator("[data-kb-obszar]")
    zapisz = s.locator(".kb-narzedzia [data-kb-zapisz]")
    assert zapisz.is_visible()
    s.click("[data-kb-pelny-ekran]")
    wymiary = s.evaluate("""(() => { const o = document.querySelector('[data-kb-obszar]').getBoundingClientRect(),
        e = document.querySelector('.kb-wizualny').getBoundingClientRect();
        return {szer: o.width, wys: o.height, edytor: e.height, okno: innerHeight}; })()""")
    assert wymiary["szer"] == 1600 and wymiary["wys"] == wymiary["okno"], wymiary
    assert wymiary["edytor"] > wymiary["okno"] - 200, wymiary
    assert zapisz.is_visible()
    # pisanie dalej trafia do edytora
    s.keyboard.type("W pełnym ekranie")
    assert "W pełnym ekranie" in _markdown(s)

    # Esc w oknie odnosnika zamyka tylko to okno
    s.click('button[data-wiz="link"]')
    s.locator("[data-kb-adres-linku]").press("Escape")
    assert "kb-pelny-ekran" in obszar.get_attribute("class")

    # podglad i Markdown tez dzialaja na pelnym ekranie
    s.click("[data-kb-podglad-przycisk]")
    s.locator("[data-kb-podglad]").wait_for(state="visible")
    assert s.locator("[data-kb-pelny-ekran]").is_enabled() and zapisz.is_enabled()
    s.click("[data-kb-podglad-przycisk]")

    # okno zapisu na pelnym ekranie: Esc zamyka tylko okno
    s.locator("#kb-tytul").evaluate("e => e.value = 'Tytuł'")
    s.locator("#kb-streszczenie").evaluate("e => e.value = 'Streszczenie'")
    s.select_option("#kb-kategoria", index=1)
    zapisz.click()
    okno = s.locator("[data-kb-okno-zapisu]")
    okno.wait_for(state="visible")
    s.keyboard.press("Escape")
    okno.wait_for(state="hidden")
    assert "kb-pelny-ekran" in obszar.get_attribute("class")

    s.keyboard.press("Escape")
    assert "kb-pelny-ekran" not in (obszar.get_attribute("class") or "")
    assert zapisz.is_visible()
    assert not s.bledy, s.bledy
