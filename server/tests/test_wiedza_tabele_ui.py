"""Tabele w bazie wiedzy - w prawdziwym Chromium.

Wymaga playwright z przegladarka (pip install playwright; playwright install
chromium). Bez niego testy sa pomijane - CI ich nie uruchamia.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

sync_playwright = pytest.importorskip("playwright.sync_api").sync_playwright

from .test_wiedza import zaloguj

STATIC = Path(__file__).resolve().parents[1] / "cmdb_server" / "static"


def _html(client, adres):
    html = client.get(adres).text
    html = re.sub(r'/static/([\w.]+)\?v=[^"]*', lambda m: (STATIC / m.group(1)).as_uri(), html)
    return html.replace('src="/static/', f'src="{STATIC.as_uri()}/').replace('href="/static/', f'href="{STATIC.as_uri()}/')


def test_tabela_wiersze_kolumny(client, tenant_a, make_user, tmp_path):
    zaloguj(client, tenant_a, make_user)
    plik = tmp_path / "edytor.html"
    plik.write_text(_html(client, "/wiedza/nowy"), encoding="utf-8")

    with sync_playwright() as p:
        b = p.chromium.launch()
        s = b.new_page(viewport={"width": 1600, "height": 1000})
        bledy = []
        s.on("pageerror", lambda e: bledy.append(str(e)))
        s.on("dialog", lambda d: d.accept())
        s.goto(plik.as_uri())
        s.wait_for_timeout(300)
        assert not bledy, bledy
        tab = s.locator("[data-kb-tabela-narzedzia]")
        ed = s.locator(".kb-wizualny")
        s.evaluate("document.querySelector('.kb-wizualny').innerHTML = '<p><br></p>'")
        ed.click()
        assert tab.is_hidden()
        s.click('button[data-wiz="tabela"]')
        s.wait_for_timeout(100)
        assert tab.is_visible()

        def md():
            return s.evaluate("KbWklej.doMarkdown(document.querySelector('.kb-wizualny'))")

        def siatka():
            return s.evaluate("""Array.from(document.querySelectorAll('.kb-wizualny table tr'))
                .map(tr => Array.from(tr.children).map(c => c.nodeName + ':' + c.textContent))""")

        # kursor w pierwszej komorce danych, wpis
        s.locator(".kb-wizualny table tbody td").first.click()
        s.keyboard.type("A1")
        s.click('[data-kb-tab="kolumna-prawo"]')
        s.keyboard.type("B1")
        g = siatka()
        assert [len(w) for w in g] == [4, 4, 4], g
        assert g[0][1] == "TH:Kolumna" and g[1][0] == "TD:A1" and g[1][1] == "TD:B1", g

        s.click('[data-kb-tab="wiersz-pod"]')
        s.keyboard.type("C")
        g = siatka()
        assert len(g) == 4 and g[2][1] == "TD:C", g

        s.click('[data-kb-tab="wiersz-nad"]')
        g = siatka()
        assert len(g) == 5 and g[2] == ["TD:"] * 4 and g[3][1] == "TD:C", g

        s.click('[data-kb-tab="usun-wiersz"]')
        s.click('[data-kb-tab="kolumna-lewo"]')
        g = siatka()
        assert [len(w) for w in g] == [5] * 4, g

        s.click('[data-kb-tab="usun-kolumne"]')
        g = siatka()
        assert [len(w) for w in g] == [4] * 4 and g[1][:2] == ["TD:A1", "TD:B1"], g

        # naglowek: wiersz nad laduje pod naglowkiem, usuniecie odmowione
        s.locator(".kb-wizualny table th").first.click()
        s.click('[data-kb-tab="wiersz-nad"]')
        g = siatka()
        assert len(g) == 5 and g[0][0].startswith("TH:") and g[1] == ["TD:"] * 4, g
        s.locator(".kb-wizualny table th").first.click()
        s.click('[data-kb-tab="usun-wiersz"]')
        assert len(siatka()) == 5
        assert "nagłówek" in s.locator("[data-kb-komunikat]").inner_text()

        wynik = md()
        assert "| A1 | B1 |" in wynik and wynik.count("\n|") >= 5, wynik

        # przejscie do Markdown chowa narzedzia tabeli
        s.click('[data-kb-tryb="md"]')
        s.wait_for_timeout(100)
        assert tab.is_hidden()
        assert "| A1 | B1 |" in s.locator("#kb-tresc").input_value()
        s.click('[data-kb-tryb="wiz"]')  # render przez serwer nie dziala z file:// - bez asercji
        b.close()
        assert not bledy, bledy


def test_szeroka_tabela_w_artykule(client, tenant_a, make_user, tmp_path):
    """Tabela zajmuje cala kolumne, tekst zostaje w 80 znakach."""
    csrf = zaloguj(client, tenant_a, make_user)
    from .test_wiedza import formularz
    kolumny = " | ".join(f"Kolumna numer {i}" for i in range(9))
    tresc = "Akapit " * 60 + "\n\n| " + kolumny + " |\n|" + " --- |" * 9 + "\n| " + " | ".join("x" * 12 for _ in range(9)) + " |\n"
    r = client.post("/wiedza/nowy", data=formularz(csrf, tresc=tresc), follow_redirects=False)
    assert r.status_code == 303, r.text[:500]
    plik = tmp_path / "artykul.html"
    plik.write_text(_html(client, r.headers["location"]), encoding="utf-8")
    with sync_playwright() as p:
        b = p.chromium.launch()
        s = b.new_page(viewport={"width": 1720, "height": 1000})
        s.goto(plik.as_uri())
        s.wait_for_timeout(200)
        w = s.evaluate("""(() => { const t = document.querySelector('.kb-tresc table'), p = document.querySelector('.kb-tresc > p');
            return {tabela: t.getBoundingClientRect().width, akapit: p.getBoundingClientRect().width,
                    kolumna: document.querySelector('.kb-tresc').getBoundingClientRect().width,
                    th: t.querySelector('th').getBoundingClientRect().height}; })()""")
        b.close()
    assert w["tabela"] > w["akapit"] + 100, w
    assert w["th"] < 90, w
