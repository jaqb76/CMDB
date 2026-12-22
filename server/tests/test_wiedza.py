"""Baza wiedzy: zapis z wersjami, dopasowanie maszyn, uprawnienia, izolacja.

Czesc testow odpowiada wprost kryteriom akceptacji przeniesionym z poprzedniego
systemu (hubzso) - ich nazwy zaczynaja sie od ``test_kryterium_``.
Przyklady nazw hostow i systemow sa wylacznie generyczne (*.example.local).
"""
from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import event, select, text

from cmdb_server.config import get_settings
from cmdb_server.db import SessionLocal, engine
from cmdb_server.models import (
    Asset,
    AssetCurrentReport,
    PortalUser,
    Tenant,
    WiedzaArtykul,
    WiedzaPrzestrzen,
    WiedzaSlownik,
    WiedzaWersja,
    WiedzaZalacznik,
    WpisSlownika,
    utcnow,
)
from cmdb_server.security import issue_csrf_token
from cmdb_server.services import wiedza_dopasowanie as dopasowanie
from cmdb_server.services import wiedza_tresc as tresc

from .test_tenant_isolation import _login

HASLO = "haslo-do-bazy-wiedzy-123"


# --- zaplecze ---------------------------------------------------------------------

@pytest.fixture(autouse=True)
def katalog_wiedzy(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "wiedza_dir", str(tmp_path / "wiedza"))
    return tmp_path / "wiedza"


def zaloguj(client, tenant, make_user, role="admin", email="wiedza@example.local"):
    uid = make_user(tenant["id"], email, HASLO, role)
    assert client.post("/login", data={"email": email, "password": HASLO},
                       follow_redirects=False).status_code == 303
    return issue_csrf_token(uid)


def maszyna(tenant_id, hostname, *, fqdn=None, os_name=None, typ="komputer", tagi=None,
            pakiety=None, lokalizacja=None) -> str:
    with SessionLocal() as db:
        lok_id = None
        if lokalizacja:
            wpis = WpisSlownika(tenant_id=tenant_id, kategoria="lokalizacja",
                                wartosc=lokalizacja, klucz=lokalizacja.lower())
            db.add(wpis)
            db.flush()
            lok_id = wpis.id
        asset = Asset(tenant_id=tenant_id, machine_id=f"m-{hostname}", hostname=hostname,
                      fqdn=fqdn, os_name=os_name, typ=typ, tags=tagi, lokalizacja_id=lok_id)
        db.add(asset)
        db.flush()
        if pakiety is not None:
            db.add(AssetCurrentReport(
                asset_id=asset.id, tenant_id=tenant_id, collected_at=utcnow(), payload_hash="x",
                payload={"software": {"packages": [{"name": p} for p in pakiety]}},
            ))
        db.commit()
        return asset.id


def formularz(csrf, **pola):
    dane = {
        "csrf_token": csrf, "tytul": "Restart usługi system-a",
        "streszczenie": "Co zrobić, gdy system-a przestaje odpowiadać.",
        "tresc": "## Kroki\n\n1. Zaloguj się na {hostname}\n2. Zrestartuj usługę",
        "kategoria": "runbooks", "przeglad_co_mies": "6",
    }
    dane.update(pola)
    return dane


def utworz(client, csrf, **pola) -> str:
    odpowiedz = client.post("/wiedza/nowy", data=formularz(csrf, **pola), follow_redirects=False)
    assert odpowiedz.status_code == 303, odpowiedz.text
    return odpowiedz.headers["location"].split("/wiedza/a/")[1].split("?")[0]


def pola_edycji(client, artykul_id) -> dict:
    """Stan formularza tak, jak go wysyla przegladarka po otwarciu edycji."""
    with SessionLocal() as db:
        a = db.get(WiedzaArtykul, artykul_id)
        tagi = ", ".join(w.wartosc for w in a.slownik if w.rodzaj == "tag")
        systemy = ", ".join(w.wartosc for w in a.slownik if w.rodzaj == "system")
        return {
            "tytul": a.tytul, "streszczenie": a.streszczenie, "tresc": a.tresc,
            "kategoria": a.kategoria, "przestrzen_id": a.przestrzen_id,
            "rodzic_id": a.rodzic_id or "", "tagi": tagi, "systemy": systemy,
            "warunek_pole": [w["pole"] for w in a.dotyczy or []],
            "warunek_wartosc": [w["wartosc"] for w in a.dotyczy or []],
            "notatki_zalacznikow": a.notatki_zalacznikow or "",
            "notatki_diagramu": a.notatki_diagramu or "",
            "wlasciciel": a.wlasciciel or "", "przeglad_co_mies": str(a.przeglad_co_mies),
            "na_dyzur": "1" if a.na_dyzur else "", "wersja": str(a.wersja),
        }


def zapisz(client, csrf, artykul_id, **zmiany):
    dane = {**pola_edycji(client, artykul_id), "csrf_token": csrf, **zmiany}
    return client.post(f"/wiedza/a/{artykul_id}", data=dane, follow_redirects=False)


def wersje(artykul_id) -> list[WiedzaWersja]:
    with SessionLocal() as db:
        return list(db.execute(select(WiedzaWersja).where(WiedzaWersja.artykul_id == artykul_id)
                               .order_by(WiedzaWersja.wersja)).scalars())


# --- kryteria akceptacji ---------------------------------------------------------------

def test_kryterium_utworzony_artykul_ma_wszystkie_pola(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(
        client, csrf, tagi="restart, klaster", systemy="system-a, host01.example.local",
        warunek_pole=["host", "os"], warunek_wartosc=["db0*", "Windows Server 2019"],
        notatki_zalacznikow="schemat w PDF", notatki_diagramu="diagrams/a.drawio",
        przeglad_co_mies="3", na_dyzur="1", kategoria="troubleshooting",
    )
    with SessionLocal() as db:
        a = db.get(WiedzaArtykul, artykul_id)
        assert a.tytul == "Restart usługi system-a"
        assert a.streszczenie.startswith("Co zrobić")
        assert "{hostname}" in a.tresc
        assert a.kategoria == "troubleshooting"
        assert sorted(a.tagi) == ["klaster", "restart"]
        assert sorted(a.systemy) == ["host01.example.local", "system-a"]
        assert [(w["pole"], w["wartosc"]) for w in a.dotyczy] == [
            ("host", "db0*"), ("os", "Windows Server 2019")]
        assert a.notatki_zalacznikow == "schemat w PDF"
        assert a.notatki_diagramu == "diagrams/a.drawio"
        assert a.przeglad_co_mies == 3 and a.przeglad_do is not None
        assert a.na_dyzur is True
        assert a.wlasciciel == "wiedza@example.local"
        # Pierwszy artykul zaklada przestrzen - nie wymaga konfiguracji.
        firma = db.get(Tenant, tenant_a["id"])
        domyslna = db.get(WiedzaPrzestrzen, a.przestrzen_id)
        assert domyslna.nazwa == firma.name
        assert domyslna.skrot == firma.slug.replace("-", "").upper()
    assert [w.operacja for w in wersje(artykul_id)] == ["utworzenie"]


def test_kryterium_edycja_bez_zmian_nie_dodaje_wersji_a_jedno_pole_dodaje_jedna(
        client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf, tagi="restart")

    odpowiedz = zapisz(client, csrf, artykul_id)
    assert odpowiedz.status_code == 303
    assert "Bez+zmian" in odpowiedz.headers["location"] or "Bez%20zmian" in odpowiedz.headers["location"]
    assert len(wersje(artykul_id)) == 1

    assert zapisz(client, csrf, artykul_id, streszczenie="Nowe streszczenie").status_code == 303
    lista = wersje(artykul_id)
    assert len(lista) == 2
    assert lista[-1].zmiany == {"streszczenie": {
        "old": "Co zrobić, gdy system-a przestaje odpowiadać.", "new": "Nowe streszczenie"}}
    assert lista[-1].kto == "wiedza@example.local"

    # Zmiana samych tagow tez jest jedna wersja z jednym polem.
    assert zapisz(client, csrf, artykul_id, tagi="restart, nowy").status_code == 303
    assert list(wersje(artykul_id)[-1].zmiany) == ["tagi"]


def _dodaj_plik(client, csrf, artykul_id, nazwa, dane, typ, **pola):
    """Plik dodany w edytorze: odnosnik w tresci, plik w polu "obrazy"."""
    formularz_ = {**pola_edycji(client, artykul_id), "csrf_token": csrf,
                  "tresc": f"Schemat: [{nazwa}](kb-obraz:0)", **pola}
    return client.post(f"/wiedza/a/{artykul_id}", data=formularz_, follow_redirects=False,
                       files=[("obrazy", (nazwa, dane, typ))])


def test_kryterium_usuniety_zalacznik_znika_z_dysku_i_metadanych(
        client, tenant_a, make_user, katalog_wiedzy):
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf)
    odpowiedz = _dodaj_plik(client, csrf, artykul_id, "schemat.pdf", b"%PDF-1.4 udawany", "application/pdf")
    assert odpowiedz.status_code == 303, odpowiedz.text
    with SessionLocal() as db:
        zal = db.execute(select(WiedzaZalacznik)).scalar_one()
        art = db.get(WiedzaArtykul, artykul_id)
    # W tresci zwykly odnosnik do zalacznika - widac go w Markdown.
    assert art.tresc == f"Schemat: [schemat.pdf](/wiedza/zalacznik/{zal.id})"
    plik = katalog_wiedzy / "zalaczniki" / zal.sciezka
    assert plik.read_bytes() == b"%PDF-1.4 udawany"
    # Nazwa od uzytkownika nie trafia na dysk.
    assert "schemat" not in plik.name

    pobrany = client.get(f"/wiedza/zalacznik/{zal.id}")
    assert pobrany.status_code == 200 and pobrany.content == b"%PDF-1.4 udawany"
    assert pobrany.headers["content-type"] == "application/octet-stream"

    # Usuniecie: zaznaczenie w formularzu edycji, bez innych zmian.
    dane = {**pola_edycji(client, artykul_id), "csrf_token": csrf, "usun_zalacznik": [zal.id]}
    odpowiedz = client.post(f"/wiedza/a/{artykul_id}", data=dane, follow_redirects=False)
    assert odpowiedz.status_code == 303, odpowiedz.text
    assert not plik.exists()
    with SessionLocal() as db:
        assert db.execute(select(WiedzaZalacznik)).first() is None
    ostatnia = wersje(artykul_id)[-1]
    assert ostatnia.zmiany == {"zalaczniki": {"old": ["schemat.pdf"], "new": []}}
    assert "schemat.pdf" in ostatnia.opis_zmiany


def test_dodanie_i_usuniecie_w_jednym_zapisie_to_jedna_wersja(client, tenant_a, make_user, katalog_wiedzy):
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf)
    assert _dodaj_plik(client, csrf, artykul_id, "stary.txt", b"stary", "text/plain").status_code == 303
    with SessionLocal() as db:
        stary = db.execute(select(WiedzaZalacznik)).scalar_one()
    przed = len(wersje(artykul_id))
    odpowiedz = _dodaj_plik(client, csrf, artykul_id, "nowy.txt", b"nowy", "text/plain",
                            usun_zalacznik=[stary.id, "obcy-identyfikator"])
    assert odpowiedz.status_code == 303, odpowiedz.text
    with SessionLocal() as db:
        assert [z.nazwa for z in db.execute(select(WiedzaZalacznik)).scalars()] == ["nowy.txt"]
    historia = wersje(artykul_id)
    assert len(historia) == przed + 1
    assert historia[-1].zmiany["zalaczniki"] == {"old": ["stary.txt"], "new": ["nowy.txt"]}
    assert not (katalog_wiedzy / "zalaczniki" / stary.sciezka).exists()


def test_strona_artykulu_tylko_listuje_zalaczniki(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf)
    assert _dodaj_plik(client, csrf, artykul_id, "schemat.pdf", b"%PDF", "application/pdf").status_code == 303
    with SessionLocal() as db:
        zal = db.execute(select(WiedzaZalacznik)).scalar_one()
    strona = client.get(f"/wiedza/a/{artykul_id}").text
    assert f'href="/wiedza/zalacznik/{zal.id}"' in strona
    assert 'type="file"' not in strona and "/zalaczniki" not in strona
    # Stare adresy dodawania i usuwania nie istnieja.
    assert client.post(f"/wiedza/a/{artykul_id}/zalaczniki", data={"csrf_token": csrf}).status_code in (404, 405)
    assert client.post(f"/wiedza/a/{artykul_id}/zalaczniki/{zal.id}/usun",
                       data={"csrf_token": csrf}).status_code in (404, 405)
    edycja = client.get(f"/wiedza/a/{artykul_id}/edycja").text
    assert f'name="usun_zalacznik" value="{zal.id}"' in edycja
    assert "data-kb-wstaw-zalacznik" in edycja and 'data-wiz="plik"' in edycja


def test_zapis_artykulu_przyjmuje_plik_wiekszy_niz_limit_raportu(client, tenant_a, make_user):
    """Ogolny limit zadania (8 MB) odrzucal zalaczniki ponizej 16 MB."""
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf)
    duzy = b"x" * (10 * 1024 * 1024)
    assert _dodaj_plik(client, csrf, artykul_id, "duzy.bin", duzy, "application/octet-stream").status_code == 303
    with SessionLocal() as db:
        assert db.execute(select(WiedzaZalacznik)).scalar_one().rozmiar == len(duzy)


def test_za_duzy_zalacznik_jest_odrzucany(client, tenant_a, make_user, monkeypatch, katalog_wiedzy):
    monkeypatch.setattr(get_settings(), "wiedza_zalacznik_mb", 1)
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf)
    odpowiedz = _dodaj_plik(client, csrf, artykul_id, "duzy.bin", b"x" * (1024 * 1024 + 1),
                            "application/octet-stream")
    assert odpowiedz.status_code == 400
    assert "przekracza" in odpowiedz.text
    # Z odnosnika do niezapisanego pliku zostaje sam tekst.
    assert "kb-obraz:" not in odpowiedz.text
    with SessionLocal() as db:
        assert db.execute(select(WiedzaZalacznik)).first() is None
    assert len(wersje(artykul_id)) == 1


def test_kryterium_tag_ze_skryptem_wyswietla_sie_jako_tekst(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    zlosliwy = "<script>alert(1)</script>"
    artykul_id = utworz(client, csrf, tagi=zlosliwy[:50], systemy="<img src=x onerror=alert(1)>",
                        tresc=f"Tekst {zlosliwy}\n\n:::uwaga {zlosliwy}\ntresc\n:::\n\n[x](javascript:alert(1))")
    for adres in ("/wiedza/artykuly", f"/wiedza/a/{artykul_id}", f"/wiedza/a/{artykul_id}/edycja",
                  f"/wiedza/a/{artykul_id}/historia", "/wiedza"):
        strona = client.get(adres).text
        assert "<script>alert(1)" not in strona, adres
        assert "<img src=x" not in strona, adres
    strona = client.get(f"/wiedza/a/{artykul_id}").text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in strona
    assert 'href="javascript:' not in strona


def test_kryterium_bez_prawa_zapisu_dostaje_403(client, tenant_a, make_user):
    # Artykul zaklada administrator, a potem loguje sie konto tylko do odczytu.
    csrf_admina = zaloguj(client, tenant_a, make_user, email="admin-wiedzy@example.local")
    artykul_id = utworz(client, csrf_admina)
    with SessionLocal() as db:
        przestrzen_id = db.get(WiedzaArtykul, artykul_id).przestrzen_id
    client.post("/logout")
    csrf = zaloguj(client, tenant_a, make_user, role="viewer", email="czytelnik@example.local")

    assert client.get(f"/wiedza/a/{artykul_id}").status_code == 200
    proby = [
        ("/wiedza/nowy", formularz(csrf)),
        (f"/wiedza/a/{artykul_id}", {**formularz(csrf), "tytul": "zmiana"}),
        (f"/wiedza/a/{artykul_id}/usun", {"csrf_token": csrf}),
        (f"/wiedza/a/{artykul_id}/przywroc", {"csrf_token": csrf}),
        (f"/wiedza/a/{artykul_id}/przejrzany", {"csrf_token": csrf}),
        (f"/wiedza/a/{artykul_id}/historia/1/przywroc", {"csrf_token": csrf}),
        ("/wiedza/przestrzenie", {"csrf_token": csrf, "nazwa": "Sieć"}),
        (f"/wiedza/p/{przestrzen_id}", {"csrf_token": csrf, "nazwa": "Inna"}),
        (f"/wiedza/p/{przestrzen_id}/usun", {"csrf_token": csrf}),
    ]
    for adres, dane in proby:
        assert client.post(adres, data=dane, follow_redirects=False).status_code == 403, adres
    assert client.get("/wiedza/nowy").status_code == 403
    assert client.get(f"/wiedza/a/{artykul_id}/edycja").status_code == 403
    with SessionLocal() as db:
        assert db.get(WiedzaArtykul, artykul_id).tytul == "Restart usługi system-a"
    # Strona nie proponuje zapisu kontu, ktore go nie ma.
    assert f"/wiedza/a/{artykul_id}/edycja" not in client.get(f"/wiedza/a/{artykul_id}").text


def test_zapis_bez_tokenu_csrf_jest_odrzucany(client, tenant_a, make_user):
    zaloguj(client, tenant_a, make_user)
    assert client.post("/wiedza/nowy", data=formularz("zly-token"),
                       follow_redirects=False).status_code == 403


def test_kryterium_linki_dla_listy_nazw_jednym_zapytaniem(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    maszyna(tenant_a["id"], "db01", fqdn="db01.example.local")
    maszyna(tenant_a["id"], "web01", fqdn="web01.example.local")
    utworz(client, csrf, systemy="system-a", warunek_pole=["host"], warunek_wartosc=["db0*"])

    zapytania: list[str] = []

    def licz(conn, cursor, statement, *args):
        zapytania.append(statement)

    event.listen(engine, "before_cursor_execute", licz)
    try:
        with SessionLocal() as db:
            wynik = dopasowanie.nazwy_z_artykulami(
                db, tenant_a["id"], ["DB01.example.local", "web01", "system-a", "brak"])
    finally:
        event.remove(engine, "before_cursor_execute", licz)
    assert wynik == {"db01.example.local", "system-a"}
    assert len(zapytania) == 1

    # Trasa zachowuje nazwy w postaci podanej przez wywolujacego.
    odpowiedz = client.get("/wiedza/linki", params=[("nazwa", "DB01.example.local"),
                                                     ("nazwa", "web01"), ("nazwa", "system-a")])
    assert set(odpowiedz.json()) == {"DB01.example.local", "system-a"}
    assert odpowiedz.json()["system-a"] == "/wiedza/artykuly?system=system-a"
    assert client.post("/wiedza/linki", json={"systems": ["system-a", "x"]}).json() == {
        "system-a": "/wiedza/artykuly?system=system-a"}


# --- dopasowanie maszyn -------------------------------------------------------------------

def test_wystarczy_jeden_pasujacy_warunek(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    t = tenant_a["id"]
    ids = {
        "host": maszyna(t, "db02", fqdn="db02.example.local"),
        "os": maszyna(t, "srv07", os_name="Microsoft Windows Server 2019 Standard"),
        "soft": maszyna(t, "web01", pakiety=["nginx 1.24", "curl"]),
        "lok": maszyna(t, "pc03", lokalizacja="Serwerownia A"),
        "tag": maszyna(t, "pc04", tagi=["Dyzur", "x"]),
        "rodzaj": maszyna(t, "prn01", typ="drukarka"),
        "system": maszyna(t, "HOST01", fqdn="host01.example.local"),
        "zadna": maszyna(t, "inna", os_name="Ubuntu 24.04", pakiety=["apache2"], tagi=["dyzurny"]),
    }
    artykul_id = utworz(
        client, csrf, systemy="Host01.Example.Local",
        warunek_pole=["host", "os", "oprogramowanie", "lokalizacja", "etykieta", "rodzaj", "host"],
        warunek_wartosc=["db0?", "windows server 2019", "NGINX", "serwerownia", "dyzur",
                         "Drukarka / skaner", ""],
    )
    with SessionLocal() as db:
        # Pusty warunek pominiety, etykieta rodzaju zamieniona na klucz.
        assert [w["pole"] for w in db.get(WiedzaArtykul, artykul_id).dotyczy] == [
            "host", "os", "oprogramowanie", "lokalizacja", "etykieta", "rodzaj"]
        trafione = {tr.asset_id: tr.powody for tr in dopasowanie.trafienia(db, t, artykul_id=artykul_id)}
    assert set(trafione) == {v for k, v in ids.items() if k != "zadna"}
    assert trafione[ids["system"]] == [("nazwa", "Host01.Example.Local")]
    assert trafione[ids["rodzaj"]] == [("rodzaj", "drukarka")]

    # Karta maszyny: zakladka "Wiedza" z powodem, lista zasobow z licznikiem.
    karta = client.get(f"/assets/{ids['soft']}").text
    assert 'data-tab="wiedza"' in karta and "Restart usługi system-a" in karta
    assert "oprogramowanie <code>NGINX</code>" in karta
    assert "Restart usługi system-a" not in client.get(f"/assets/{ids['zadna']}").text
    lista = client.get("/assets").text
    assert f'href="/assets/{ids["os"]}#wiedza"' in lista
    assert f'href="/assets/{ids["zadna"]}#wiedza"' not in lista


def test_wzorzec_traktuje_procent_i_podkreslenie_doslownie(tenant_a):
    assert dopasowanie.wzorzec("host", "db_0*") == "db\\_0%"
    assert dopasowanie.wzorzec("os", "100%") == "%100\\%%"
    with pytest.raises(ValueError):
        dopasowanie.normalizuj_warunki([{"pole": "host", "wartosc": "*"}])
    with pytest.raises(ValueError):
        dopasowanie.normalizuj_warunki([{"pole": "nieznane", "wartosc": "x"}])


def test_podglad_dopasowania_w_edytorze(client, tenant_a, make_user):
    zaloguj(client, tenant_a, make_user)
    maszyna(tenant_a["id"], "db01")
    maszyna(tenant_a["id"], "db02")
    maszyna(tenant_a["id"], "web01")
    wynik = client.get("/wiedza/dopasowanie", params=[
        ("pole", "host"), ("wartosc", "db*"), ("systemy", "web01")]).json()
    assert wynik["liczba"] == 3
    assert [m["nazwa"] for m in wynik["maszyny"]] == ["db01", "db02", "web01"]
    assert client.get("/wiedza/dopasowanie", params=[("pole", "host"), ("wartosc", "*")]).status_code == 400


def test_artykul_nie_dopasowuje_maszyn_innej_firmy(client, tenant_a, tenant_b, make_user):
    obca = maszyna(tenant_b["id"], "db01", fqdn="db01.example.local")
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf, systemy="db01", warunek_pole=["host"], warunek_wartosc=["db*"])
    with SessionLocal() as db:
        assert dopasowanie.trafienia(db, tenant_a["id"], artykul_id=artykul_id) == []
        assert dopasowanie.liczniki(db, tenant_b["id"]) == {}
    # Kontekst z cudzej maszyny niczego nie podstawia.
    strona = client.get(f"/wiedza/a/{artykul_id}", params={"maszyna": obca}).text
    assert "kb-pole-wypelnione" not in strona

    client.post("/logout")
    zaloguj(client, tenant_b, make_user, email="obcy@example.local")
    assert client.get(f"/wiedza/a/{artykul_id}").status_code == 404
    assert "Restart usługi" not in client.get("/wiedza/artykuly").text
    assert client.get("/wiedza/linki", params={"nazwa": "db01"}).json() == {}


# --- tresc, historia, kosz ----------------------------------------------------------------

def test_kontekst_maszyny_wypelnia_pola(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    asset_id = maszyna(tenant_a["id"], "host01", fqdn="host01.example.local")
    artykul_id = utworz(client, csrf, systemy="host01")
    bez = client.get(f"/wiedza/a/{artykul_id}").text
    assert ">{hostname}</span>" in bez
    z = client.get(f"/wiedza/a/{artykul_id}", params={"maszyna": asset_id}).text
    assert 'kb-pole-wypelnione' in z and ">host01</span>" in z


def test_renderowanie_paneli_blokow_kodu_i_pol():
    html = str(tresc.renderuj(
        "```\n:::uwaga nie panel\n{hostname}\n```\n\n:::stop Uwaga <b>\nNie restartuj\n:::\n\n"
        "[link](http://{hostname}/)", {"hostname": "db01<x>"}))
    assert 'class="kb-panel kb-panel-stop"' in html
    assert "Uwaga &lt;b&gt;" in html
    # ":::" w bloku kodu zostaje tekstem, a pole w bloku kodu sie wypelnia.
    assert ":::uwaga nie panel" in html and "db01&lt;x&gt;" in html
    # Pole wewnatrz atrybutu nie jest podmieniane na znacznik.
    assert 'href="http://%7Bhostname%7D/"' in html


def test_wyszukiwanie_bez_polskich_znakow_z_fragmentem(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    utworz(client, csrf, tytul="Zakleszczenia w bazie", tresc="Gdy pojawi się zakleszczenie, sprawdź blokady.")
    utworz(client, csrf, tytul="Drukarka", tresc="Wymiana tonera.")
    strona = client.get("/wiedza/artykuly", params={"q": "zakleszczenie blokady"}).text
    assert "Zakleszczenia w bazie" in strona and "Drukarka" not in strona
    assert "<mark>blokady</mark>" in strona
    assert "Zakleszczenia w bazie" in client.get("/wiedza/artykuly", params={"q": "ZAKLESZ"}).text
    assert "Zakleszczenia w bazie" in client.get("/wiedza/artykuly", params={"q": "sprawdz"}).text
    assert "Drukarka" in client.get("/wiedza/artykuly", params={"q": "tonera"}).text


def test_filtry_listy_tag_system_kategoria(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    maszyna(tenant_a["id"], "db01", fqdn="db01.example.local")
    utworz(client, csrf, tytul="Artykul A", tagi="klaster", kategoria="runbooks")
    utworz(client, csrf, tytul="Artykul B", warunek_pole=["host"], warunek_wartosc=["db*"],
           kategoria="architecture")
    assert "Artykul A" in client.get("/wiedza/artykuly?tag=Klaster").text
    assert "Artykul B" not in client.get("/wiedza/artykuly?tag=klaster").text
    # System: artykul, ktorego regula obejmuje maszyne o tej nazwie.
    strona = client.get("/wiedza/artykuly?system=db01.example.local").text
    assert "Artykul B" in strona and "Artykul A" not in strona
    strona = client.get("/wiedza/artykuly?kategoria=architecture").text
    assert "Artykul B" in strona and "Artykul A" not in strona
    assert client.get("/wiedza/podpowiedzi?rodzaj=tag&q=kla").json() == ["klaster"]


def test_historia_tresci_i_przywracanie_wersji(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf, tresc="pierwsza")
    assert zapisz(client, csrf, artykul_id, tresc="druga").status_code == 303
    assert zapisz(client, csrf, artykul_id, tytul="Nowy tytuł").status_code == 303
    lista = wersje(artykul_id)
    assert [w.wersja for w in lista] == [1, 2, 3]
    assert lista[1].tresc_przed == "pierwsza" and lista[2].tresc_przed is None

    strona = client.get(f"/wiedza/a/{artykul_id}/historia?od=1&do=3").text
    assert "- pierwsza" in strona and "+ druga" in strona

    odpowiedz = client.post(f"/wiedza/a/{artykul_id}/historia/1/przywroc",
                            data={"csrf_token": csrf}, follow_redirects=False)
    assert odpowiedz.status_code == 303
    with SessionLocal() as db:
        a = db.get(WiedzaArtykul, artykul_id)
        assert a.tresc == "pierwsza" and a.wersja == 4 and a.tytul == "Nowy tytuł"
    assert wersje(artykul_id)[-1].opis_zmiany == "Przywrócono treść wersji 1"


def test_rownolegla_edycja_nie_nadpisuje_cudzych_zmian(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf)
    stary = pola_edycji(client, artykul_id)
    assert zapisz(client, csrf, artykul_id, tresc="zmiana kolegi").status_code == 303
    odpowiedz = client.post(f"/wiedza/a/{artykul_id}",
                            data={**stary, "csrf_token": csrf, "tresc": "moja zmiana"})
    assert odpowiedz.status_code == 409
    assert "moja zmiana" in odpowiedz.text
    with SessionLocal() as db:
        assert db.get(WiedzaArtykul, artykul_id).tresc == "zmiana kolegi"


def test_kosz_ukrywa_artykul_i_pozwala_przywrocic(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    asset_id = maszyna(tenant_a["id"], "host01")
    artykul_id = utworz(client, csrf, systemy="host01")
    assert client.post(f"/wiedza/a/{artykul_id}/usun", data={"csrf_token": csrf},
                       follow_redirects=False).status_code == 303
    assert "Restart usługi" not in client.get("/wiedza/artykuly").text
    assert "Restart usługi" not in client.get(f"/assets/{asset_id}").text
    assert "Restart usługi" in client.get("/wiedza/kosz").text
    assert wersje(artykul_id)[-1].operacja == "usuniecie"
    # Edycja artykulu w koszu jest niemozliwa, podglad tak.
    assert client.get(f"/wiedza/a/{artykul_id}/edycja").status_code == 404
    assert client.get(f"/wiedza/a/{artykul_id}").status_code == 200

    assert client.post(f"/wiedza/a/{artykul_id}/przywroc", data={"csrf_token": csrf},
                       follow_redirects=False).status_code == 303
    assert "Restart usługi" in client.get(f"/assets/{asset_id}").text
    assert wersje(artykul_id)[-1].operacja == "przywrocenie"


def test_walidacja_formularza(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    for pola, fragment in [
        ({"tytul": ""}, "tytuł jest wymagany"),
        ({"tytul": "x" * 201}, "najwyżej 200"),
        ({"streszczenie": ""}, "streszczenie jest wymagane"),
        ({"kategoria": "nieznana"}, "wybierz kategorię"),
        ({"tagi": "x" * 51}, "dłuższy niż 50"),
        ({"przeglad_co_mies": "5"}, "okres przeglądu"),
    ]:
        odpowiedz = client.post("/wiedza/nowy", data=formularz(csrf, **pola))
        assert odpowiedz.status_code == 400, pola
        assert fragment in odpowiedz.text, pola
    with SessionLocal() as db:
        assert db.execute(select(WiedzaArtykul)).first() is None


def test_drzewo_stron_i_przestrzenie(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    client.post("/wiedza/przestrzenie", data={"csrf_token": csrf, "nazwa": "Bazy danych"})
    client.post("/wiedza/przestrzenie", data={"csrf_token": csrf, "nazwa": "Sieć"})
    with SessionLocal() as db:
        przestrzenie = {p.nazwa: p.id for p in db.execute(select(WiedzaPrzestrzen)).scalars()}
    assert przestrzenie.keys() == {"Bazy danych", "Sieć"}
    # Druga przestrzen o tej samej nazwie (inna wielkosc liter) nie powstaje.
    client.post("/wiedza/przestrzenie", data={"csrf_token": csrf, "nazwa": "sieć "})
    with SessionLocal() as db:
        assert len(db.execute(select(WiedzaPrzestrzen)).all()) == 2

    rodzic = utworz(client, csrf, tytul="SQL Server", przestrzen_id=przestrzenie["Bazy danych"])
    dziecko = utworz(client, csrf, tytul="Runbooki SQL", przestrzen_id=przestrzenie["Bazy danych"],
                     rodzic_id=rodzic)
    wnuk = utworz(client, csrf, tytul="Awaria węzła", przestrzen_id=przestrzenie["Bazy danych"],
                  rodzic_id=dziecko)
    strona = client.get(f"/wiedza/a/{wnuk}").text
    assert "Runbooki SQL" in strona and "SQL Server" in strona

    # Strona nie moze byc podrzedna wobec wlasnej podstrony.
    odpowiedz = zapisz(client, csrf, rodzic, rodzic_id=wnuk)
    assert odpowiedz.status_code == 400 and "samej siebie" in odpowiedz.text
    # Rodzic z innej przestrzeni jest odrzucany.
    odpowiedz = client.post("/wiedza/nowy", data=formularz(
        csrf, przestrzen_id=przestrzenie["Sieć"], rodzic_id=rodzic))
    assert odpowiedz.status_code == 400

    # Przeniesienie strony zabiera podstrony do nowej przestrzeni.
    assert zapisz(client, csrf, dziecko, przestrzen_id=przestrzenie["Sieć"], rodzic_id="").status_code == 303
    with SessionLocal() as db:
        assert db.get(WiedzaArtykul, wnuk).przestrzen_id == przestrzenie["Sieć"]

    # Przestrzeni z artykulami nie da sie usunac, pusta znika.
    odpowiedz = client.post(f"/wiedza/p/{przestrzenie['Sieć']}/usun", data={"csrf_token": csrf},
                            follow_redirects=False)
    assert "Nie" in odpowiedz.headers["location"]
    client.post("/wiedza/przestrzenie", data={"csrf_token": csrf, "nazwa": "Pusta"})
    with SessionLocal() as db:
        pusta = db.execute(select(WiedzaPrzestrzen).where(WiedzaPrzestrzen.nazwa == "Pusta")).scalar_one()
    client.post(f"/wiedza/p/{pusta.id}/usun", data={"csrf_token": csrf})
    with SessionLocal() as db:
        assert db.get(WiedzaPrzestrzen, pusta.id) is None


def test_strony_panelu_renderuja_sie(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    asset_id = maszyna(tenant_a["id"], "host01")
    artykul_id = utworz(client, csrf, systemy="host01", na_dyzur="1")
    with SessionLocal() as db:
        przestrzen_id = db.get(WiedzaArtykul, artykul_id).przestrzen_id
    for adres in ("/wiedza", "/wiedza/artykuly", "/wiedza/przestrzenie", f"/wiedza/p/{przestrzen_id}",
                  "/wiedza/kosz", "/wiedza/nowy", f"/wiedza/nowy?maszyna={asset_id}",
                  f"/wiedza/a/{artykul_id}", f"/wiedza/a/{artykul_id}/edycja",
                  f"/wiedza/a/{artykul_id}/historia", f"/wiedza/artykuly?maszyna={asset_id}"):
        assert client.get(adres).status_code == 200, adres
    start = client.get("/wiedza").text
    assert "Przypięte na dyżur" in start and "Restart usługi system-a" in start
    # Menu obu ukladow prowadzi do bazy wiedzy.
    assert 'href="/wiedza"' in start
    client.cookies.set("cmdb_layout", "classic")
    assert 'href="/wiedza"' in client.get("/").text
    # Nowy artykul z karty maszyny ma jej nazwe wsrod systemow.
    assert 'value="host01"' in client.get(f"/wiedza/nowy?maszyna={asset_id}").text


def test_podglad_tresci_wymaga_tokenu(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    odpowiedz = client.post("/wiedza/podglad", data={"csrf_token": csrf, "tresc": ":::ok\n**tak**\n:::"})
    assert odpowiedz.status_code == 200 and "<strong>tak</strong>" in odpowiedz.text
    assert client.post("/wiedza/podglad", data={"tresc": "x"}).status_code == 403


def test_przeglad_przesuwa_termin_i_trafia_do_historii(client, tenant_a, make_user):
    from datetime import date, timedelta

    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf, przeglad_co_mies="3")
    with SessionLocal() as db:
        a = db.get(WiedzaArtykul, artykul_id)
        a.przeglad_do = date.today() - timedelta(days=5)
        db.commit()
    assert "do przeglądu" in client.get(f"/wiedza/a/{artykul_id}").text
    assert "Restart usługi system-a" in client.get("/wiedza").text.split('id="do-przegladu"')[1]
    client.post(f"/wiedza/a/{artykul_id}/przejrzany", data={"csrf_token": csrf})
    with SessionLocal() as db:
        assert db.get(WiedzaArtykul, artykul_id).przeglad_do > date.today()
    assert list(wersje(artykul_id)[-1].zmiany) == ["przeglad_do"]


def test_slownik_tylko_rosnie(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf, tagi="Restart, restart , klaster")
    assert zapisz(client, csrf, artykul_id, tagi="").status_code == 303
    client.post(f"/wiedza/a/{artykul_id}/usun", data={"csrf_token": csrf})
    with SessionLocal() as db:
        tagi = db.execute(select(WiedzaSlownik).where(WiedzaSlownik.rodzaj == "tag")).scalars().all()
    # "Restart" i "restart " to ten sam wpis; po usunieciu tagu i artykulu
    # wpisy zostaja, zeby dalej sie podpowiadaly.
    assert sorted(w.klucz for w in tagi) == ["klaster", "restart"]
    assert client.get("/wiedza/podpowiedzi?rodzaj=tag").json() == ["klaster", "Restart"]


def test_kopia_zawiera_katalog_wiedzy():
    from cmdb_server.services import kopie

    assert kopie.KATALOGI["wiedza"] == "wiedza_dir"
    assert Path(get_settings().wiedza_dir).name == "wiedza"


# --- edytor wizualny: obrazy wklejone ze schowka ------------------------------------------

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 40


def test_obraz_wklejony_w_nowy_artykul_zapisuje_sie_jako_zalacznik(
        client, tenant_a, make_user, katalog_wiedzy):
    csrf = zaloguj(client, tenant_a, make_user)
    odpowiedz = client.post(
        "/wiedza/nowy",
        data=formularz(csrf, tresc="Przed\n\n![zrzut](kb-obraz:0)\n\nPo ![](kb-obraz:0)"),
        files=[("obrazy", ("obraz-1.png", PNG, "image/png"))], follow_redirects=False)
    assert odpowiedz.status_code == 303, odpowiedz.text
    artykul_id = odpowiedz.headers["location"].split("/wiedza/a/")[1].split("?")[0]
    with SessionLocal() as db:
        art = db.get(WiedzaArtykul, artykul_id)
        zal = db.execute(select(WiedzaZalacznik)).scalar_one()
    # Ten sam plik wstawiony dwa razy to jeden zalacznik i dwa odwolania.
    adres = f"/wiedza/zalacznik/{zal.id}/podglad"
    assert art.tresc == f"Przed\n\n![zrzut]({adres})\n\nPo ![]({adres})"
    assert zal.nazwa == "obraz-1.png" and zal.artykul_id == artykul_id
    assert (katalog_wiedzy / "zalaczniki" / zal.sciezka).read_bytes() == PNG
    # Obrazy sa czescia utworzenia artykulu - bez osobnej wersji.
    historia = wersje(artykul_id)
    assert len(historia) == 1
    assert historia[0].zmiany == {"zalaczniki": {"old": [], "new": ["obraz-1.png"]}}
    obraz = client.get(adres)
    assert obraz.status_code == 200 and obraz.headers["content-type"] == "image/png"
    assert f'src="{adres}"' in client.get(f"/wiedza/a/{artykul_id}").text


def test_obraz_wklejony_przy_edycji_to_jedna_wersja(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf)
    dane = {**pola_edycji(client, artykul_id), "csrf_token": csrf,
            "tresc": "Nowa treść\n\n![](kb-obraz:1)"}
    # Plik 0 zostal usuniety z tresci przed zapisem - nie trafia do zalacznikow.
    odpowiedz = client.post(f"/wiedza/a/{artykul_id}", data=dane, follow_redirects=False, files=[
        ("obrazy", ("usuniety.png", PNG, "image/png")),
        ("obrazy", ("zostaje.png", PNG, "image/png")),
    ])
    assert odpowiedz.status_code == 303, odpowiedz.text
    with SessionLocal() as db:
        zalaczniki = list(db.execute(select(WiedzaZalacznik)).scalars())
        art = db.get(WiedzaArtykul, artykul_id)
    assert [z.nazwa for z in zalaczniki] == ["zostaje.png"]
    assert art.wersja == 2 and f"/wiedza/zalacznik/{zalaczniki[0].id}/podglad" in art.tresc
    ostatnia = wersje(artykul_id)[-1]
    assert set(ostatnia.zmiany) == {"tresc", "zalaczniki"}


def test_plik_udajacy_obraz_jest_odrzucany_a_tresc_wraca_bez_znacznika(
        client, tenant_a, make_user, katalog_wiedzy):
    csrf = zaloguj(client, tenant_a, make_user)
    odpowiedz = client.post(
        "/wiedza/nowy", data=formularz(csrf, tresc="Tekst\n\n![](kb-obraz:0)"),
        files=[("obrazy", ("skrypt.png", b"<script>alert(1)</script>", "image/png"))],
        follow_redirects=False)
    assert odpowiedz.status_code == 400
    assert "nie jest obrazem" in odpowiedz.text and "wklej je ponownie" in odpowiedz.text
    assert "kb-obraz:" not in odpowiedz.text
    with SessionLocal() as db:
        assert db.execute(select(WiedzaArtykul)).first() is None
        assert db.execute(select(WiedzaZalacznik)).first() is None
    assert not (katalog_wiedzy / "zalaczniki").exists() or not any((katalog_wiedzy / "zalaczniki").rglob("*.*"))


def test_odnosnik_do_pliku_bez_pliku_zostawia_tekst():
    from cmdb_server.services import wiedza
    assert wiedza.wklejone_obrazy("Zobacz [plan.pdf](kb-obraz:2).", [])[0] == "Zobacz plan.pdf."
    assert wiedza.bez_wklejonych_obrazow("[a.txt](kb-obraz:0) ![](kb-obraz:1)") == ("a.txt ", True)


def test_znacznik_obrazu_bez_pliku_znika_z_tresci(client, tenant_a, make_user):
    csrf = zaloguj(client, tenant_a, make_user)
    artykul_id = utworz(client, csrf, tresc="A ![](kb-obraz:3) B")
    with SessionLocal() as db:
        assert db.get(WiedzaArtykul, artykul_id).tresc == "A  B"
        assert db.execute(select(WiedzaZalacznik)).first() is None


def test_html_dla_edytora_zostawia_pola_maszyny_jako_tekst(client, tenant_a, make_user):
    zrodlo = "Host {hostname}\n\n:::uwaga Tytuł\nTreść\n:::"
    html = str(tresc.renderuj(zrodlo, edycja=True))
    assert "Host {hostname}" in html and "kb-pole" not in html
    assert 'class="kb-panel kb-panel-uwaga"' in html
    csrf = zaloguj(client, tenant_a, make_user)
    odpowiedz = client.post("/wiedza/podglad", data={"csrf_token": csrf, "tresc": zrodlo, "edycja": "1"})
    assert odpowiedz.status_code == 200 and "Host {hostname}" in odpowiedz.text
    # Formularz edycji niesie HTML dla edytora wizualnego i pole na obrazy.
    artykul_id = utworz(client, csrf, tresc=zrodlo)
    strona = client.get(f"/wiedza/a/{artykul_id}/edycja").text
    assert "<template data-kb-tresc-html>" in strona and 'name="obrazy"' in strona
    assert 'enctype="multipart/form-data"' in strona


def test_dawna_przestrzen_ogolna_dostaje_nazwe_i_skrot_firmy(tenant_a, tenant_b):
    """Nietknieta "Ogólna" przejmuje nazwe firmy; swiadomie opisana zostaje."""
    from cmdb_server.db import _nazwij_domyslne_przestrzenie
    from cmdb_server.models import HelpdeskFirma

    with SessionLocal() as db:
        db.add(HelpdeskFirma(tenant_id=tenant_a["id"], skrot="ALFA2026"))
        for firma, opis in ((tenant_a, "Artykuły bez własnej przestrzeni"), (tenant_b, "nasz opis")):
            db.add(WiedzaPrzestrzen(tenant_id=firma["id"], nazwa="Ogólna", klucz="ogólna",
                                    skrot="OGÓ", opis=opis))
        db.commit()
        db.execute(text("ALTER TABLE wiedza_przestrzenie ALTER COLUMN skrot TYPE VARCHAR(4)"))
        db.commit()

    _nazwij_domyslne_przestrzenie()
    _nazwij_domyslne_przestrzenie()

    with SessionLocal() as db:
        po = {p.tenant_id: p for p in db.execute(select(WiedzaPrzestrzen)).scalars()}
        a, b = po[tenant_a["id"]], po[tenant_b["id"]]
        assert (a.nazwa, a.skrot, a.opis) == (db.get(Tenant, tenant_a["id"]).name, "ALFA2026", None)
        assert a.klucz == a.nazwa.lower()
        assert (b.nazwa, b.opis) == ("Ogólna", "nasz opis")


def _artykul_w_firmie(firma, tytul: str) -> tuple[str, str]:
    with SessionLocal() as db:
        p = WiedzaPrzestrzen(tenant_id=firma["id"], nazwa=f"P {tytul}", klucz=f"p {tytul}".lower(), skrot="PP")
        db.add(p)
        db.flush()
        a = WiedzaArtykul(tenant_id=firma["id"], przestrzen_id=p.id, tytul=tytul, streszczenie="s",
                          tresc="t", kategoria="troubleshooting")
        db.add(a)
        db.commit()
        return p.id, a.id


def test_superadmin_widzi_i_filtruje_przestrzenie_wszystkich_firm(client, tenant_a, tenant_b, make_user):
    pa, aa = _artykul_w_firmie(tenant_a, "Alfa")
    pb, ab = _artykul_w_firmie(tenant_b, "Beta")
    make_user(None, "root@example.local", HASLO)  # bez firmy = superadmin
    _login(client, "root@example.local", HASLO)
    client.get(f"/switch-tenant?slug={tenant_a['slug']}")

    start = client.get("/wiedza").text
    assert "P Alfa" in start and "P Beta" in start
    lista = client.get("/wiedza/artykuly").text
    assert f"/wiedza/a/{aa}" in lista and ab in lista

    tylko_b = client.get(f"/wiedza/artykuly?przestrzen={pb}").text
    assert ab in tylko_b and aa not in tylko_b

    # Artykul z innej firmy otwiera sie po przelaczeniu na nia.
    otwarty = client.get("/switch-tenant", params={"slug": tenant_b["slug"], "dalej": f"/wiedza/a/{ab}"})
    assert otwarty.status_code == 200 and "Beta" in otwarty.text
    assert str(otwarty.url).endswith(f"/wiedza/a/{ab}")


def test_zwykle_konto_nie_widzi_cudzych_przestrzeni(client, tenant_a, tenant_b, make_user):
    _pa, aa = _artykul_w_firmie(tenant_a, "Alfa")
    pb, ab = _artykul_w_firmie(tenant_b, "Beta")
    make_user(tenant_a["id"], "ktos@example.local", HASLO)
    _login(client, "ktos@example.local", HASLO)
    for adres in ("/wiedza", "/wiedza/artykuly", f"/wiedza/artykuly?przestrzen={pb}", "/wiedza/artykuly?q=beta"):
        tekst = client.get(adres).text
        assert "P Beta" not in tekst and ab not in tekst, adres
    assert aa in client.get("/wiedza/artykuly").text


def test_technik_widzi_tylko_przestrzenie_swoich_firm(client, tenant_a, tenant_b, make_user):
    from cmdb_server.models import HelpdeskDostep

    _pa, aa = _artykul_w_firmie(tenant_a, "Alfa")
    _pb, ab = _artykul_w_firmie(tenant_b, "Beta")
    make_user(None, "technik@example.local", HASLO)
    with SessionLocal() as db:
        konto = db.execute(select(PortalUser).where(PortalUser.email == "technik@example.local")).scalar_one()
        konto.is_superadmin = False
        db.add(HelpdeskDostep(user_id=konto.id, tenant_id=tenant_b["id"]))
        db.commit()
    _login(client, "technik@example.local", HASLO)
    lista = client.get("/wiedza/artykuly").text
    assert ab in lista and aa not in lista


def test_link_do_innej_firmy_przelacza_na_nia(client, tenant_a, tenant_b, make_user):
    """Zakladka albo odswiezenie po zmianie firmy w drugiej karcie nie koncza sie 404."""
    _pa, _aa = _artykul_w_firmie(tenant_a, "Alfa")
    pb, ab = _artykul_w_firmie(tenant_b, "Beta")
    make_user(None, "root@example.local", HASLO)
    _login(client, "root@example.local", HASLO)
    for adres in (f"/wiedza/p/{pb}", f"/wiedza/a/{ab}", f"/wiedza/a/{ab}/edycja",
                  f"/wiedza/a/{ab}/historia?od=0&do=0", f"/wiedza/p/{pb}?tenant={tenant_a['slug']}"):
        client.get(f"/switch-tenant?slug={tenant_a['slug']}")
        strona = client.get(adres)
        assert strona.status_code == 200 and "Beta" in strona.text, adres
        assert client.cookies.get("cmdb_tenant") == tenant_b["slug"]
    assert client.get("/wiedza/p/nie-ma-takiej").status_code == 404


def test_link_do_firmy_bez_dostepu_to_nadal_404(client, tenant_a, tenant_b, make_user):
    pb, ab = _artykul_w_firmie(tenant_b, "Beta")
    make_user(tenant_a["id"], "ktos@example.local", HASLO)
    _login(client, "ktos@example.local", HASLO)
    for adres in (f"/wiedza/p/{pb}", f"/wiedza/a/{ab}", f"/wiedza/a/{ab}/edycja", f"/wiedza/a/{ab}/historia"):
        odpowiedz = client.get(adres, follow_redirects=False)
        assert odpowiedz.status_code == 404 and "Beta" not in odpowiedz.text, adres


def test_lista_artykulow_jako_drzewo_firma_przestrzen_strony(client, tenant_a, tenant_b, make_user):
    pa, aa = _artykul_w_firmie(tenant_a, "Alfa")
    _pb, ab = _artykul_w_firmie(tenant_b, "Beta")
    with SessionLocal() as db:
        dziecko = WiedzaArtykul(tenant_id=tenant_a["id"], przestrzen_id=pa, rodzic_id=aa, tytul="Alfa dziecko",
                                streszczenie="s", tresc="t", kategoria="troubleshooting")
        db.add(dziecko)
        db.commit()
        dziecko_id = dziecko.id
    make_user(None, "root@example.local", HASLO)
    _login(client, "root@example.local", HASLO)
    client.get(f"/switch-tenant?slug={tenant_a['slug']}")

    drzewo = client.get("/wiedza/artykuly").text
    assert drzewo.count('class="kb-wezel-firma"') == 2
    # Firma jest katalogiem nad przestrzenia, a strona-dziecko lezy pod rodzicem.
    assert drzewo.index("Firma A") < drzewo.index("P Alfa") < drzewo.index(f"/wiedza/a/{aa}") \
        < drzewo.index(f"/wiedza/a/{dziecko_id}")
    assert ab in drzewo

    lista = client.get("/wiedza/artykuly?widok=lista").text
    assert "kb-wezel-firma" not in lista and f"/wiedza/a/{dziecko_id}" in lista
    # Przelacznik widoku zachowuje filtry.
    assert "widok=lista" in client.get("/wiedza/artykuly?q=alfa").text
    assert "q=alfa" in client.get("/wiedza/artykuly?q=alfa").text


def test_drzewo_przestrzen_o_nazwie_firmy_nie_powiela_poziomu(client, tenant_a, tenant_b, make_user):
    with SessionLocal() as db:
        p = WiedzaPrzestrzen(tenant_id=tenant_a["id"], nazwa="Firma A", klucz="firma a", skrot="FA")
        db.add(p)
        db.flush()
        a = WiedzaArtykul(tenant_id=tenant_a["id"], przestrzen_id=p.id, tytul="Strona glowna", streszczenie="s",
                          tresc="t", kategoria="troubleshooting")
        db.add(a)
        db.commit()
        artykul_id = a.id
    _artykul_w_firmie(tenant_b, "Beta")
    make_user(None, "root@example.local", HASLO)
    _login(client, "root@example.local", HASLO)
    client.get(f"/switch-tenant?slug={tenant_a['slug']}")

    drzewo = client.get("/wiedza/artykuly").text
    # Firma A i jej przestrzen "Firma A" to jeden wiersz ze skrotem, strona lezy wprost pod nim.
    assert drzewo.count("kb-wezel-przestrzen") == 1  # tylko "P Beta"
    assert drzewo.index("Firma A") < drzewo.index(">FA<") < drzewo.index(f"/wiedza/a/{artykul_id}")
    # Panel artykulu i strona przestrzeni rysuja drzewo z liniami.
    assert "kb-galaz-linie" in client.get(f"/wiedza/a/{artykul_id}").text
