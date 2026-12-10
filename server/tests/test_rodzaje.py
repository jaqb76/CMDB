"""Rodzaj sprzętu jako słownik i pola właściwe dla rodzaju.

Najważniejszy jest tu przypadek zmiany rodzaju: wartości mają ZOSTAĆ w bazie
i wrócić po powrocie do poprzedniego rodzaju. Skasowanie ich byłoby utrata
danych ukryta pod zwykłą zmianą pola w formularzu.
"""
from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from cmdb_server.db import SessionLocal
from cmdb_server.models import Asset, SchematSlownika, WpisSlownika
from cmdb_server.services import rodzaje, wzorzec

from .test_sprzet_slowniki_konta import _admin_firmy, _dodaj_sprzet
from .test_tenant_isolation import _extract_csrf

SERIAL = "MON-77-2026"


def _sprzet(client, tenant, nazwa="MON-1", typ="monitor"):
    _dodaj_sprzet(client, nazwa=nazwa, typ=typ)
    with SessionLocal() as db:
        return db.execute(select(Asset).where(Asset.hostname == nazwa)).scalar_one().id


def _zapisz_dane(client, asset_id, **pola):
    strona = client.get(f"/assets/{asset_id}").text
    dane = {"nazwa": "MON-1", "typ": "monitor", "producent": "", "model": "",
            "numer_seryjny": "", "ip": "", "rola": "", "uwagi": "",
            "csrf_token": _extract_csrf(strona)}
    dane.update(pola)
    return client.post(f"/assets/{asset_id}/dane", data=dane, follow_redirects=False)


# --- rodzaje jako słownik ---------------------------------------------------

def test_rodzaje_startowe_powstaja_z_wzorca(client, tenant_a, make_user):
    """Klucze muszą zgadzać się z tymi, które leżą już przy sprzęcie -
    inaczej istniejące maszyny zostałyby bez rozpoznawalnego rodzaju."""
    _admin_firmy(client, tenant_a, make_user)
    strona = client.get("/slowniki?kategoria=rodzaj")
    assert strona.status_code == 200

    with SessionLocal() as db:
        wpisy = db.execute(select(WpisSlownika).where(
            WpisSlownika.kategoria == "rodzaj")).scalars().all()
        klucze = {(w.atrybuty or {}).get("klucz_rodzaju") for w in wpisy}
    assert {k for k, _ in wzorzec.RODZAJE_STARTOWE} <= klucze
    for chroniony in wzorzec.KLUCZE_CHRONIONE:
        assert chroniony in klucze, "relacje rozpoznają sprzęt po tych kluczach"


def test_firma_moze_dolozyc_wlasny_rodzaj(client, tenant_a, make_user):
    from .test_sprzet_slowniki_konta import _dodaj_wpis

    _admin_firmy(client, tenant_a, make_user)
    client.get("/slowniki?kategoria=rodzaj")
    wpis_id = _dodaj_wpis(client, "rodzaj", "Projektor",
                          {"pole_klucz_rodzaju": "projektor"})
    with SessionLocal() as db:
        assert db.get(WpisSlownika, wpis_id).atrybuty["klucz_rodzaju"] == "projektor"


# --- pola właściwe dla rodzaju ----------------------------------------------

def test_kazdy_rodzaj_ma_wlasny_zestaw_pol(client, tenant_a, make_user):
    _admin_firmy(client, tenant_a, make_user)
    monitor = client.get("/rodzaje/monitor/pola").text
    siec = client.get("/rodzaje/siec/pola").text
    assert "Przekątna" in monitor and "Liczba portów" not in monitor
    assert "Liczba portów" in siec and "Przekątna" not in siec


def test_karta_sprzetu_pokazuje_pola_swojego_rodzaju(client, tenant_a, make_user):
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    strona = client.get(f"/assets/{asset_id}").text
    assert "pole_przekatna_cale" in strona
    assert "pole_liczba_portow" not in strona, "pola przełącznika nie dotyczą monitora"


def test_wartosci_pol_zapisuja_sie_i_sa_sprawdzane(client, tenant_a, make_user):
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)

    odpowiedz = _zapisz_dane(client, asset_id, pole_przekatna_cale="27",
                             pole_rozdzielczosc="2560x1440", pole_matryca="IPS")
    assert odpowiedz.status_code == 303 and "blad=" not in odpowiedz.headers["location"]
    with SessionLocal() as db:
        assert db.get(Asset, asset_id).atrybuty["przekatna_cale"] == 27

    # Zakres z wzorca obowiązuje.
    odpowiedz = _zapisz_dane(client, asset_id, pole_przekatna_cale="500")
    assert "blad=" in odpowiedz.headers["location"]


def test_pole_spoza_listy_wyboru_odrzucone(client, tenant_a, make_user):
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    odpowiedz = _zapisz_dane(client, asset_id, pole_matryca="plazmowa")
    assert "blad=" in odpowiedz.headers["location"]


# --- zmiana rodzaju ---------------------------------------------------------

def test_zmiana_rodzaju_ukrywa_ale_nie_kasuje(client, tenant_a, make_user):
    """Rozstrzygniecie z projektu: wartości zostają w bazie, znikają z widoku,
    a przy zapisie pada ostrzeżenie ile pól przestało być widocznych."""
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    _zapisz_dane(client, asset_id, pole_przekatna_cale="27", pole_rozdzielczosc="2560x1440")

    odpowiedz = _zapisz_dane(client, asset_id, typ="drukarka")
    assert odpowiedz.status_code == 303
    assert "ukryte=" in odpowiedz.headers["location"], "ostrzeżenie o ukrytych polach"
    import urllib.parse

    adres = urllib.parse.unquote(odpowiedz.headers["location"])
    assert "Przekątna" in adres, "ostrzeżenie wymienia pola"

    with SessionLocal() as db:
        sprzet = db.get(Asset, asset_id)
        assert sprzet.typ == "drukarka"
        assert sprzet.atrybuty["przekatna_cale"] == 27, "wartość zostaje w bazie"

    strona = client.get(f"/assets/{asset_id}").text
    assert "pole_przekatna_cale" not in strona, "znika z widoku"
    assert "pole_licznik_wydrukow" in strona, "pojawiają się pola drukarki"


def test_zmiana_rodzaju_nie_zapisuje_pol_z_formularza(client, tenant_a, make_user):
    """Formularz opisuje rodzaj, który właśnie przestaje obowiązywać. Zapisanie
    jego pól pod nowym rodzajem byłoby przypisaniem wartości nie tam, gdzie
    człowiek je wpisał."""
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    _zapisz_dane(client, asset_id, pole_przekatna_cale="27")
    _zapisz_dane(client, asset_id, typ="drukarka", pole_przekatna_cale="99")

    with SessionLocal() as db:
        assert db.get(Asset, asset_id).atrybuty["przekatna_cale"] == 27


def test_powrot_do_rodzaju_odzyskuje_wartosci(client, tenant_a, make_user):
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    _zapisz_dane(client, asset_id, pole_przekatna_cale="27")
    _zapisz_dane(client, asset_id, typ="drukarka")
    _zapisz_dane(client, asset_id, typ="monitor")

    strona = client.get(f"/assets/{asset_id}").text
    assert 'value="27"' in strona, "wartość wróciła na kartę"


# --- edycja zestawu pól -----------------------------------------------------

def test_pole_z_wartosciami_nie_daje_sie_usunac(client, tenant_a, make_user):
    """Ta sama zasada co przy słownikach - kasowanie danych i kasowanie pola
    to dwie osobne decyzje."""
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    _zapisz_dane(client, asset_id, pole_przekatna_cale="27")

    csrf = _extract_csrf(client.get("/rodzaje/monitor/pola").text)
    bez_przekatnej = {"kategoria": "sprzet", "wersja": 1, "pola": [
        p for p in wzorzec.wzorcowe_pola_rodzaju("monitor").model_dump(exclude_none=True)["pola"]
        if p["klucz"] != "przekatna_cale"]}
    odpowiedz = client.post("/rodzaje/monitor/pola",
                            data={"definicja": json.dumps(bez_przekatnej), "csrf_token": csrf},
                            follow_redirects=False)
    assert "blad=" in odpowiedz.headers["location"]

    with SessionLocal() as db:
        zapisany = db.execute(select(SchematSlownika).where(
            SchematSlownika.kategoria == "sprzet",
            SchematSlownika.rodzaj == "monitor")).scalar_one()
        assert any(p["klucz"] == "przekatna_cale" for p in zapisany.definicja["pola"])


def test_pola_rodzaju_zmienia_tylko_administrator(client, tenant_a, make_user):
    make_user(tenant_a["id"], "widz@firma-a.pl", "bardzo-dlugie-haslo", role="viewer")
    from .test_tenant_isolation import _login

    _login(client, "widz@firma-a.pl", "bardzo-dlugie-haslo")
    assert client.get("/rodzaje/monitor/pola").status_code == 403


def test_pola_rodzaju_nie_dotykaja_maszyny_z_agentem(client, tenant_a, make_user):
    """Rozstrzygniecie z projektu: maszyna z agentem opisuje się raportem."""
    from .factories import build_report
    from .test_agent_api import enroll

    dane = enroll(client, tenant_a["token"], machine_id="maszyna-rodzaj-01").json()
    client.post("/api/v1/inventory",
                headers={"Authorization": f"Bearer {dane['agent_token']}"},
                json=build_report(machine_id="maszyna-rodzaj-01", hostname="SRV-RODZ"))
    _admin_firmy(client, tenant_a, make_user)

    strona = client.get(f"/assets/{dane['asset_id']}").text
    assert "Wlasciwe dla rodzaju" not in strona
    assert "pole_przekatna_cale" not in strona


def test_schematy_rodzajow_nie_wychodza_poza_firme(client, tenant_a, tenant_b, make_user):
    _admin_firmy(client, tenant_a, make_user)
    client.get("/rodzaje/monitor/pola")
    with SessionLocal() as db:
        wiersze = db.execute(select(SchematSlownika).where(
            SchematSlownika.kategoria == "sprzet")).scalars().all()
        assert {w.tenant_id for w in wiersze} == {tenant_a["id"]}


# --- formularz dodawania ----------------------------------------------------

def test_formularz_dodawania_zna_pola_wszystkich_rodzajow(client, tenant_a, make_user):
    """Zestawy idą do strony naraz, żeby zmiana rodzaju przestawiała formularz
    bez przeładowania - to skasowałoby wpisane już wartości."""
    _admin_firmy(client, tenant_a, make_user)
    strona = client.get("/assets/nowy").text
    assert "data-rodzaj-sprzetu" in strona
    assert "przekatna_cale" in strona, "pola monitora"
    assert "liczba_portow" in strona, "pola przełącznika"
    assert "data-pola-rodzaju-lista" in strona


def test_dodany_sprzet_zapisuje_pola_swojego_rodzaju(client, tenant_a, make_user):
    _admin_firmy(client, tenant_a, make_user)
    csrf = _extract_csrf(client.get("/assets/nowy").text)
    odpowiedz = client.post("/assets/nowy", data={
        "nazwa": "MON-NOWY", "typ": "monitor", "producent": "Dell", "model": "U2723",
        "numer_seryjny": "", "ip": "", "lokalizacja_id": "", "rola": "",
        "owner_id": "", "uzytkownik_id": "", "dostawca_id": "", "uwagi": "",
        "pole_przekatna_cale": "27", "pole_matryca": "IPS",
        "csrf_token": csrf}, follow_redirects=False)
    assert odpowiedz.status_code == 303, odpowiedz.text

    with SessionLocal() as db:
        sprzet = db.execute(select(Asset).where(Asset.hostname == "MON-NOWY")).scalar_one()
        assert sprzet.atrybuty["przekatna_cale"] == 27
        assert sprzet.atrybuty["matryca"] == "IPS"


def test_skrypt_przestawia_pola_bez_przeladowania():
    """Przeładowanie skasowałoby to, co człowiek zdążył już wpisać wyżej."""
    from pathlib import Path

    skrypt = (Path(__file__).resolve().parent.parent
              / "cmdb_server" / "static" / "app.js").read_text(encoding="utf-8")
    assert "data-rodzaj-sprzetu" in skrypt
    assert "data-pola-rodzaju-lista" in skrypt


def test_formularz_dodawania_jest_zwiezly(client, tenant_a, make_user):
    """Nazwa, rola i uwagi opisywały to samo trzy razy, a użytkownik przy
    monitorze nie znaczy nic. Zostaje niezbędne minimum."""
    _admin_firmy(client, tenant_a, make_user)
    strona = client.get("/assets/nowy").text

    assert 'name="rola"' not in strona, "role ustawia się na karcie"
    assert 'name="uzytkownik_id"' not in strona, "użytkownika ustawia się na karcie"
    assert strona.count('name="uwagi"') == 1, "jedno pole opisowe wystarczy"

    # Ten sam układ co na karcie: pola tożsamości w jednym zawijanym wierszu.
    assert strona.count('class="row-form"') >= 2
    for pole in ('name="nazwa"', 'name="numer_seryjny"', 'name="ip"',
                 'name="lokalizacja_id"', 'name="dostawca_id"', 'name="owner_id"'):
        assert pole in strona, f"{pole} jest potrzebne"


def test_adres_ip_i_numer_seryjny_maja_wyjasnienie(client, tenant_a, make_user):
    """Oba wyglądają na zbędne przy monitorze, a mają funkcje: po numerze wpis
    łączy się z agentem, po adresie rozpoznaje go wykrywanie sieci."""
    _admin_firmy(client, tenant_a, make_user)
    strona = client.get("/assets/nowy").text
    assert "połączy ten wpis z agentem" in strona
    assert "rozpozna go wykrywanie sieci" in strona


def test_rola_jest_tylko_w_jednym_formularzu(client, tenant_a, make_user):
    """Rola była i w przypisaniach, i w danych sprzętu - dwa pola opisujące
    te sama wartość rozjeżdżają się przy pierwszym zapisie jednego z nich."""
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    strona = client.get(f"/assets/{asset_id}").text
    assert strona.count('name="role_label"') == 1
    assert 'name="rola"' not in strona


def test_zapis_danych_nie_kasuje_roli(client, tenant_a, make_user):
    """Panel danych sprzętu nie wysyła już roli, więc nie może jej też zerować."""
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)

    csrf = _extract_csrf(client.get(f"/assets/{asset_id}").text)
    client.post(f"/assets/{asset_id}/owner", data={
        "owner_id": "", "uzytkownik_id": "", "lokalizacja_id": "",
        "role_label": "glowny monitor", "csrf_token": csrf}, follow_redirects=False)

    _zapisz_dane(client, asset_id, producent="AOC")
    with SessionLocal() as db:
        sprzet = db.get(Asset, asset_id)
        assert sprzet.role_label == "glowny monitor", "rola przetrwała zapis danych"
        assert sprzet.manufacturer == "AOC"


def test_sprzet_sieciowy_nie_ma_drugiego_adresu(client, tenant_a, make_user):
    """Pole "adres zarządzania" powtarzało Adres IP, który ma już kolumnę
    i po którym dopasowuje się wykrywanie sieci."""
    _admin_firmy(client, tenant_a, make_user)
    strona = client.get("/rodzaje/siec/pola").text
    assert "adres_zarzadzania" not in strona
    assert "liczba_portow" in strona


def test_uwagi_maja_wlasna_zakladke_i_jedno_pole(client, tenant_a, make_user):
    """To samo pole stało w danych sprzętu i w zakupie - dwa miejsca na jedną
    wartość rozjeżdżają się przy zapisie tego, które akurat było puste."""
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    strona = client.get(f"/assets/{asset_id}").text

    assert 'data-tab="uwagi"' in strona
    assert strona.count('name="uwagi"') == 1
    assert 'name="purchase_notes"' not in strona


def test_wycofanie_ma_wlasna_zakladke_i_skrot_w_naglowku(client, tenant_a, make_user):
    """Wycofanie stało w zakładce "Zmiany" - w miejscu, którego nikt nie szuka,
    gdy chce zdjąć sprzęt ze stanu. Osoba testująca nie znalazła tego wcale."""
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    strona = client.get(f"/assets/{asset_id}").text

    assert 'data-tab="cykl"' in strona
    assert 'data-panel="cykl"' in strona
    assert 'href="#cykl"' in strona, "skrót z nagłówka karty"
    assert strona.count("Cykl życia") >= 2, "przycisk zakładki i nagłówek panelu"
    # Panel zmian nie ma już przy sobie decyzji o wycofaniu.
    zmiany = strona.split('data-panel="zmiany"')[1].split('data-panel=')[0]
    assert "Wycofaj z użytku" not in zmiany


def test_uwagi_widac_w_podsumowaniu(client, tenant_a, make_user):
    """Podsumowanie sięgało po asset.notes - pole, którego w modelu nie ma,
    więc wartość była ZAWSZE nieznana, niezależnie od tego, co wpisano."""
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)

    csrf = _extract_csrf(client.get(f"/assets/{asset_id}").text)
    assert client.post(f"/assets/{asset_id}/uwagi",
                       data={"uwagi": "stoi w szafie R3", "csrf_token": csrf},
                       follow_redirects=False).status_code == 303

    strona = client.get(f"/assets/{asset_id}").text
    assert strona.count("stoi w szafie R3") >= 2, "w podsumowaniu i w zakładce"


def test_zapis_danych_nie_kasuje_uwag(client, tenant_a, make_user):
    """Mapper przepisuje wyłącznie to, co formularz przysłał - inaczej
    usunięcie pola z jednego formularza zerowałoby wartość z innego."""
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    csrf = _extract_csrf(client.get(f"/assets/{asset_id}").text)
    client.post(f"/assets/{asset_id}/uwagi",
                data={"uwagi": "klucz u kierownika", "csrf_token": csrf},
                follow_redirects=False)

    _zapisz_dane(client, asset_id, producent="AOC")
    with SessionLocal() as db:
        assert db.get(Asset, asset_id).purchase_notes == "klucz u kierownika"


def test_pasek_akcji_rozdziela_zapis_od_usuwania(client, tenant_a, make_user):
    """Dwie akcje o różnych skutkach nie stoją obok siebie: zapis po lewej,
    usuwanie przy prawej krawędzi."""
    _admin_firmy(client, tenant_a, make_user)
    asset_id = _sprzet(client, tenant_a)
    strona = client.get(f"/assets/{asset_id}").text

    assert 'class="pasek-akcji"' in strona
    # Przycisk zapisu stoi poza formularzem i wskazuje go atrybutem "form" -
    # formularzy nie wolno zagnieżdżać, a usuwanie jest osobnym.
    assert 'form="dane-sprzetu"' in strona
    assert 'id="dane-sprzetu"' in strona


def test_maszyna_wirtualna_bez_agenta_widzi_wyszarzone_zakladki(client, tenant_a, make_user):
    """VM bez agenta pokazuje zakładki, które wypełniłby agent - wyszarzone
    i nieklikalne, żeby było widać, co da instalacja, bez klikania po pustych."""
    _admin_firmy(client, tenant_a, make_user)
    vm_id = _sprzet(client, tenant_a, nazwa="VM-1", typ="vm")
    strona = client.get(f"/assets/{vm_id}").text
    przyciski = strona.split('class="tab-buttons"')[1].split("</div>")[0]

    for etykieta in ("Sprzęt", "Agent", "Oprogramowanie", "Aktualizacje",
                     "Podatności", "Użytkownicy", "Historia", "JSON"):
        assert f"disabled title=\"Dostępne po zainstalowaniu agenta Nexassert na tej maszynie\">{etykieta}<" \
            in przyciski.replace(' aria-disabled="true"', ""), etykieta
    assert 'data-tab="software"' not in przyciski, "wyszarzona zakładka nie przełącza panelu"

    # Monitor agenta nigdy nie dostanie - tam tych zakładek nadal nie ma.
    monitor_id = _sprzet(client, tenant_a)
    strona = client.get(f"/assets/{monitor_id}").text
    przyciski = strona.split('class="tab-buttons"')[1].split("</div>")[0]
    assert "is-disabled" not in przyciski
    assert "Oprogramowanie" not in przyciski
