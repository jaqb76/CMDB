"""Panel helpdesku: tablica, karta zgloszenia, poczta operatora i raporty.

Sprawdzamy tu dwie rzeczy naraz: czy ekran robi to, co obiecuje, i czy granica
firm trzyma sie takze przez formularze - bo identyfikator zgloszenia w adresie
jest najlatwiejsza droga do cudzych danych.
"""
from __future__ import annotations

import pytest
from sqlalchemy import select

from cmdb_server.db import SessionLocal
from cmdb_server.models import (
    STATUS_NOWE,
    STATUS_OCZEKUJE,
    STATUS_W_TRAKCIE,
    WPIS_DO_KLIENTA,
    WPIS_WEWNETRZNY,
    Asset,
    CzasPracy,
    HelpdeskUstawienia,
    IgnorowanaDomena,
    NierozpoznanaWiadomosc,
    PortalUser,
    Tenant,
    WpisSlownika,
    WpisZgloszenia,
    Zgloszenie,
    ZalacznikWpisu,
)
from cmdb_server.security import hash_password
from cmdb_server.services import helpdesk, helpdesk_wysylka, sekrety

from .test_helpdesk_skrzynka import AtrapaSMTP
from .test_tenant_isolation import _extract_csrf, _login

HASLO = "haslo-panelu-2026"


@pytest.fixture
def smtp(monkeypatch):
    AtrapaSMTP.wyslane = []
    monkeypatch.setattr(helpdesk_wysylka, "_polaczenie", lambda konfiguracja: AtrapaSMTP())
    return AtrapaSMTP


def _firma(tenant_id: str, skrot: str = "BON", domeny=("bongo.pl",)) -> None:
    with SessionLocal() as db:
        helpdesk.zapewnij_firme(db, db.get(Tenant, tenant_id), skrot)
        for domena in domeny:
            helpdesk.dodaj_domene(db, tenant_id, domena)
        db.commit()


def _technik(email: str, firmy: list[str], nazwa: str = "Wladek Nowak") -> str:
    with SessionLocal() as db:
        user = PortalUser(
            tenant_id=None, email=email, full_name=nazwa,
            password_hash=hash_password(HASLO), role="admin",
        )
        db.add(user)
        db.flush()
        for tenant_id in firmy:
            helpdesk.nadaj_dostep(db, user.id, tenant_id)
        db.commit()
        return user.id


def _zgloszenie(tenant_id: str, temat: str = "Nie dziala drukarka",
                email: str = "jan@bongo.pl") -> str:
    with SessionLocal() as db:
        zgloszenie = helpdesk.utworz_zgloszenie(
            db, tenant_id=tenant_id, temat=temat, tresc="Od rana nie dziala.",
            zglaszajacy_email=email, message_id=f"<{temat[:5]}@bongo.pl>",
        )
        db.commit()
        return zgloszenie.id


def _skrzynka() -> None:
    with SessionLocal() as db:
        db.add(HelpdeskUstawienia(
            klucz="helpdesk", imap_host="imap.mojadomena.pl",
            smtp_host="smtp.mojadomena.pl", smtp_uzytkownik="helpdesk@mojadomena.pl",
            smtp_haslo_szyfr=sekrety.zaszyfruj("tajne"),
            nadawca="helpdesk@mojadomena.pl", nazwa_nadawcy="Helpdesk", aktywne=True,
        ))
        db.commit()


def _csrf(client, sciezka: str) -> str:
    return _extract_csrf(client.get(sciezka).text)


# --- zgloszenie zakladane recznie -------------------------------------------

def _zaloz(client, dane: dict):
    """Wysyla formularz recznego zgloszenia z domyslnie poprawnymi polami."""
    pola = {
        "csrf_token": _csrf(client, "/helpdesk/nowe"),
        "zglaszajacy_email": "jan@bongo.pl",
        "zglaszajacy_nazwa": "Jan Kowalski",
        "temat": "Telefon: nie drukuje drukarka",
        "tresc": "Dzwonil, ze drukarka miga na czerwono.",
        "zrodlo": "telefon",
    }
    pola.update(dane)
    return client.post("/helpdesk/nowe", data=pola, follow_redirects=False)


def test_technik_zaklada_zgloszenie_z_telefonu(client, tenant_a, smtp):
    """Zgloszenie z telefonu ma przejsc te sama droge co mail: numer i watek."""
    _firma(tenant_a["id"])
    _skrzynka()
    technik_id = _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    _zaloz(client, {"tenant_id": tenant_a["id"],
                    "przypisz_do_mnie": "1", "powiadom_klienta": "1"})

    with SessionLocal() as db:
        zgloszenie = db.execute(select(Zgloszenie)).scalar_one()
        assert zgloszenie.numer_pelny == "BON-1"
        assert zgloszenie.zglaszajacy_email == "jan@bongo.pl"
        assert zgloszenie.zglaszajacy_nazwa == "Jan Kowalski"
        # Technik wlasnie rozmawia z klientem, wiec sprawa jest jego i w toku.
        assert zgloszenie.technik_id == technik_id
        assert zgloszenie.status == STATUS_W_TRAKCIE

        wpisy = list(db.execute(
            select(WpisZgloszenia).where(WpisZgloszenia.zgloszenie_id == zgloszenie.id)
            .order_by(WpisZgloszenia.utworzono)
        ).scalars())
        pierwszy = wpisy[0]
        assert pierwszy.rodzaj == "od_klienta"
        assert "drukarka miga" in pierwszy.tresc
        # Slad w historii mowi, skad wzielo sie zgloszenie.
        assert any("(telefon)" in w.tresc for w in wpisy if w.rodzaj == "system")

    # Klient dostal numer, wiec ma na co odpisac.
    assert len(smtp.wyslane) == 1
    assert "BON-1" in smtp.wyslane[0].get_content()


def test_zgloszenie_reczne_bez_przypisania_zostaje_nowe(client, tenant_a, smtp):
    """Gdy telefony odbiera kto inny niz naprawia, sprawa czeka w pierwszej kolumnie."""
    _firma(tenant_a["id"])
    _skrzynka()
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    _zaloz(client, {"tenant_id": tenant_a["id"]})

    with SessionLocal() as db:
        zgloszenie = db.execute(select(Zgloszenie)).scalar_one()
        assert zgloszenie.status == STATUS_NOWE
        assert zgloszenie.technik_id is None
    assert smtp.wyslane == []


def test_reczne_zgloszenie_odrzuca_adres_innej_firmy(client, tenant_a, tenant_b, smtp):
    """Pomylka w adresie nie zostaje w jednym zgloszeniu.

    Odpowiedz z takiego adresu wrocilaby poczta i po domenie zalozylaby sprawe
    TEJ DRUGIEJ firmie - czyli jedna rozmowa rozjechalaby sie na dwie kartoteki.
    """
    _firma(tenant_a["id"], "BON", ["bongo.pl"])
    _firma(tenant_b["id"], "KLE", ["klepsydra.pl"])
    _technik("technik@mojadomena.pl", [tenant_a["id"], tenant_b["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    odpowiedz = _zaloz(client, {
        "tenant_id": tenant_a["id"], "zglaszajacy_email": "biuro@klepsydra.pl",
    })

    assert "należy do firmy Firma B" in odpowiedz.text
    # Wpisana tresc wraca w formularzu - literowka w adresie nie kasuje
    # opisu rozmowy, ktora technik wlasnie skonczyl.
    assert "drukarka miga na czerwono" in odpowiedz.text
    with SessionLocal() as db:
        assert db.execute(select(Zgloszenie)).scalars().all() == []


def test_reczne_zgloszenie_przyjmuje_adres_spoza_domen(client, tenant_a, smtp):
    """Prywatna skrzynka pracownika to nie pomylka - nikt tej domeny nie zglosil."""
    _firma(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    _zaloz(client, {"tenant_id": tenant_a["id"], "zglaszajacy_email": "jan.k@gmail.com"})

    with SessionLocal() as db:
        assert db.execute(select(Zgloszenie)).scalar_one().zglaszajacy_email == "jan.k@gmail.com"


def test_reczne_zgloszenie_wymaga_kompletu_pol(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    for brak in ({"zglaszajacy_email": "bez-malpy"}, {"temat": "  "}, {"tresc": ""}):
        odpowiedz = _zaloz(client, {"tenant_id": tenant_a["id"], **brak})
        assert "alert-error" in odpowiedz.text, brak

    with SessionLocal() as db:
        assert db.execute(select(Zgloszenie)).scalars().all() == []


def test_technik_nie_zaklada_zgloszenia_obcej_firmie(client, tenant_a, tenant_b, smtp):
    """Granica firm trzyma sie takze przez formularz zakladania."""
    _firma(tenant_a["id"], "BON", ["bongo.pl"])
    _firma(tenant_b["id"], "KLE", ["klepsydra.pl"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    odpowiedz = _zaloz(client, {
        "tenant_id": tenant_b["id"], "zglaszajacy_email": "biuro@klepsydra.pl",
    })

    assert "Wskaż firmę" in odpowiedz.text
    with SessionLocal() as db:
        assert db.execute(select(Zgloszenie)).scalars().all() == []


# --- tablica i granica firm -------------------------------------------------

def test_tablica_pokazuje_zgloszenia_firm_technika(client, tenant_a, tenant_b):
    _firma(tenant_a["id"], "BON", ["bongo.pl"])
    _firma(tenant_b["id"], "KLE", ["klepsydra.pl"])
    _zgloszenie(tenant_a["id"], "Drukarka Bongo")
    _zgloszenie(tenant_b["id"], "Dysk Klepsydra", "biuro@klepsydra.pl")
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    strona = client.get("/helpdesk").text
    assert "Drukarka Bongo" in strona
    assert "Dysk Klepsydra" not in strona


def test_cudze_zgloszenie_odpowiada_tak_samo_jak_nieistniejace(client, tenant_a, tenant_b):
    _firma(tenant_a["id"], "BON", ["bongo.pl"])
    _firma(tenant_b["id"], "KLE", ["klepsydra.pl"])
    obce = _zgloszenie(tenant_b["id"], "Dysk", "biuro@klepsydra.pl")
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    assert client.get(f"/helpdesk/zgloszenie/{obce}").status_code == 404
    assert client.get("/helpdesk/zgloszenie/nie-ma-takiego").status_code == 404


def test_konto_bez_dostepow_nie_wchodzi_do_helpdesku(client, tenant_a, make_user):
    """Administrator firmy nie jest technikiem helpdesku - to narzedzie operatora."""
    make_user(tenant_a["id"], "admin@firma-a.pl", HASLO, role="admin")
    _login(client, "admin@firma-a.pl", HASLO)

    assert client.get("/helpdesk").status_code == 403
    assert "/helpdesk" not in client.get("/assets").text


def test_menu_pokazuje_zgloszenia_technikowi(client, tenant_a):
    _firma(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    assert 'href="/helpdesk"' in client.get("/assets").text


def test_filtr_po_statusie_i_szukanie_po_numerze(client, tenant_a):
    _firma(tenant_a["id"])
    _zgloszenie(tenant_a["id"], "Drukarka")
    _zgloszenie(tenant_a["id"], "VPN zrywa")
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    assert "VPN zrywa" in client.get("/helpdesk?widok=lista&szukaj=BON-2").text
    assert "Drukarka" not in client.get("/helpdesk?widok=lista&szukaj=BON-2").text
    assert "Drukarka" in client.get("/helpdesk?widok=lista&stan=nowe").text
    assert "Drukarka" not in client.get("/helpdesk?widok=lista&stan=zamkniete").text


# --- karta zgloszenia -------------------------------------------------------

def test_komentarz_wewnetrzny_zostaje_w_zgloszeniu(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_WEWNETRZNY,
        "tresc": "Sprawdze sterownik.",
    }, follow_redirects=False)

    assert smtp.wyslane == []
    strona = client.get(sciezka).text
    assert "Sprawdze sterownik." in strona
    assert "tylko dla techników" in strona


def test_odpowiedz_do_klienta_wychodzi_i_czeka_na_niego(client, tenant_a, smtp):
    """Napisalismy do klienta, wiec pilka jest po jego stronie."""
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_DO_KLIENTA,
        "tresc": "Prosze zrestartowac drukarke.",
    }, follow_redirects=False)

    assert len(smtp.wyslane) == 1
    assert smtp.wyslane[0]["To"] == "jan@bongo.pl"
    assert "BON-1" in smtp.wyslane[0]["Subject"]
    with SessionLocal() as db:
        assert db.get(Zgloszenie, zgloszenie_id).status == STATUS_OCZEKUJE


@pytest.fixture
def katalog_helpdesku(tmp_path, monkeypatch):
    from cmdb_server.config import get_settings
    monkeypatch.setattr(get_settings(), "helpdesk_dir", str(tmp_path))
    return tmp_path


def _wyslij_z_plikiem(client, zgloszenie_id, rodzaj, pliki, tresc=""):
    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    return client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": rodzaj, "tresc": tresc,
    }, files=[("pliki", p) for p in pliki], follow_redirects=False)


def test_komentarz_z_certyfikatem_zostaje_w_zgloszeniu(client, tenant_a, smtp, katalog_helpdesku):
    """Plik dodany do komentarza widac w watku i da sie go pobrac - nie wychodzi mailem."""
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    odp = _wyslij_z_plikiem(client, zgloszenie_id, WPIS_WEWNETRZNY,
                            [("agent.cer", b"-----BEGIN CERTIFICATE-----", "application/pkix-cert")])
    assert odp.status_code == 303

    assert smtp.wyslane == []
    with SessionLocal() as db:
        zal = db.execute(select(ZalacznikWpisu).where(
            ZalacznikWpisu.zgloszenie_id == zgloszenie_id)).scalar_one()
        assert zal.wpis.rodzaj == WPIS_WEWNETRZNY
    strona = client.get(f"/helpdesk/zgloszenie/{zgloszenie_id}").text
    assert "agent.cer" in strona
    plik = client.get(f"/helpdesk/zalacznik/{zal.id}")
    assert plik.content == b"-----BEGIN CERTIFICATE-----"


def test_plik_odpowiedzi_wychodzi_do_klienta_z_mailem(client, tenant_a, smtp, katalog_helpdesku):
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    _wyslij_z_plikiem(client, zgloszenie_id, WPIS_DO_KLIENTA,
                      [("certyfikat.pfx", b"\x30\x82PFX", "application/x-pkcs12")],
                      tresc="W zalaczeniu certyfikat.")

    assert len(smtp.wyslane) == 1
    pliki = list(smtp.wyslane[0].iter_attachments())
    assert [p.get_filename() for p in pliki] == ["certyfikat.pfx"]
    assert pliki[0].get_payload(decode=True) == b"\x30\x82PFX"


def test_za_duzy_plik_nie_zapisuje_wiadomosci(client, tenant_a, smtp, katalog_helpdesku, monkeypatch):
    from cmdb_server.config import get_settings
    monkeypatch.setattr(get_settings(), "helpdesk_zalacznik_mb", 1)
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    odp = _wyslij_z_plikiem(client, zgloszenie_id, WPIS_DO_KLIENTA,
                            [("duzy.bin", b"x" * (1024 * 1024 + 1), "application/octet-stream")],
                            tresc="W zalaczeniu.")

    assert "przekracza" in odp.headers["location"]
    assert smtp.wyslane == []
    with SessionLocal() as db:
        assert not db.execute(select(WpisZgloszenia).where(
            WpisZgloszenia.zgloszenie_id == zgloszenie_id,
            WpisZgloszenia.rodzaj == WPIS_DO_KLIENTA)).first()


def test_sam_plik_bez_tresci_wystarczy(client, tenant_a, smtp, katalog_helpdesku):
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    odp = _wyslij_z_plikiem(client, zgloszenie_id, WPIS_WEWNETRZNY,
                            [("klucz.cer", b"abc", "application/pkix-cert")])
    assert odp.status_code == 303
    pusto = _wyslij_z_plikiem(client, zgloszenie_id, WPIS_WEWNETRZNY, [])
    assert pusto.status_code == 400


def test_brak_zapisu_pliku_nie_wysyla_odpowiedzi(client, tenant_a, smtp, katalog_helpdesku):
    """Odpowiedz "w zalaczeniu certyfikat" nie moze wyjsc bez certyfikatu."""
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)
    (katalog_helpdesku / "zalaczniki").write_text("to nie katalog")

    odp = _wyslij_z_plikiem(client, zgloszenie_id, WPIS_DO_KLIENTA,
                            [("agent.cer", b"abc", "application/pkix-cert")], tresc="W zalaczeniu.")

    assert "Nic nie wysz" in client.get(odp.headers["location"]).text or "Nic%20nie" in odp.headers["location"]
    assert smtp.wyslane == []
    with SessionLocal() as db:
        assert not db.execute(select(WpisZgloszenia).where(
            WpisZgloszenia.zgloszenie_id == zgloszenie_id,
            WpisZgloszenia.rodzaj == WPIS_DO_KLIENTA)).first()


def test_odpowiedz_wraca_na_tablice_z_wynikiem_wysylki(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    odp = client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_DO_KLIENTA, "tresc": "Sprawdzam.",
    }, follow_redirects=False)

    cel = odp.headers["location"]
    assert cel.startswith("/helpdesk?wyslane=")
    strona = client.get(cel).text
    assert 'data-toast="wyslane"' in strona
    assert "mail wysłany do" in strona
    assert "hd-tablica" in strona
    assert "data-toast=" not in client.get("/helpdesk").text

    stan = client.get(f"/helpdesk/wysylka/{cel.split('=')[1]}").json()
    assert (stan["stan"], stan["status"]) == ("wyslane", STATUS_OCZEKUJE)


def test_komentarz_zostaje_na_karcie_ze_znikajacym_powiadomieniem(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    odp = client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_WEWNETRZNY, "tresc": "Notatka.",
    }, follow_redirects=False)

    assert odp.headers["location"].startswith(sciezka + "?")
    assert "data-toast=" in client.get(odp.headers["location"]).text


def test_wynik_wysylki_nie_wychodzi_poza_firmy_technika(client, tenant_a, tenant_b, smtp):
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    with SessionLocal() as db:
        wpis = helpdesk.dopisz_wiadomosc(
            db, db.get(Zgloszenie, zgloszenie_id), rodzaj=WPIS_DO_KLIENTA, tresc="Poufne.")
        db.commit()
        wpis_id = wpis.id
    _technik("obcy@mojadomena.pl", [tenant_b["id"]])
    _login(client, "obcy@mojadomena.pl", HASLO)

    assert client.get(f"/helpdesk/wysylka/{wpis_id}").status_code == 404
    assert "data-toast=" not in client.get(f"/helpdesk?wyslane={wpis_id}").text


def test_odpowiedz_w_trakcie_wysylki_nie_wyglada_na_awarie(
    client, tenant_a, smtp, monkeypatch
):
    monkeypatch.setattr(helpdesk_wysylka, "wyslij_w_tle", lambda *a, **k: None)
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    odp = client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_DO_KLIENTA, "tresc": "Sprawdzam.",
    }, follow_redirects=False)

    strona = client.get(sciezka).text
    assert 'data-toast="trwa"' in client.get(odp.headers["location"]).text
    assert "wysyłanie…" in strona
    assert "w kolejce do wysyłki" not in strona


def test_odpowiedz_przy_awarii_poczty_czeka_w_kolejce(client, tenant_a, monkeypatch):
    """Technik widzi odpowiedz w watku z oznaczeniem, ze czeka na wysylke."""
    import smtplib

    from .test_helpdesk_skrzynka import AtrapaSMTP as Atrapa
    monkeypatch.setattr(helpdesk_wysylka, "_polaczenie",
                        lambda konfiguracja: Atrapa(blad=smtplib.SMTPException("timed out")))
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    odp = client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_DO_KLIENTA,
        "tresc": "Prosze zrestartowac drukarke.",
    }, follow_redirects=False)

    tablica = client.get(odp.headers["location"]).text
    assert 'data-toast="blad"' in tablica
    assert "NIE wyszedł" in tablica
    strona = client.get(sciezka).text
    assert "czeka w kolejce" in strona
    assert "w kolejce do wysyłki" in strona
    assert "Prosze zrestartowac drukarke." in strona


def test_odpowiedz_informacyjna_zostaje_w_trakcie(client, tenant_a, smtp):
    """"Pracujemy nad tym" to nie jest pytanie - nie ma na co czekac."""
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_DO_KLIENTA,
        "tresc": "Zajmujemy sie tym, damy znac.", "zostaw_w_trakcie": "1",
    }, follow_redirects=False)

    assert len(smtp.wyslane) == 1
    with SessionLocal() as db:
        assert db.get(Zgloszenie, zgloszenie_id).status == STATUS_W_TRAKCIE


def test_komentarz_wewnetrzny_nie_ustawia_oczekiwania(client, tenant_a, smtp):
    """Notatka dla siebie nie jest wiadomoscia do klienta - nie czekamy na nic."""
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_WEWNETRZNY,
        "tresc": "Sprawdzic sterownik.",
    }, follow_redirects=False)

    assert smtp.wyslane == []
    with SessionLocal() as db:
        assert db.get(Zgloszenie, zgloszenie_id).status == STATUS_W_TRAKCIE


def test_niewyslana_odpowiedz_nie_ustawia_oczekiwania(client, tenant_a, monkeypatch):
    """Nie czekamy na klienta, ktory niczego nie dostal."""
    import smtplib

    monkeypatch.setattr(
        helpdesk_wysylka, "_polaczenie",
        lambda konfiguracja: AtrapaSMTP(blad=smtplib.SMTPException("serwer nie odpowiada")),
    )
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_DO_KLIENTA,
        "tresc": "Prosze zrestartowac.",
    }, follow_redirects=False)

    with SessionLocal() as db:
        assert db.get(Zgloszenie, zgloszenie_id).status == STATUS_NOWE


def test_zamkniecie_wysyla_mail_z_podsumowaniem(client, tenant_a, smtp):
    """Zamkniete zgloszenie znika z tablicy - klient ma sie o tym dowiedziec."""
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    client.post(f"{sciezka}/status", data={
        "csrf_token": _csrf(client, sciezka), "stan": "zamkniete",
        "podsumowanie": "Wymieniony beben w drukarce.",
    }, follow_redirects=False)

    assert len(smtp.wyslane) == 1
    tresc = smtp.wyslane[0].get_content()
    assert "zostało zakończone" in tresc
    assert "BON-1" in tresc
    assert "Wymieniony beben w drukarce." in tresc
    with SessionLocal() as db:
        # Mail o zamknieciu nie odwraca zamkniecia - status zostaje.
        assert db.get(Zgloszenie, zgloszenie_id).status == "zamkniete"


def test_powtorne_zamkniecie_nie_wysyla_drugiego_maila(client, tenant_a, smtp):
    """Klient nie ma dostac dwoch zawiadomien o koncu tej samej sprawy."""
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    for _ in range(2):
        client.post(f"{sciezka}/status", data={
            "csrf_token": _csrf(client, sciezka), "stan": "zamkniete",
        }, follow_redirects=False)

    assert len(smtp.wyslane) == 1


def test_wylaczony_mail_o_zamknieciu_nie_wychodzi(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    _skrzynka()
    with SessionLocal() as db:
        db.get(HelpdeskUstawienia, "helpdesk").zamkniecie_wlaczone = False
        db.commit()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    client.post(f"{sciezka}/status", data={
        "csrf_token": _csrf(client, sciezka), "stan": "zamkniete",
    }, follow_redirects=False)

    assert smtp.wyslane == []
    with SessionLocal() as db:
        assert db.get(Zgloszenie, zgloszenie_id).status == "zamkniete"


def test_pusta_wiadomosc_jest_odrzucana(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    odpowiedz = client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_WEWNETRZNY, "tresc": "   ",
    }, follow_redirects=False)
    assert odpowiedz.status_code == 400


def test_awaria_smtp_zostawia_tresc_w_watku(client, tenant_a, monkeypatch):
    import smtplib

    monkeypatch.setattr(
        helpdesk_wysylka, "_polaczenie",
        lambda konfiguracja: AtrapaSMTP(blad=smtplib.SMTPException("serwer nie odpowiada")),
    )
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_DO_KLIENTA,
        "tresc": "Prosze zrestartowac.",
    }, follow_redirects=False)

    strona = client.get(sciezka).text
    assert "Prosze zrestartowac." in strona
    assert "w kolejce do wysyłki" in strona


def test_przypisanie_status_i_czas_pracy(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    technik_id = _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)
    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"

    client.post(f"{sciezka}/technik", data={
        "csrf_token": _csrf(client, sciezka), "technik_id": technik_id,
    }, follow_redirects=False)
    client.post(f"{sciezka}/status", data={
        "csrf_token": _csrf(client, sciezka), "stan": "oczekuje",
    }, follow_redirects=False)
    client.post(f"{sciezka}/czas", data={
        "csrf_token": _csrf(client, sciezka), "minuty": "30 min", "opis": "Diagnostyka",
    }, follow_redirects=False)

    with SessionLocal() as db:
        zgloszenie = db.get(Zgloszenie, zgloszenie_id)
        assert zgloszenie.technik_id == technik_id
        assert zgloszenie.status == "oczekuje"
        czas = db.execute(select(CzasPracy)).scalar_one()
        assert czas.minuty == 30 and czas.technik_id == technik_id
    assert "1 h" not in client.get(sciezka).text.split("Czas pracy")[1][:200]


def test_czas_zapisuje_sie_zawsze_na_konto_piszacego(client, tenant_a, smtp):
    """Czasu kolegi nikt za niego nie wpisze - formularz nie ma nawet takiego pola."""
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("wladek@mojadomena.pl", [tenant_a["id"]], "Wladek Nowak")
    lukasz = _technik("lukasz@mojadomena.pl", [tenant_a["id"]], "Lukasz Mazur")
    _login(client, "lukasz@mojadomena.pl", HASLO)

    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"
    client.post(f"{sciezka}/czas", data={
        "csrf_token": _csrf(client, sciezka), "minuty": "45",
    }, follow_redirects=False)

    with SessionLocal() as db:
        assert db.execute(select(CzasPracy)).scalar_one().technik_id == lukasz


def test_podpiecie_i_odpiecie_sprzetu(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    with SessionLocal() as db:
        asset = Asset(tenant_id=tenant_a["id"], machine_id="id-druk", hostname="DRUKARKA-01")
        db.add(asset)
        db.commit()
        asset_id = asset.id
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)
    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"

    client.post(f"{sciezka}/sprzet", data={
        "csrf_token": _csrf(client, sciezka), "asset_id": asset_id, "akcja": "podepnij",
    }, follow_redirects=False)
    assert "DRUKARKA-01" in client.get(sciezka).text

    client.post(f"{sciezka}/sprzet", data={
        "csrf_token": _csrf(client, sciezka), "asset_id": asset_id, "akcja": "odepnij",
    }, follow_redirects=False)
    with SessionLocal() as db:
        assert helpdesk.sprzet_zgloszenia(db, zgloszenie_id) == []


def test_zalacznik_pobiera_tylko_technik_tej_firmy(client, tenant_a, tenant_b, monkeypatch,
                                                   tmp_path, smtp):
    from cmdb_server.services import helpdesk_poczta as poczta

    monkeypatch.setattr(poczta, "katalog_zalacznikow", lambda: tmp_path)
    _firma(tenant_a["id"])
    _firma(tenant_b["id"], "KLE", ["klepsydra.pl"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])

    with SessionLocal() as db:
        wpis = helpdesk.pierwszy_wpis(db, zgloszenie_id)
        poczta.zapisz_zalaczniki(db, wpis, (
            poczta.Zalacznik(nazwa="zrzut.png", typ_mime="image/png", dane=b"PNG-udawany"),
        ))
        db.commit()

    with SessionLocal() as db:
        from cmdb_server.models import ZalacznikWpisu

        zalacznik_id = db.execute(select(ZalacznikWpisu.id)).scalars().one()

    _technik("swoj@mojadomena.pl", [tenant_a["id"]])
    _technik("obcy@mojadomena.pl", [tenant_b["id"]])

    _login(client, "swoj@mojadomena.pl", HASLO)
    odpowiedz = client.get(f"/helpdesk/zalacznik/{zalacznik_id}")
    assert odpowiedz.status_code == 200
    assert odpowiedz.content == b"PNG-udawany"

    client.post("/logout")
    _login(client, "obcy@mojadomena.pl", HASLO)
    assert client.get(f"/helpdesk/zalacznik/{zalacznik_id}").status_code == 404


@pytest.mark.parametrize("odpowiedz", [False, True])
def test_wklejony_obraz_trafia_z_maila_do_podgladu_zgloszenia(
    client, tenant_a, monkeypatch, tmp_path, odpowiedz,
):
    from cmdb_server.models import ZalacznikWpisu
    from cmdb_server.services import helpdesk_poczta as poczta
    from .test_helpdesk_zalaczniki import PNG, _mail_z_obrazem

    monkeypatch.setattr(poczta, "katalog_zalacznikow", lambda: tmp_path)
    _firma(tenant_a["id"])
    _technik("technik@operator.pl", [tenant_a["id"]])
    mail = _mail_z_obrazem()
    if odpowiedz:
        zgloszenie_id = _zgloszenie(tenant_a["id"])
        with SessionLocal() as db:
            mail["In-Reply-To"] = helpdesk.pierwszy_wpis(db, zgloszenie_id).message_id

    with SessionLocal() as db:
        wynik = poczta.przyjmij(db, poczta.przeczytaj(mail.as_bytes()))
        assert wynik.decyzja == (poczta.DECYZJA_DOPISZ if odpowiedz else poczta.DECYZJA_NOWE)
        db.commit()
        if odpowiedz:
            assert wynik.zgloszenie.id == zgloszenie_id
        zgloszenie_id = wynik.zgloszenie.id
        zalacznik = db.execute(select(ZalacznikWpisu)).scalars().one()
        zalacznik_id = zalacznik.id
        assert zalacznik.zgloszenie_id == zgloszenie_id
        assert (tmp_path / zalacznik.sciezka).read_bytes() == PNG

    _login(client, "technik@operator.pl", HASLO)
    karta = client.get(f"/helpdesk/zgloszenie/{zgloszenie_id}")
    assert karta.status_code == 200
    assert "blad.png" in karta.text
    assert f'src="/helpdesk/zalacznik/{zalacznik_id}/podglad"' in karta.text
    obraz = client.get(f"/helpdesk/zalacznik/{zalacznik_id}/podglad")
    assert obraz.status_code == 200
    assert obraz.headers["content-type"] == "image/png"
    assert obraz.content == PNG


# --- ekrany superadmina -----------------------------------------------------

def _nierozpoznana(nadawca="anna@gmail.com", temat="Prosba o pomoc") -> str:
    with SessionLocal() as db:
        wpis = NierozpoznanaWiadomosc(
            nadawca_email=nadawca, domena=nadawca.split("@")[1], temat=temat,
            tresc="Nie dziala mi poczta.", message_id=f"<{nadawca}>",
        )
        db.add(wpis)
        db.commit()
        return wpis.id


def test_technik_nie_wchodzi_do_ekranow_superadmina(client, tenant_a):
    _firma(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    for sciezka in ("/helpdesk/nierozpoznane", "/helpdesk/firmy", "/helpdesk/skrzynka"):
        assert client.get(sciezka).status_code == 403, sciezka


def test_superadmin_tworzy_zgloszenie_z_nierozpoznanej(client, tenant_a, make_user):
    _firma(tenant_a["id"])
    wiadomosc_id = _nierozpoznana()
    make_user(None, "operator@mojadomena.pl", HASLO)
    _login(client, "operator@mojadomena.pl", HASLO)

    client.post(f"/helpdesk/nierozpoznane/{wiadomosc_id}", data={
        "csrf_token": _csrf(client, "/helpdesk/nierozpoznane"),
        "akcja": "utworz", "tenant_id": tenant_a["id"],
    }, follow_redirects=False)

    with SessionLocal() as db:
        zgloszenie = db.execute(select(Zgloszenie)).scalar_one()
        assert zgloszenie.numer_pelny == "BON-1"
        assert zgloszenie.zglaszajacy_email == "anna@gmail.com"
        wiadomosc = db.get(NierozpoznanaWiadomosc, wiadomosc_id)
        assert wiadomosc.stan == "przypisana" and wiadomosc.zgloszenie_id == zgloszenie.id
        # Domena NIE zostaje dodana do firmy - jednorazowa decyzja nie otwiera
        # helpdesku dla calego gmail.com.
        assert helpdesk.wlasciciel_domeny(db, "gmail.com") is None


def test_superadmin_ignoruje_domene_i_ja_przywraca(client, tenant_a, make_user):
    _firma(tenant_a["id"])
    wiadomosc_id = _nierozpoznana("noreply@sklep-online.pl", "Twoja przesylka")
    make_user(None, "operator@mojadomena.pl", HASLO)
    _login(client, "operator@mojadomena.pl", HASLO)

    client.post(f"/helpdesk/nierozpoznane/{wiadomosc_id}", data={
        "csrf_token": _csrf(client, "/helpdesk/nierozpoznane"), "akcja": "zignoruj_domene",
    }, follow_redirects=False)

    with SessionLocal() as db:
        regula = db.execute(select(IgnorowanaDomena)).scalar_one()
        assert regula.domena == "sklep-online.pl"
        regula_id = regula.id
        # Wiadomosc nie znika - zmienia stan.
        assert db.get(NierozpoznanaWiadomosc, wiadomosc_id).stan == "zignorowana"

    client.post(f"/helpdesk/domeny/{regula_id}/przywroc", data={
        "csrf_token": _csrf(client, "/helpdesk/nierozpoznane"),
    }, follow_redirects=False)
    with SessionLocal() as db:
        assert db.execute(select(IgnorowanaDomena)).scalars().all() == []


def test_domeny_firmy_nie_da_sie_zignorowac_z_ekranu(client, tenant_a, make_user):
    _firma(tenant_a["id"], "BON", ["bongo.pl"])
    wiadomosc_id = _nierozpoznana("ktos@bongo.pl", "Cos")
    make_user(None, "operator@mojadomena.pl", HASLO)
    _login(client, "operator@mojadomena.pl", HASLO)

    odpowiedz = client.post(f"/helpdesk/nierozpoznane/{wiadomosc_id}", data={
        "csrf_token": _csrf(client, "/helpdesk/nierozpoznane"), "akcja": "zignoruj_domene",
    }, follow_redirects=False)
    assert odpowiedz.status_code == 400


def test_superadmin_wlacza_firme_i_nadaje_dostep(client, tenant_a, make_user):
    technik_id = _technik("technik@mojadomena.pl", [])
    make_user(None, "operator@mojadomena.pl", HASLO)
    _login(client, "operator@mojadomena.pl", HASLO)

    client.post(f"/helpdesk/firmy/{tenant_a['id']}/wlacz", data={
        "csrf_token": _csrf(client, "/helpdesk/firmy"), "skrot": "BON",
    }, follow_redirects=False)
    client.post(f"/helpdesk/firmy/{tenant_a['id']}/domena", data={
        "csrf_token": _csrf(client, "/helpdesk/firmy"), "domena": "Bongo.PL",
    }, follow_redirects=False)
    client.post(f"/admin/users/{technik_id}/helpdesk", data={
        "csrf_token": _csrf(client, "/helpdesk/firmy"),
        "tenant_id": tenant_a["id"], "akcja": "nadaj",
    }, follow_redirects=False)

    with SessionLocal() as db:
        assert helpdesk.firma_dla_adresu(db, "jan@bongo.pl").id == tenant_a["id"]
        technik = db.get(PortalUser, technik_id)
        assert helpdesk.ma_dostep(db, technik, tenant_a["id"]) is True


def test_zajeta_domena_konczy_sie_bledem_z_nazwa_firmy(client, tenant_a, tenant_b, make_user):
    _firma(tenant_a["id"], "BON", ["bongo.pl"])
    _firma(tenant_b["id"], "KLE", domeny=())
    make_user(None, "operator@mojadomena.pl", HASLO)
    _login(client, "operator@mojadomena.pl", HASLO)

    odpowiedz = client.post(f"/helpdesk/firmy/{tenant_b['id']}/domena", data={
        "csrf_token": _csrf(client, "/helpdesk/firmy"), "domena": "bongo.pl",
    }, follow_redirects=False)
    assert odpowiedz.status_code == 400
    assert "Firma A" in odpowiedz.text


def test_zapis_skrzynki_nie_kasuje_zapisanego_hasla(client, tenant_a, make_user):
    """Pola hasel wracaja z formularza puste - gdyby puste znaczylo "skasuj",
    kazdy zapis ustawien odlaczalby skrzynke."""
    _skrzynka()
    make_user(None, "operator@mojadomena.pl", HASLO)
    _login(client, "operator@mojadomena.pl", HASLO)

    client.post("/helpdesk/skrzynka", data={
        "csrf_token": _csrf(client, "/helpdesk/skrzynka"),
        "imap_host": "imap.inny.pl", "smtp_host": "smtp.mojadomena.pl",
        "nadawca": "helpdesk@mojadomena.pl", "imap_haslo": "", "smtp_haslo": "",
        "aktywne": "1",
    }, follow_redirects=False)

    with SessionLocal() as db:
        ustawienia = db.get(HelpdeskUstawienia, "helpdesk")
        assert ustawienia.imap_host == "imap.inny.pl"
        assert sekrety.odszyfruj(ustawienia.smtp_haslo_szyfr) == "tajne"


# --- raporty ----------------------------------------------------------------

def _czas(tenant_id: str, zgloszenie_id: str, email: str, minuty: int) -> None:
    with SessionLocal() as db:
        technik = db.execute(select(PortalUser).where(PortalUser.email == email)).scalar_one()
        zgloszenie = db.get(Zgloszenie, zgloszenie_id)
        helpdesk.dodaj_czas(db, zgloszenie, technik, minuty, "prace")
        db.commit()


def test_raport_firmy_rozbija_czas_na_technikow(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("wladek@mojadomena.pl", [tenant_a["id"]], "Wladek Nowak")
    _technik("lukasz@mojadomena.pl", [tenant_a["id"]], "Lukasz Mazur")
    _czas(tenant_a["id"], zgloszenie_id, "wladek@mojadomena.pl", 50)
    _czas(tenant_a["id"], zgloszenie_id, "lukasz@mojadomena.pl", 45)
    _login(client, "wladek@mojadomena.pl", HASLO)

    strona = client.get(f"/helpdesk/raporty/firma?firma={tenant_a['id']}").text
    assert "1 h 35 min" in strona
    assert "Wladek Nowak" in strona and "Lukasz Mazur" in strona
    # Jedno zgloszenie u dwoch technikow liczy sie raz.
    assert ">1<" in strona.split("zgłoszenia z czasem pracy")[0][-200:]


def test_raport_technika_pokazuje_jego_firmy(client, tenant_a, tenant_b, smtp):
    _firma(tenant_a["id"], "BON", ["bongo.pl"])
    _firma(tenant_b["id"], "KLE", ["klepsydra.pl"])
    pierwsze = _zgloszenie(tenant_a["id"], "Drukarka")
    drugie = _zgloszenie(tenant_b["id"], "Dysk", "biuro@klepsydra.pl")
    _technik("wladek@mojadomena.pl", [tenant_a["id"], tenant_b["id"]], "Wladek Nowak")
    _czas(tenant_a["id"], pierwsze, "wladek@mojadomena.pl", 30)
    _czas(tenant_b["id"], drugie, "wladek@mojadomena.pl", 90)
    _login(client, "wladek@mojadomena.pl", HASLO)

    strona = client.get("/helpdesk/raporty/technik").text
    assert "2 h 00 min" in strona
    assert "Firma A" in strona and "Firma B" in strona


def test_raport_technika_wybiera_osobe_z_raportu(client, tenant_a, make_user):
    """Lista wyboru ma pokazywac tego, kogo pokazuje raport pod nia.

    Superadmin nie ma przydzielonych firm, wiec nie ma go wsrod technikow -
    a raport domyslnie jest wlasnie jego. Bez dopisania go do listy przegladarka
    zaznaczala pierwsza pozycje i ekran mowil "Wladek Nowak" nad raportem Marty.
    """
    _firma(tenant_a["id"])
    _technik("wladek@mojadomena.pl", [tenant_a["id"]], "Wladek Nowak")
    make_user(None, "szef@mojadomena.pl", HASLO)
    _login(client, "szef@mojadomena.pl", HASLO)

    strona = client.get("/helpdesk/raporty/technik").text
    wybrany = strona.split('id="r-wybor"')[1].split("</select>")[0]
    assert 'selected' in wybrany
    zaznaczona = [w for w in wybrany.split("<option") if "selected" in w][0]
    assert "szef@mojadomena.pl" in zaznaczona


def test_korekta_na_minus_odejmuje_czas(client, tenant_a, smtp):
    """Wpisu nie da sie poprawic, wiec pomylke prostuje wpis ujemny."""
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)
    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"

    client.post(f"{sciezka}/czas", data={
        "csrf_token": _csrf(client, sciezka), "minuty": "45", "opis": "Diagnostyka",
    }, follow_redirects=False)
    client.post(f"{sciezka}/czas", data={
        "csrf_token": _csrf(client, sciezka), "minuty": "-15",
        "opis": "Pomylka, to byla inna sprawa",
    }, follow_redirects=False)

    with SessionLocal() as db:
        suma, udzialy = helpdesk.czas_zgloszenia(db, zgloszenie_id)
        assert suma == 30
        # Oba wpisy zostaja - rejestr pokazuje i blad, i korekte.
        assert len(db.execute(select(CzasPracy)).scalars().all()) == 2
        slady = [w.tresc for w in db.execute(
            select(WpisZgloszenia).where(WpisZgloszenia.rodzaj == "system")
        ).scalars()]
        assert any("odjął 15 min" in s for s in slady)


def test_korekta_na_minus_wymaga_opisu(client, tenant_a, smtp):
    """Na fakturze ma byc widac, skad wziela sie korekta."""
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)
    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"

    client.post(f"{sciezka}/czas", data={
        "csrf_token": _csrf(client, sciezka), "minuty": "45",
    }, follow_redirects=False)
    odpowiedz = client.post(f"{sciezka}/czas", data={
        "csrf_token": _csrf(client, sciezka), "minuty": "-15",
    }, follow_redirects=False)

    assert odpowiedz.status_code == 400
    with SessionLocal() as db:
        assert helpdesk.czas_zgloszenia(db, zgloszenie_id)[0] == 45


def test_korekta_nie_schodzi_ponizej_zera(client, tenant_a, smtp):
    """Ujemny czas pracy nic nie znaczy - i nie da sie go wpisac."""
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)
    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"

    client.post(f"{sciezka}/czas", data={
        "csrf_token": _csrf(client, sciezka), "minuty": "10", "opis": "Rozmowa",
    }, follow_redirects=False)
    odpowiedz = client.post(f"{sciezka}/czas", data={
        "csrf_token": _csrf(client, sciezka), "minuty": "-30", "opis": "Za duzo odjalem",
    }, follow_redirects=False)

    assert odpowiedz.status_code == 400
    with SessionLocal() as db:
        assert helpdesk.czas_zgloszenia(db, zgloszenie_id)[0] == 10


def test_karta_pokazuje_dane_zglaszajacego_z_kartoteki(client, tenant_a, smtp):
    """Adres zglaszajacego ma od razu prowadzic do jego telefonu i lokalizacji."""
    _firma(tenant_a["id"])
    with SessionLocal() as db:
        db.add(WpisSlownika(
            tenant_id=tenant_a["id"], kategoria="osoba", wartosc="Jan Kowalski",
            klucz="jan kowalski",
            atrybuty={"email": "jan@bongo.pl", "telefon": "600 100 200"},
        ))
        db.commit()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    strona = client.get(f"/helpdesk/zgloszenie/{zgloszenie_id}").text
    assert "Zgłaszający" in strona
    assert "600 100 200" in strona
    assert "Karta osoby" in strona


def test_karta_mowi_wprost_ze_zglaszajacego_nie_ma_w_kartotece(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    strona = client.get(f"/helpdesk/zgloszenie/{zgloszenie_id}").text
    assert "nie ma w kartotece osób" in strona


def test_karta_pokazuje_przypisanego_spoza_listy_technikow(client, tenant_a, smtp, make_user):
    """Select ma pokazywac tego, kto zgloszenie ma - takze superadmina.

    Superadmin nie ma przydzielonych firm, wiec nie ma go wsrod technikow
    firmy, a zgloszenie z telefonu zaklada zwykle wlasnie on. Bez dopisania go
    ekran mowilby "nieprzypisany" przy sprawie, ktora ma wlasciciela.
    """
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    szef_id = make_user(None, "szef@mojadomena.pl", HASLO)
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    with SessionLocal() as db:
        db.get(Zgloszenie, zgloszenie_id).technik_id = szef_id
        db.commit()

    _login(client, "szef@mojadomena.pl", HASLO)
    strona = client.get(f"/helpdesk/zgloszenie/{zgloszenie_id}").text
    wybor = strona.split('id="technik_id"')[1].split("</select>")[0]
    zaznaczona = [w for w in wybor.split("<option") if "selected" in w]
    assert zaznaczona and "szef@mojadomena.pl" in zaznaczona[0]


def test_podsumowanie_zbiera_technikow_i_firmy(client, tenant_a, tenant_b, smtp, make_user):
    """Jeden ekran zamiast otwierania raportu po jednym techniku."""
    _firma(tenant_a["id"], "BON", ["bongo.pl"])
    _firma(tenant_b["id"], "KLE", ["klepsydra.pl"])
    pierwsze = _zgloszenie(tenant_a["id"], "Drukarka")
    drugie = _zgloszenie(tenant_b["id"], "Dysk", "biuro@klepsydra.pl")
    _technik("wladek@mojadomena.pl", [tenant_a["id"], tenant_b["id"]], "Wladek Nowak")
    _technik("ola@mojadomena.pl", [tenant_a["id"]], "Ola Zimna")
    _czas(tenant_a["id"], pierwsze, "wladek@mojadomena.pl", 30)
    _czas(tenant_b["id"], drugie, "wladek@mojadomena.pl", 90)
    _czas(tenant_a["id"], pierwsze, "ola@mojadomena.pl", 20)

    make_user(None, "szef@mojadomena.pl", HASLO)
    _login(client, "szef@mojadomena.pl", HASLO)
    strona = client.get("/helpdesk/raporty/podsumowanie").text

    assert "Wladek Nowak" in strona and "Ola Zimna" in strona
    assert "Firma A" in strona and "Firma B" in strona
    # 30 + 90 + 20 = 140 minut
    assert "2 h 20 min" in strona


def test_podsumowanie_technika_to_tylko_jego_wiersz(client, tenant_a, tenant_b, smtp):
    """Suma godzin kolegi nie jest sprawa technika."""
    _firma(tenant_a["id"], "BON", ["bongo.pl"])
    _firma(tenant_b["id"], "KLE", ["klepsydra.pl"])
    pierwsze = _zgloszenie(tenant_a["id"], "Drukarka")
    _technik("wladek@mojadomena.pl", [tenant_a["id"]], "Wladek Nowak")
    _technik("ola@mojadomena.pl", [tenant_a["id"]], "Ola Zimna")
    _czas(tenant_a["id"], pierwsze, "wladek@mojadomena.pl", 30)
    _czas(tenant_a["id"], pierwsze, "ola@mojadomena.pl", 20)

    _login(client, "wladek@mojadomena.pl", HASLO)
    strona = client.get("/helpdesk/raporty/podsumowanie").text

    assert "Wladek Nowak" in strona
    assert "Ola Zimna" not in strona


def test_eksport_csv_i_xlsx(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("wladek@mojadomena.pl", [tenant_a["id"]], "Wladek Nowak")
    _czas(tenant_a["id"], zgloszenie_id, "wladek@mojadomena.pl", 95)
    _login(client, "wladek@mojadomena.pl", HASLO)

    csv_ = client.get(f"/helpdesk/raporty/firma?firma={tenant_a['id']}&eksport=csv")
    assert csv_.status_code == 200
    assert "attachment" in csv_.headers["content-disposition"]
    tresc = csv_.content.decode("utf-8-sig")
    assert "Grupa;Zgłoszenie" in tresc
    assert "BON-1" in tresc and "1 h 35 min" in tresc

    xlsx = client.get(f"/helpdesk/raporty/firma?firma={tenant_a['id']}&eksport=xlsx")
    assert xlsx.status_code == 200
    assert xlsx.content[:2] == b"PK"          # arkusz to archiwum ZIP
    assert "spreadsheetml" in xlsx.headers["content-type"]


def test_raport_nie_pokazuje_firm_spoza_dostepu(client, tenant_a, tenant_b, smtp):
    """Technik oglada wlasny czas, ale nazwy firm, do ktorych nie ma dostepu,
    nie moga pojawic sie w jego raporcie."""
    _firma(tenant_a["id"], "BON", ["bongo.pl"])
    _firma(tenant_b["id"], "KLE", ["klepsydra.pl"])
    pierwsze = _zgloszenie(tenant_a["id"], "Drukarka")
    drugie = _zgloszenie(tenant_b["id"], "Dysk", "biuro@klepsydra.pl")
    _technik("wladek@mojadomena.pl", [tenant_a["id"], tenant_b["id"]], "Wladek Nowak")
    _czas(tenant_a["id"], pierwsze, "wladek@mojadomena.pl", 30)
    _czas(tenant_b["id"], drugie, "wladek@mojadomena.pl", 90)

    with SessionLocal() as db:
        wladek = db.execute(
            select(PortalUser).where(PortalUser.email == "wladek@mojadomena.pl")
        ).scalar_one()
        helpdesk.odbierz_dostep(db, wladek.id, tenant_b["id"])
        db.commit()

    _login(client, "wladek@mojadomena.pl", HASLO)
    strona = client.get("/helpdesk/raporty/technik").text
    assert "Firma A" in strona
    assert "Firma B" not in strona


def test_zgloszenie_zamkniete_liczy_sie_w_raporcie(client, tenant_a, smtp):
    """Czas nie znika razem z zamknieciem sprawy - faktura obejmuje wlasnie te."""
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("wladek@mojadomena.pl", [tenant_a["id"]], "Wladek Nowak")
    _czas(tenant_a["id"], zgloszenie_id, "wladek@mojadomena.pl", 40)
    with SessionLocal() as db:
        helpdesk.zmien_status(db, db.get(Zgloszenie, zgloszenie_id), "zamkniete", autor="test")
        db.commit()

    _login(client, "wladek@mojadomena.pl", HASLO)
    assert "40 min" in client.get(f"/helpdesk/raporty/firma?firma={tenant_a['id']}").text


def test_watek_pokazuje_wpisy_w_kolejnosci(client, tenant_a, smtp):
    _firma(tenant_a["id"])
    _skrzynka()
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)
    sciezka = f"/helpdesk/zgloszenie/{zgloszenie_id}"

    client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_WEWNETRZNY, "tresc": "Notatka",
    }, follow_redirects=False)
    client.post(f"{sciezka}/wiadomosc", data={
        "csrf_token": _csrf(client, sciezka), "rodzaj": WPIS_DO_KLIENTA, "tresc": "Odpowiedz",
    }, follow_redirects=False)

    strona = client.get(sciezka).text
    assert strona.index("Od rana nie dziala.") < strona.index("Notatka") < strona.index("Odpowiedz")
    with SessionLocal() as db:
        rodzaje = [w.rodzaj for w in db.execute(
            select(WpisZgloszenia)
            .where(WpisZgloszenia.zgloszenie_id == zgloszenie_id)
            .order_by(WpisZgloszenia.utworzono)
        ).scalars()]
    assert rodzaje[0] == "od_klienta" and WPIS_WEWNETRZNY in rodzaje and WPIS_DO_KLIENTA in rodzaje
    assert STATUS_NOWE not in rodzaje


def test_zapis_skrzynki_bez_wypelnionych_wyborow_nie_wywala_zapisu(client, tenant_a, make_user):
    """Pola wymagane przez baze musza dostac wartosc domyslna, a nie pustke -
    inaczej zapis konczy sie bledem zamiast zapisanymi ustawieniami."""
    make_user(None, "operator@mojadomena.pl", HASLO)
    _login(client, "operator@mojadomena.pl", HASLO)

    odpowiedz = client.post("/helpdesk/skrzynka", data={
        "csrf_token": _csrf(client, "/helpdesk/skrzynka"),
        "imap_host": "imap.mojadomena.pl", "imap_folder": "",
        "imap_szyfrowanie": "", "imap_po_pobraniu": "", "smtp_szyfrowanie": "",
        "nadawca": "helpdesk@mojadomena.pl",
    }, follow_redirects=False)

    assert odpowiedz.status_code == 303
    with SessionLocal() as db:
        ustawienia = db.get(HelpdeskUstawienia, "helpdesk")
        assert ustawienia.imap_folder == "INBOX"
        assert ustawienia.imap_szyfrowanie == "ssl"


# --- firma niewlaczona do helpdesku -----------------------------------------

def test_firma_bez_helpdesku_mowi_co_zrobic(client, tenant_a, make_user):
    """Zamiast bledu 500: powod, instrukcja i wpisane dane nadal w formularzu."""
    make_user(None, "operator@mojadomena.pl", HASLO)
    _login(client, "operator@mojadomena.pl", HASLO)

    odpowiedz = _zaloz(client, {"tenant_id": tenant_a["id"]})

    assert odpowiedz.status_code == 200
    assert "nie jest jeszcze włączona do helpdesku" in odpowiedz.text
    assert "Włącz do helpdesku" in odpowiedz.text
    assert 'Przejdź do „Firmy i domeny”' in odpowiedz.text
    assert "Dzwonil, ze drukarka miga na czerwono." in odpowiedz.text
    with SessionLocal() as db:
        assert db.execute(select(Zgloszenie)).first() is None


def test_technik_bez_linku_do_ustawien_superadmina(client, tenant_a):
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    odpowiedz = _zaloz(client, {"tenant_id": tenant_a["id"]})

    assert odpowiedz.status_code == 200
    assert "Superadmin włącza ją" in odpowiedz.text
    assert 'Przejdź do „Firmy i domeny”' not in odpowiedz.text


def test_tablica_laduje_tylko_wlasne_skrypty(client, tenant_a):
    _firma(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    strona = client.get("/helpdesk?widok=tablica").text

    assert "/static/helpdesk_drag.js" in strona
    assert '<script src="http' not in strona


def test_przeciagniecie_zapisuje_status(client, tenant_a):
    _firma(tenant_a["id"])
    zgloszenie_id = _zgloszenie(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    _login(client, "technik@mojadomena.pl", HASLO)

    # Token z pola, ktore czyta helpdesk_drag.js.
    strona = client.get("/helpdesk?widok=tablica").text
    token = strona.split('id="hd-csrf" value="')[1].split('"')[0]
    odpowiedz = client.post(f"/helpdesk/zgloszenie/{zgloszenie_id}/status/ajax", data={
        "csrf_token": token, "stan": STATUS_W_TRAKCIE,
    })

    assert odpowiedz.status_code == 200
    with SessionLocal() as db:
        assert db.get(Zgloszenie, zgloszenie_id).status == STATUS_W_TRAKCIE
