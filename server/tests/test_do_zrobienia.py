"""Lista "Do zrobienia": co na nia trafia, czyje to firmy i odkladanie."""
from __future__ import annotations

from datetime import timedelta

import pytest

from cmdb_server.db import SessionLocal
from cmdb_server.models import (
    STAN_AWARIA,
    Asset,
    AssetCurrentReport,
    MonitorUslugi,
    OdlozonaSprawa,
    PodatnosciFirmy,
    PortalUser,
    Zgloszenie,
    utcnow,
)
from cmdb_server.services import do_zrobienia as dz
from cmdb_server.services import harmonogram

from .test_helpdesk_ui import HASLO, _firma, _technik, _zgloszenie
from .test_tenant_isolation import _extract_csrf, _login


def _maszyna(tenant_id: str, nazwa: str, *, zajete: float = 10, cisza_dni: float = 0,
             start_dni: float = 1) -> str:
    teraz = utcnow()
    with SessionLocal() as db:
        m = Asset(tenant_id=tenant_id, machine_id=f"id-{nazwa}", hostname=nazwa,
                  os_family="windows", os_name="Windows 11",
                  last_seen=teraz - timedelta(days=cisza_dni),
                  facts={"last_boot": (teraz - timedelta(days=start_dni)).strftime("%Y-%m-%dT%H:%M:%SZ")})
        db.add(m)
        db.flush()
        db.add(AssetCurrentReport(
            asset_id=m.id, tenant_id=tenant_id, collected_at=teraz, received_at=teraz, payload_hash="x",
            payload={"hardware": {"storage": {"logical_disks": [
                {"mount": "D:", "used_percent": 1.0, "free_bytes": 10 ** 11, "size_bytes": 10 ** 11},
                {"mount": "C:", "used_percent": zajete, "free_bytes": 10 ** 10, "size_bytes": 10 ** 11},
                {"mount": "E:", "used_percent": None},
            ]}}}))
        db.commit()
        return m.id


def _sprawy(email: str) -> dict[str, dz.Sprawa]:
    with SessionLocal() as db:
        user = db.query(PortalUser).filter_by(email=email).one()
        return {s.klucz: s for s in dz.zbierz(db, user)}


@pytest.fixture
def technik(tenant_a):
    _firma(tenant_a["id"])
    _technik("technik@mojadomena.pl", [tenant_a["id"]])
    return "technik@mojadomena.pl"


def test_maszyny_trafiaja_na_liste(client, tenant_a, technik):
    _maszyna(tenant_a["id"], "ZDROWA")
    uwaga = _maszyna(tenant_a["id"], "PELNA", zajete=91)
    pilna = _maszyna(tenant_a["id"], "ZAPCHANA", zajete=96.8)
    restart = _maszyna(tenant_a["id"], "WIECZNA", start_dni=74.5)
    # Stare dane milczacej maszyny nie daja spraw o dysku ani restarcie.
    cisza = _maszyna(tenant_a["id"], "MILCZY", zajete=99, cisza_dni=16.5, start_dni=90)
    _maszyna(tenant_a["id"], "URLOP", cisza_dni=5)

    sprawy = _sprawy(technik)
    assert set(sprawy) == {f"dysk:{uwaga}", f"dysk:{pilna}", f"restart:{restart}", f"cisza-maszyny:{cisza}"}
    assert [s.pilna for s in sprawy.values()] == [True, False, False, False]
    assert sprawy[f"dysk:{pilna}"].tytul == "Dysk C: prawie pełny na ZAPCHANA"
    assert "74 dni" in sprawy[f"restart:{restart}"].tytul


def test_zgloszenie_daje_jedna_sprawe(client, tenant_a, technik):
    czeka = _zgloszenie(tenant_a["id"], "Drukarka")
    zamkniete = _zgloszenie(tenant_a["id"], "Stare")
    with SessionLocal() as db:
        db.get(Zgloszenie, zamkniete).status = "zamkniete"
        db.commit()

    (sprawa,) = _sprawy(technik).values()
    assert sprawa.klucz.startswith(f"czeka:{czeka}:") and sprawa.pilna
    assert "Drukarka" in sprawa.tytul


def _ustaw(zgloszenie_id: str, **pola) -> None:
    with SessionLocal() as db:
        z = db.get(Zgloszenie, zgloszenie_id)
        for nazwa, wartosc in pola.items():
            setattr(z, nazwa, wartosc)
        db.commit()


def test_zgloszenia_czekajace_na_klienta_sa_pominiete(client, tenant_a, technik):
    from cmdb_server.services import helpdesk

    zgloszenie = _zgloszenie(tenant_a["id"])
    dawno = utcnow() - timedelta(days=9)
    # Bez technika i od dawna cicho - a mimo to ruch nalezy do klienta.
    _ustaw(zgloszenie, status="oczekuje", ostatnia_aktywnosc=dawno)
    assert _sprawy(technik) == {}

    # Odpowiedzielismy, ale zostawilismy "w trakcie": robota jest po naszej stronie.
    with SessionLocal() as db:
        z = db.get(Zgloszenie, zgloszenie)
        wpis = helpdesk.dopisz_wiadomosc(
            db, z, rodzaj="do_klienta", tresc="Sprawdzamy.",
            autor=db.query(PortalUser).filter_by(email=technik).one())
        wpis.wyslano_o = utcnow()
        db.commit()
    _ustaw(zgloszenie, status="w_trakcie", ostatnia_aktywnosc=dawno)
    assert set(_sprawy(technik)) == {f"cisza:{zgloszenie}"}


def test_uslugi_i_luki(client, tenant_a, technik):
    maszyna = _maszyna(tenant_a["id"], "SONDA")
    with SessionLocal() as db:
        wspolne = dict(tenant_id=tenant_a["id"], host="10.0.0.1", port=22, protokol="tcp",
                       ostatni_raport=utcnow())
        db.add(MonitorUslugi(nazwa="Sklep", wykonawca_id=maszyna, stan_dostepnosci=STAN_AWARIA, **wspolne))
        db.add(MonitorUslugi(nazwa="Sierota", stan_dostepnosci=STAN_AWARIA, **wspolne))
        db.add(PodatnosciFirmy(tenant_id=tenant_a["id"], maszyn=9, powazne=5, policzono=utcnow()))
        db.commit()

    tytuly = {s.tytul: s.pilna for s in _sprawy(technik).values()}
    assert tytuly == {
        "Sklep: nie odpowiada": True,
        "Sierota: nikt nie sprawdza": False,
        "5 maszyn z poważnymi lukami do załatania": False,
    }


def test_technik_nie_widzi_cudzych_firm(client, tenant_a, tenant_b, technik):
    _maszyna(tenant_b["id"], "CUDZA", zajete=99)
    _firma(tenant_b["id"], "OBC", ("obca.pl",))
    _zgloszenie(tenant_b["id"], "Cudze zgloszenie")
    assert _sprawy(technik) == {}
    _login(client, technik, HASLO)
    strona = client.get("/do-zrobienia?firma=firma-b").text
    assert "CUDZA" not in strona and "Cudze zgloszenie" not in strona
    assert "Wszystko zrobione" in strona


def test_konto_firmy_nie_dostaje_zgloszen(client, tenant_a, make_user):
    _firma(tenant_a["id"])
    _zgloszenie(tenant_a["id"])
    maszyna = _maszyna(tenant_a["id"], "PELNA", zajete=91)
    make_user(tenant_a["id"], "admin@firma-a.pl", HASLO)
    assert set(_sprawy("admin@firma-a.pl")) == {f"dysk:{maszyna}"}


# --- strona -----------------------------------------------------------------

def test_strona_filtruje_i_prowadzi_do_firmy(client, tenant_a, tenant_b, make_user):
    make_user(None, "szef@mojadomena.pl", HASLO)
    maszyna = _maszyna(tenant_a["id"], "PELNA-A", zajete=96)
    _maszyna(tenant_b["id"], "WIECZNA-B", start_dni=50)
    _login(client, "szef@mojadomena.pl", HASLO)

    strona = client.get("/do-zrobienia").text
    assert "1 pilna sprawa i 1 na później" in strona
    assert "PELNA-A" in strona and "WIECZNA-B" in strona
    assert 'style="' not in strona.split("<main")[-1]
    assert "PELNA-A" not in client.get("/do-zrobienia?firma=firma-b").text
    assert "WIECZNA-B" not in client.get("/do-zrobienia?rodzaj=dyski").text

    cel = f"/switch-tenant?slug=firma-a&dalej=%2Fassets%2F{maszyna}"
    assert cel in strona.replace("&amp;", "&")
    odp = client.get(cel, follow_redirects=False)
    assert odp.headers["location"] == f"/assets/{maszyna}"
    assert client.get(f"/assets/{maszyna}").status_code == 200


def test_odlozenie_dotyczy_jednego_konta_i_da_sie_cofnac(client, tenant_a, technik, make_user):
    klucz = f"dysk:{_maszyna(tenant_a['id'], 'PELNA', zajete=91)}"
    make_user(None, "szef@mojadomena.pl", HASLO)
    _login(client, technik, HASLO)
    csrf = _extract_csrf(client.get("/do-zrobienia").text)
    dane = {"csrf_token": csrf, "klucz": klucz, "dni": "1"}

    assert client.post("/do-zrobienia/odloz", data={**dane, "csrf_token": "zly"}).status_code == 403
    assert client.post("/do-zrobienia/odloz", data={**dane, "klucz": "dysk:zmyslony"}).status_code == 404
    assert client.post("/do-zrobienia/odloz", data={**dane, "dni": "400"}).status_code == 400
    strona = client.post("/do-zrobienia/odloz", data=dane).text
    assert "Wszystko zrobione" in strona and "Cofnij" in strona
    assert "PELNA" in client.get("/do-zrobienia?schowane=1").text

    with SessionLocal() as db:
        wpis = db.query(OdlozonaSprawa).one()
        assert timedelta(0) < wpis.do - utcnow() < timedelta(days=2)
        szef = db.query(PortalUser).filter_by(email="szef@mojadomena.pl").one()
        assert dz.odlozone(db, szef) == {}

    client.post("/do-zrobienia/przywroc", data=dane)
    assert "PELNA" in client.get("/do-zrobienia").text


def test_odlozona_sprawa_wraca_po_terminie(client, tenant_a, technik):
    klucz = f"dysk:{_maszyna(tenant_a['id'], 'PELNA', zajete=91)}"
    with SessionLocal() as db:
        user = db.query(PortalUser).filter_by(email=technik).one()
        db.add(OdlozonaSprawa(user_id=user.id, klucz=klucz, do=utcnow() - timedelta(minutes=1)))
        db.commit()
    _login(client, technik, HASLO)
    assert "PELNA" in client.get("/do-zrobienia").text


def test_petla_podatnosci_liczy_firmy(client, tenant_a, monkeypatch):
    from cmdb_server.services import pulpit

    monkeypatch.setattr(pulpit, "najbardziej_podatne", lambda db, firma, odswiez=False: {
        "wedlug_firmy": {tenant_a["id"]: {"maszyn": 4, "powazne": 2}}, "policzono": utcnow()})
    for _ in range(2):
        harmonogram.przebieg_podatnosci(24, kanaly=False, oceny=False)
    with SessionLocal() as db:
        wpis = db.query(PodatnosciFirmy).one()
        assert (wpis.maszyn, wpis.powazne) == (4, 2)


@pytest.mark.parametrize(("ile", "slowo"), [(1, "a"), (2, "b"), (5, "c"), (12, "c"), (22, "b"), (25, "c")])
def test_odmiana(ile, slowo):
    assert dz.odmiana(ile, "a", "b", "c") == slowo


# --- progi ------------------------------------------------------------------

def test_administrator_ustawia_progi(client, tenant_a, make_user):
    make_user(None, "szef@mojadomena.pl", HASLO)
    dysk = _maszyna(tenant_a["id"], "DYSK", zajete=85)
    _maszyna(tenant_a["id"], "WIECZNA", start_dni=80)
    _maszyna(tenant_a["id"], "MILCZY", zajete=99, cisza_dni=20)
    _login(client, "szef@mojadomena.pl", HASLO)
    assert "/admin/progi" in client.get("/do-zrobienia").text

    strona = client.get("/admin/progi").text
    assert 'value="90"' in strona and 'style="' not in strona.split("<main")[-1]
    dane = {"csrf_token": _extract_csrf(strona), "dysk_uwaga": 80, "dysk_pilne": 85,
            "dni_ciszy_maszyny": 0, "dni_bez_restartu": 0, "dni_ciszy_zgloszenia": 5}

    assert client.post("/admin/progi", data={**dane, "csrf_token": "zly"}).status_code == 403
    for zle in ({"dysk_pilne": 70}, {"dysk_uwaga": 10}, {"dni_bez_restartu": 9999}):
        assert "Progów nie zapisano" in client.post("/admin/progi", data={**dane, **zle}).text
    assert len(_sprawy("szef@mojadomena.pl")) == 2  # dalej domyslne: restart i cisza

    assert "Progi zapisane" in client.post("/admin/progi", data=dane).text
    assert {k: s.pilna for k, s in _sprawy("szef@mojadomena.pl").items()} == {f"dysk:{dysk}": True}
    assert 'value="80"' in client.get("/admin/progi").text
    client.post("/admin/progi", data={**dane, "dysk_uwaga": 86, "dysk_pilne": 90})
    assert _sprawy("szef@mojadomena.pl") == {}


def test_progi_tylko_dla_glownego_administratora(client, tenant_a, technik):
    _login(client, technik, HASLO)
    assert client.get("/admin/progi").status_code == 403
    assert "/admin/progi" not in client.get("/do-zrobienia").text
