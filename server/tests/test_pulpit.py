"""Pulpit: kafelki, wykresy i tabela zasobow."""
from __future__ import annotations

import re
from datetime import timedelta

import pytest
from sqlalchemy import select

from cmdb_server.db import SessionLocal
from cmdb_server.models import ZRODLO_AGENT, ZRODLO_RECZNE, Asset, utcnow

from .test_cve import _pakiet, _raport, kanal_debian  # noqa: F401
from .test_tenant_isolation import _login


def _zasoby(tenant_id: str) -> None:
    teraz = utcnow()
    with SessionLocal() as db:
        db.add_all([
            Asset(tenant_id=tenant_id, machine_id="m1", hostname="srv-nowy", os_family="linux",
                  os_name="Ubuntu 24.04", agent_version="11.10.0", zrodlo=ZRODLO_AGENT, last_seen=teraz),
            Asset(tenant_id=tenant_id, machine_id="m2", hostname="ws-stary", os_family="windows",
                  agent_version="11.9.2", zrodlo=ZRODLO_AGENT, last_seen=teraz - timedelta(days=5)),
            Asset(tenant_id=tenant_id, machine_id="reczne:1", hostname="drukarka-12", typ="drukarka",
                  zrodlo=ZRODLO_RECZNE, last_seen=teraz - timedelta(hours=1)),
        ])
        db.commit()


def test_pulpit_pokazuje_podsumowanie(client, tenant_a, make_user):
    _zasoby(tenant_a["id"])
    make_user(tenant_a["id"], "pulpit@firma.pl", "haslo-do-testow-123")
    _login(client, "pulpit@firma.pl", "haslo-do-testow-123")

    strona = client.get("/").text
    assert "Podsumowanie zasobów" in strona
    assert "Wersje agentów" in strona
    assert "Szybkie filtry" in strona
    # 11.10.0 jest nowsza od 11.9.2, choc tekstowo wypada dalej.
    assert strona.index(">11.10.0<") < strona.index(">11.9.2<")
    assert "Najbardziej podatne maszyny" in strona
    # Wykresy sa w SVG, bez stylow wpisanych w strone (CSP: style-src 'self').
    assert "<svg" in strona
    assert 'style="' not in strona.split('<main class="content">')[1]


def test_pulpit_pokazuje_najbardziej_podatne(client, tenant_a, make_user, kanal_debian):
    from cmdb_server.models import AssetCurrentReport

    with SessionLocal() as db:
        for nazwa, wersja in (("deb-dziurawy", "7.88.1-10+deb12u14"), ("deb-czysty", "7.88.1-10+deb12u16")):
            maszyna = Asset(tenant_id=tenant_a["id"], machine_id=nazwa, hostname=nazwa,
                            os_family="linux", zrodlo=ZRODLO_AGENT)
            db.add(maszyna)
            db.flush()
            db.add(AssetCurrentReport(asset_id=maszyna.id, tenant_id=tenant_a["id"], collected_at=utcnow(),
                                      payload=_raport([_pakiet("curl", wersja)]), payload_hash="x"))
        db.commit()
    make_user(tenant_a["id"], "cve@firma.pl", "haslo-do-testow-123")
    _login(client, "cve@firma.pl", "haslo-do-testow-123")

    strona = client.get("/?odswiez=1").text
    lista = strona.split("Najbardziej podatne maszyny")[1]
    assert "deb-dziurawy" in lista
    assert "#podatnosci" in lista
    assert "deb-czysty" not in lista.split("</table>")[0]
    assert "Sprawdzono 2 maszyn" in lista
    assert "Pakiety do aktualizacji" in lista
    assert '<b title="Zamykane luki CVE: 1">1</b>' in lista


def test_filtr_bez_agenta(client, tenant_a, make_user):
    _zasoby(tenant_a["id"])
    make_user(tenant_a["id"], "filtr@firma.pl", "haslo-do-testow-123")
    _login(client, "filtr@firma.pl", "haslo-do-testow-123")

    lista = client.get("/assets?zrodlo=bez_agenta").text
    assert "drukarka-12" in lista
    assert "srv-nowy" not in lista


def test_przejscie_do_maszyny_innej_firmy_tylko_na_karte(client, tenant_a, make_user):
    make_user(None, "root-pulpit@cmdb.pl", "haslo-do-testow-123")
    _login(client, "root-pulpit@cmdb.pl", "haslo-do-testow-123")

    dobra = client.get("/switch-tenant?slug=firma-a&dalej=/assets/abc-123%23podatnosci",
                       follow_redirects=False)
    assert dobra.headers["location"] == "/assets/abc-123#podatnosci"
    # Dowolny adres zrobilby z tej trasy otwarte przekierowanie.
    for zly in ("https://zly.example/", "//zly.example/", "/admin/konta"):
        odpowiedz = client.get("/switch-tenant", params={"slug": "firma-a", "dalej": zly},
                               follow_redirects=False)
        assert odpowiedz.headers["location"] == "/", zly


@pytest.mark.parametrize(("strona", "cel"), [
    ("/assets", "/assets"),
    ("/assets?q=srv", "/assets"),
    # Karta maszyny nalezy do poprzedniej firmy - zostaje sama lista.
    ("/assets/{maszyna}", "/assets"),
    ("/zmiany", "/zmiany"),
    ("/wiedza", "/wiedza"),
    ("/", "/"),
    ("/konto", "/"),
])
def test_zmiana_firmy_zostaje_na_tej_samej_stronie(
    client, tenant_a, tenant_b, make_user, strona, cel
):
    _zasoby(tenant_a["id"])
    make_user(None, "root-zmiana@cmdb.pl", "haslo-do-testow-123")
    _login(client, "root-zmiana@cmdb.pl", "haslo-do-testow-123")
    client.get(f"/switch-tenant?slug={tenant_a['slug']}")
    with SessionLocal() as db:
        maszyna = db.execute(
            select(Asset.id).where(Asset.tenant_id == tenant_a["id"])
        ).scalars().first()

    html = client.get(strona.format(maszyna=maszyna)).text
    pole = re.search(r'<input type="hidden" name="dalej" value="([^"]*)">', html)
    assert pole and pole.group(1) == cel
    odpowiedz = client.get(
        "/switch-tenant", params={"slug": tenant_b["slug"], "dalej": pole.group(1)},
        follow_redirects=False,
    )
    assert odpowiedz.headers["location"] == cel
    assert client.get(cel).status_code == 200


def test_przeglad_administratora_pokazuje_cala_instalacje(client, tenant_a, make_user):
    _zasoby(tenant_a["id"])
    make_user(None, "root-przeglad@cmdb.pl", "haslo-do-testow-123")
    _login(client, "root-przeglad@cmdb.pl", "haslo-do-testow-123")

    strona = client.get("/admin").text
    assert "Przegląd instalacji" in strona
    assert "Najbardziej podatne maszyny — wszystkie firmy" in strona
    assert "Kopie zapasowe" in strona
    assert "Agenci do aktualizacji" in strona
    assert 'style="' not in strona.split('<main')[1]
