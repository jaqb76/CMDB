"""Ostrzezenie, gdy inna maszyna rejestruje sie z tym samym machine-id."""
from __future__ import annotations

import re

from cmdb_server.db import SessionLocal
from cmdb_server.models import AuditLog
from cmdb_server.services import duplicates
from sqlalchemy import select

from .test_agent_api import enroll
from .test_tenant_isolation import _login

HASLO = "haslo-do-testow-123"


def _ostrzezenia():
    with SessionLocal() as db:
        return db.execute(select(AuditLog).where(
            AuditLog.action == duplicates.AKCJA_DUPLIKAT)).scalars().all()


def test_ponowna_rejestracja_tej_samej_maszyny_nie_ostrzega(client, tenant_a):
    enroll(client, tenant_a["token"], machine_id="linux-mid-1", hostname="mx2.firma.pl")
    # Reinstalacja agenta, nazwa raz pelna, raz krotka, inna wielkosc liter.
    enroll(client, tenant_a["token"], machine_id="linux-mid-1", hostname="MX2")
    assert _ostrzezenia() == []


def test_klon_z_tym_samym_machine_id_zostawia_ostrzezenie(client, tenant_a, make_user):
    asset_id = enroll(client, tenant_a["token"], machine_id="linux-mid-1",
                      hostname="mx2.firma.pl").json()["asset_id"]
    assert enroll(client, tenant_a["token"], machine_id="linux-mid-1",
                  hostname="mx1.firma.pl").status_code == 201

    [wpis] = _ostrzezenia()
    assert wpis.tenant_id == tenant_a["id"]
    assert wpis.detail["asset_id"] == asset_id
    assert wpis.detail["poprzednia_nazwa"] == "mx2.firma.pl"
    assert wpis.detail["nowa_nazwa"] == "mx1.firma.pl"

    make_user(tenant_a["id"], "admin-dup@firma.pl", HASLO)
    _login(client, "admin-dup@firma.pl", HASLO)
    assert "duplikat machine-id" in client.get("/assets").text
    karta = client.get(f"/assets/{asset_id}").text
    assert "Możliwy klon maszyny" in karta and "mx2.firma.pl" in karta
    assert "mx2.firma.pl" in client.get("/duplikaty").text

    # Potwierdzenie zamyka ostrzezenie i zostawia slad w audycie.
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', karta).group(1)
    odp = client.post(f"/assets/{asset_id}/duplikat-sprawdzony",
                      data={"csrf_token": csrf}, follow_redirects=False)
    assert odp.status_code == 303
    assert "Możliwy klon maszyny" not in client.get(f"/assets/{asset_id}").text
    assert "duplikat machine-id" not in client.get("/assets").text
    with SessionLocal() as db:
        potw = db.execute(select(AuditLog).where(
            AuditLog.action == duplicates.AKCJA_SPRAWDZONY)).scalar_one()
        assert potw.actor == "admin-dup@firma.pl"

    # Kolejny klon otwiera ostrzezenie na nowo.
    enroll(client, tenant_a["token"], machine_id="linux-mid-1", hostname="mx3.firma.pl")
    assert "Możliwy klon maszyny" in client.get(f"/assets/{asset_id}").text


def test_ostrzezenie_nie_przecieka_do_innej_firmy(client, tenant_a, tenant_b, make_user):
    asset_id = enroll(client, tenant_a["token"], machine_id="linux-mid-1",
                      hostname="mx2.firma.pl").json()["asset_id"]
    enroll(client, tenant_a["token"], machine_id="linux-mid-1", hostname="mx1.firma.pl")
    with SessionLocal() as db:
        assert duplicates.otwarte(db, tenant_b["id"]) == {}
        assert asset_id in duplicates.otwarte(db, tenant_a["id"])
