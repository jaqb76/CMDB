"""Raport z tekstem, ktorego PostgreSQL nie zapisze, nie moze przepasc w calosci."""
from __future__ import annotations

import json

from cmdb_server.db import SessionLocal
from cmdb_server.models import AssetCurrentReport

from .factories import build_report
from .test_agent_api import enroll


def test_znak_zerowy_w_nazwie_programu_nie_odrzuca_raportu(client, tenant_a):
    token = enroll(client, tenant_a["token"], machine_id="maszyna-0001").json()["agent_token"]
    raport = build_report(machine_id="maszyna-0001")
    raport["software"]["packages"] = [
        {"name": "Autodesk AutoCAD 2027 — polski (Polish)\x00", "version": "26\x00.0"},
        {"name": "Połówka \ud800 pary, cała 😀", "version": "1"},
    ]
    raport["software"]["dodatki\x00"] = {"opis": "a\x00b"}
    for _ in range(2):  # powtorka tego samego raportu tez przechodzi
        odp = client.post(
            "/api/v1/inventory", content=json.dumps(raport),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        assert odp.status_code == 200, odp.text

    with SessionLocal() as db:
        programy = db.query(AssetCurrentReport).one().payload["software"]
    assert [(p["name"], p["version"]) for p in programy["packages"]] == [
        ("Autodesk AutoCAD 2027 — polski (Polish)", "26.0"),
        ("Połówka  pary, cała 😀", "1"),
    ]
    assert programy["dodatki"] == {"opis": "ab"}
