"""Podatnosci na Oracle Linux: wlasny kanal, odmiany pakietow i kilka jader."""
from __future__ import annotations

import bz2

import pytest
from cmdb_server.db import SessionLocal
from cmdb_server.services import cve

UEK = "5.15.0-326.224.5.1.el9uek.x86_64"


def _definicja(numer: int, luka: str, *wersje: tuple[str, str], cvss: str = "7.5/CVSS:3.1/AV:N") -> str:
    kryteria = "".join(
        f'<criteria operator="AND"><criterion comment="{p} is earlier than {w}"/>'
        f'<criterion comment="{p} is signed with the Oracle Linux 9 key"/></criteria>'
        for p, w in wersje)
    return (f'<definition id="oval:com.oracle.elsa:def:{numer}" class="patch"><metadata>'
            f"<title>\nELSA-{numer}: security update (IMPORTANT)\n</title><advisory>"
            f'<severity>IMPORTANT</severity><cve cvss3="{cvss}">{luka}</cve></advisory></metadata>'
            f'<criteria operator="AND"><criterion comment="Oracle Linux 9 is installed"/>'
            f'<criteria operator="OR">{kryteria}</criteria></criteria></definition>')


OVAL = ('<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions>'
        + _definicja(1, "CVE-2026-0001", ("openssl-libs", "1:3.5.8-3.0.1.el9_9"))
        + _definicja(2, "CVE-2026-0001", ("openssl-libs", "2:3.5.8-3.0.1.ksplice1.el9_9"))
        + _definicja(3, "CVE-2026-0002", ("openssl-libs", "10:3.5.8-9.0.1.el9_9_fips"))
        + _definicja(4, "CVE-2026-0003",
                     ("kernel-uek-core", "0:5.15.0-300.1.1.el9uek"),
                     ("kernel-uek-modules", "0:5.15.0-300.1.1.el9uek"),
                     ("kernel-uek-core", "0:5.15.0-999.1.1.el8uek"))
        + _definicja(5, "CVE-2026-0003", ("kernel-uek-core", "0:6.12.0-200.1.1.el9uek"))
        + _definicja(6, "CVE-2026-0004", ("kernel-uek-core", "0:5.15.0-327.1.1.el9uek"),
                     cvss="0.0/CVSS:3.1/AV:L")
        + _definicja(7, "CVE-2026-0005", ("kernel-core", "0:5.14.0-800.1.1.el9_9"))
        + _definicja(8, "CVE-2026-0006", ("bash", "0:5.1.8-12.el9_10"))
        + _definicja(9, "CVE-2026-0007", ("jq", "0:1.6-19.el9_8.2"))
        + _definicja(10, "CVE-2026-0007", ("jq", "0:1.6-21.el9_9"))
        + _definicja(11, "CVE-2026-0005", ("kernel-headers", "0:5.14.0-800.1.1.el9_9"))
        + "</definitions></oval_definitions>")


@pytest.fixture()
def kanal():
    with SessionLocal() as db:
        cve.zapisz_kanal(db, "oracle", "9", cve.wpisy_oracle(bz2.compress(OVAL.encode()), "9"))


def _zbadaj(*pakiety: tuple[str, str, str], kernel: str = UEK) -> dict:
    raport = {
        "os": {"distro_id": "ol", "name": "Oracle Linux Server 9.9", "version": "9.9", "kernel": kernel},
        "software": {"packages": [
            {"name": n, "version": evr.split(":", 1)[1], "evr": evr, "source_package": zrodlo}
            for n, evr, zrodlo in pakiety]},
    }
    with SessionLocal() as db:
        return cve.dopasuj(db, raport)


def _numery(wynik: dict) -> set[str]:
    assert wynik["status"] == cve.STATUS_OK, wynik
    return {p["cve"] for p in wynik["entries"]}


@pytest.mark.parametrize("system", [
    {"distro_id": "ol", "version": "9.9"},
    {"name": "Oracle Linux Server 9.9", "version": "9.9"},
])
def test_rozpoznanie_oracle_linux(system):
    assert cve.wydanie_maszyny({"os": system}) == ("oracle", "9")


def test_starszy_pakiet_jest_podatny(kanal):
    wynik = _zbadaj(("openssl-libs", "1:3.5.8-2.0.1.el9_8", "openssl"))
    assert wynik["source"] == "oracle/9"
    assert _numery(wynik) == {"CVE-2026-0001"}
    pozycja = wynik["entries"][0]
    assert pozycja["fixed_version"] == "1:3.5.8-3.0.1.el9_9"
    assert (pozycja["score_source"], pozycja["base_score"]) == ("Oracle", 7.5)


def test_epoka_ksplice_i_fips_nie_robi_falszywego_alarmu(kanal):
    assert _numery(_zbadaj(("openssl-libs", "1:3.5.8-3.0.1.el9_9", "openssl"))) == set()


def test_pakiet_ksplice_porownywany_z_poprawka_ksplice(kanal):
    assert _numery(_zbadaj(("openssl-libs", "2:3.5.8-2.0.1.ksplice1.el9_8", "openssl"))) == {"CVE-2026-0001"}
    assert _numery(_zbadaj(("openssl-libs", "2:3.5.8-3.0.1.ksplice1.el9_9", "openssl"))) == set()


def test_uek7_nie_jest_porownywany_z_uek8_ani_z_ol8(kanal):
    """Poprawka CVE-2026-0003 w 5.15 jest zainstalowana, w 6.12 - nie dotyczy."""
    wynik = _zbadaj(("kernel-uek-core", "0:5.15.0-326.224.5.1.el9uek", "kernel-uek"))
    assert _numery(wynik) == {"CVE-2026-0004"}
    # 0.0 w kanale znaczy "jeszcze bez oceny".
    assert wynik["entries"][0]["base_score"] is None


def test_stare_i_obce_jadra_na_dysku_nie_sa_podatnoscia(kanal):
    wynik = _zbadaj(
        ("kernel-uek-core", "0:5.15.0-205.149.5.1.el9uek", "kernel-uek"),
        ("kernel-uek-core", "0:6.12.0-100.1.1.el9uek", "kernel-uek"),
        ("kernel-core", "0:5.14.0-741.20.1.el9_9", "kernel"),
        ("kernel-headers", "0:5.14.0-741.20.1.el9_9", "kernel"),
    )
    assert _numery(wynik) == {"CVE-2026-0004"}
    assert wynik["stale_kernel_count"] == 2


def test_dziala_jadro_zgodne_z_red_hatem(kanal):
    wynik = _zbadaj(
        ("kernel-uek-core", "0:5.15.0-205.149.5.1.el9uek", "kernel-uek"),
        ("kernel-core", "0:5.14.0-741.20.1.el9_9", "kernel"),
        kernel="5.14.0-741.20.1.el9_9.x86_64",
    )
    assert _numery(wynik) == {"CVE-2026-0005"}


def test_poprawka_z_nowszego_wydania_to_zwykla_aktualizacja(kanal):
    wynik = _zbadaj(("bash", "0:5.1.8-9.el9", "bash"))
    assert _numery(wynik) == {"CVE-2026-0006"}
    assert wynik["upgrade_count"] == 0 and wynik["fixable_count"] == 1


def test_odswiez_pobiera_kanal_oracle(monkeypatch):
    adresy = []

    def pobierz(adres, walidator, dodatkowe=None):
        adresy.append(adres)
        return bz2.compress(OVAL.encode()), None

    monkeypatch.setattr(cve, "_pobierz_kanal", pobierz)
    with SessionLocal() as db:
        wynik = cve.odswiez(db, {"oracle": {"9"}})
    assert adresy == ["https://linux.oracle.com/security/oval/com.oracle.elsa-ol9.xml.bz2"]
    assert wynik["oracle/9"].endswith("wpisów")


@pytest.mark.parametrize("wersja, podatny", [
    ("0:1.6-19.el9_8.2", False),    # poprawka z linii 9.8, zainstalowana przed przejsciem na 9.9
    ("0:1.6-19.el9_8.1", True),
    ("0:1.6-20.el9", True),         # pakiet z wydania 9.9, jeszcze bez poprawki
    ("0:1.6-21.el9_9", False),
])
def test_pakiet_ze_starszej_linii_z_jej_poprawka(kanal, wersja, podatny):
    assert _numery(_zbadaj(("jq", wersja, "jq"))) == ({"CVE-2026-0007"} if podatny else set())
