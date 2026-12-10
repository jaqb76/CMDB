"""Wydawanie instalatorów agenta po HTTPS.

Sens tej części: postawienie agenta na nowej maszynie nie może wymagać
klonowania repozytorium ani rozdawania poświadczeń do niego. Sprawdzamy przy
tym, że wydawanie plików nie otwiera nowej drogi do cudzych danych.
"""
from __future__ import annotations

import hashlib
import io
import tarfile
from pathlib import Path

import pytest
from cmdb_server.db import SessionLocal
from cmdb_server.models import AgentRelease, EnrollmentToken, utcnow
from cmdb_server.services import pakiet
from sqlalchemy import select

from .test_admin import PLIK_AGENTA, _oznacz_oficjalna, _plik_pe, _superadmin, _wgraj_wersje

PLIK_PROBNY = _plik_pe(wypelniacz=b"wersja probna")


@pytest.fixture()
def paczka(tmp_path, monkeypatch):
    """Paczka źródeł zbudowana z prawdziwych źródeł i wpisana do magazynu wydań.

    Paczka jest pełnoprawnym wydaniem, tak samo jak plik dla Windows - serwer
    wydaje ją według ustawień firmy, a nie wprost z dysku.
    """
    from cmdb_server.config import get_settings

    zrodla = Path(__file__).resolve().parent.parent.parent / "agent"
    if not (zrodla / "cmdb_agent").is_dir():
        pytest.skip("źródła agenta niedostępne")
    katalog = tmp_path / "paczka"
    metadane = pakiet.zbuduj(zrodla, katalog)
    monkeypatch.setattr(pakiet, "katalog_paczki", lambda: katalog)

    with SessionLocal() as db:
        pakiet.zarejestruj(db, metadane, katalog, Path(get_settings().release_dir))
    return metadane


def _naglowek(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# --- skrypt startowy --------------------------------------------------------

def test_skrypt_startowy_jest_publiczny(client):
    """Wymaganie tokenu tutaj oznaczałoby podawanie go dwa razy w jednym
    poleceniu, a w samym skrypcie nie ma nic tajnego."""
    odpowiedz = client.get("/download/install.sh")
    assert odpowiedz.status_code == 200
    assert odpowiedz.text.startswith("#!/usr/bin/env bash")


def test_deinstalatory_sa_wydawane_tak_samo_jak_instalator(client):
    """Kto zainstalował agenta jednym poleceniem, musi umieć go usunąć tak samo.
    Skrypt leżący tylko w repozytorium jest dla obsługi niedostępny."""
    linux = client.get("/download/uninstall-agent.sh")
    assert linux.status_code == 200
    assert linux.text.startswith("#!/usr/bin/env bash")
    assert "--wszystko" in linux.text, "musi dać się skasować także poświadczenie"

    windows = client.get("/download/uninstall-agent.ps1")
    assert windows.status_code == 200
    assert "-RemoveData" in windows.text


def test_skrypty_windows_sa_wydawane_z_bom(client):
    """iwr -OutFile zapisuje bajty bez zmian, a Windows PowerShell 5.1 bez
    BOM czyta skrypt w stronie kodowej systemu - polskie komunikaty
    instalatora rozsypałyby się na każdym polskim Windows."""
    for adres in ("/download/install.ps1", "/download/uninstall-agent.ps1"):
        odpowiedz = client.get(adres)
        assert odpowiedz.status_code == 200
        assert odpowiedz.content.startswith(b"\xef\xbb\xbf"), f"{adres} bez BOM UTF-8"


def test_deinstalator_nie_kasuje_maszyny_w_panelu(client):
    """Zdjęcie agenta i wycofanie zasobu to dwie różne decyzje - skrypt ma
    o tym powiedzieć wprost, żeby nikt nie liczył na sprzątnięcie ewidencji."""
    tresc = client.get("/download/uninstall-agent.sh").text.lower()
    assert "panel" in tresc and "wycofaj" in tresc


def test_skrypt_ma_wpisany_adres_serwera(client):
    """Bez tego użytkownik musiałby podać adres, który właśnie wpisał w curl."""
    tresc = client.get("/download/install.sh").text
    assert "@@ADRES_SERWERA@@" not in tresc, "znacznik nie został podmieniony"
    assert 'SERWER="http' in tresc


def test_adres_z_ustawien_ma_pierwszenstwo(client, monkeypatch):
    """Za proxy adres z żądania jest adresem kontenera, a nie tym, pod którym
    klienci widzą serwer."""
    from cmdb_server.config import get_settings

    monkeypatch.setattr(get_settings(), "public_url", "https://cmdb.firma.pl/")
    tresc = client.get("/download/install.sh").text
    assert 'SERWER="https://cmdb.firma.pl"' in tresc


# --- paczka dla Linuksa -----------------------------------------------------

def test_paczka_wymaga_tokenu_firmowego(client, paczka):
    assert client.get("/download/agent-linux.tar.gz").status_code == 401


def test_paczka_odrzuca_token_agenta(client, tenant_a, paczka):
    """Poświadczenie maszyny służy do raportowania, nie do pobierania plików."""
    rejestracja = client.post(
        "/api/v1/agents/enroll",
        headers=_naglowek(tenant_a["token"]),
        json={
            "machine_id": "maszyna-pobierajaca",
            "identity": {"hostname": "PC", "os_family": "linux", "arch": "aarch64"},
            "agent_version": "0.5.0",
        },
    ).json()
    assert client.get(
        "/download/agent-linux.tar.gz", headers=_naglowek(rejestracja["agent_token"])
    ).status_code == 401


def test_paczka_wydawana_z_tokenem(client, tenant_a, paczka):
    odpowiedz = client.get("/download/agent-linux.tar.gz", headers=_naglowek(tenant_a["token"]))
    assert odpowiedz.status_code == 200
    assert odpowiedz.headers["x-cmdb-sha256"] == paczka["sha256"]
    assert odpowiedz.headers["x-cmdb-version"] == paczka["version"]
    assert hashlib.sha256(odpowiedz.content).hexdigest() == paczka["sha256"], \
        "skrót w nagłówku musi opisywać faktycznie wydany plik"


def test_paczka_zawiera_agenta_i_instalator(client, tenant_a, paczka):
    """Paczka ma się rozpakować do postaci, której oczekuje skrypt startowy."""
    odpowiedz = client.get("/download/agent-linux.tar.gz", headers=_naglowek(tenant_a["token"]))
    with tarfile.open(fileobj=io.BytesIO(odpowiedz.content)) as archiwum:
        nazwy = archiwum.getnames()
        assert "cmdb-agent/packaging/install-agent.sh" in nazwy
        assert "cmdb-agent/packaging/uninstall-agent.sh" in nazwy, (
            "deinstalator jedzie z agentem - bywa potrzebny, gdy maszyna nie ma"
            " już łączności z serwerem")
        assert "cmdb-agent/cmdb_agent/main.py" in nazwy
        assert not any("__pycache__" in nazwa for nazwa in nazwy)
        instalator = archiwum.getmember("cmdb-agent/packaging/install-agent.sh")
        assert instalator.mode & 0o111, "instalator musi być wykonywalny po rozpakowaniu"


def test_pobranie_nie_zuzywa_tokenu(client, tenant_a, paczka):
    """Licznik użyć liczy zarejestrowane maszyny. Pobranie pliku maszyna może
    powtórzyć kilka razy, zanim instalacja się powiedzie - wliczanie tego
    zafałszowałoby obraz floty."""
    def licznik() -> int:
        with SessionLocal() as db:
            return db.execute(
                select(EnrollmentToken.use_count).where(
                    EnrollmentToken.tenant_id == tenant_a["id"]
                )
            ).scalar_one()

    przed = licznik()
    for _ in range(3):
        client.get("/download/agent-linux.tar.gz", headers=_naglowek(tenant_a["token"]))
    assert licznik() == przed


def test_wycofany_token_nie_pobierze(client, tenant_a, paczka):
    with SessionLocal() as db:
        token = db.execute(
            select(EnrollmentToken).where(EnrollmentToken.tenant_id == tenant_a["id"])
        ).scalar_one()
        token.revoked_at = utcnow()
        db.commit()

    assert client.get(
        "/download/agent-linux.tar.gz", headers=_naglowek(tenant_a["token"])
    ).status_code == 401


def test_brak_paczki_daje_czytelny_blad(client, tenant_a):
    """Instalacja ma powiedzieć, co jest nie tak, a nie wywalić się błędem 500.
    Bez fixture "paczka" w magazynie nie ma żadnego wydania dla Linuksa."""
    odpowiedz = client.get("/download/agent-linux.tar.gz", headers=_naglowek(tenant_a["token"]))
    assert odpowiedz.status_code == 503
    assert "nie została przygotowana" in odpowiedz.json()["detail"]


# --- agent dla Windows ------------------------------------------------------

def test_windows_wydaje_wersje_obowiazujaca_firme(client, tenant_a, make_user):
    csrf = _superadmin(client, make_user)
    _wgraj_wersje(client, csrf, "0.5.0", PLIK_AGENTA, "windows")
    with SessionLocal() as db:
        wydanie = db.execute(select(AgentRelease.id)).scalar_one()
    _oznacz_oficjalna(client, csrf, wydanie)

    odpowiedz = client.get("/download/agent-windows.exe", headers=_naglowek(tenant_a["token"]))
    assert odpowiedz.status_code == 200
    assert odpowiedz.headers["x-cmdb-version"] == "0.5.0"
    assert odpowiedz.content == PLIK_AGENTA


def test_windows_bez_ustawionej_wersji_zwraca_404(client, tenant_a):
    assert client.get(
        "/download/agent-windows.exe", headers=_naglowek(tenant_a["token"])
    ).status_code == 404


def test_firma_dostaje_swoja_wersje_a_nie_cudza(client, tenant_a, tenant_b, make_user):
    """Wersja próbna ustawiona jednej firmie nie może wyciec do drugiej."""
    csrf = _superadmin(client, make_user)
    _wgraj_wersje(client, csrf, "0.5.0", PLIK_AGENTA, "windows")
    _wgraj_wersje(client, csrf, "0.6.0-beta", PLIK_PROBNY, "windows")

    with SessionLocal() as db:
        oficjalna = db.execute(
            select(AgentRelease.id).where(AgentRelease.version == "0.5.0")
        ).scalar_one()
        probna = db.execute(
            select(AgentRelease.id).where(AgentRelease.version == "0.6.0-beta")
        ).scalar_one()
    _oznacz_oficjalna(client, csrf, oficjalna)

    client.post(
        f"/admin/tenants/{tenant_a['id']}/upgrade",
        data={
            "zakres": "firma",
            "os_family": "windows",
            "release_id": probna,
            "csrf_token": csrf,
            "powrot": "/admin/wersje",
        },
        follow_redirects=False,
    )

    wersja_a = client.get(
        "/download/agent-windows.exe", headers=_naglowek(tenant_a["token"])
    ).headers["x-cmdb-version"]
    wersja_b = client.get(
        "/download/agent-windows.exe", headers=_naglowek(tenant_b["token"])
    ).headers["x-cmdb-version"]

    assert wersja_a == "0.6.0-beta"
    assert wersja_b == "0.5.0", "firma bez własnego ustawienia zostaje na oficjalnej"


# --- wymuszenie HTTPS -------------------------------------------------------

def test_zadanie_z_tokenem_po_http_jest_odrzucane(client, tenant_a, paczka, monkeypatch):
    """Nie przekierowujemy, tylko odmawiamy.

    Nagłówek doszedł już po czystym HTTP, więc token wyciekł. Przekierowanie
    niczego by nie uratowało - jedynie ukryło problem przed użytkownikiem,
    któremu należy się informacja, że musi ten token wymienić.
    """
    from cmdb_server.config import get_settings

    monkeypatch.setattr(get_settings(), "require_https", True)
    odpowiedz = client.get(
        "/download/agent-linux.tar.gz",
        headers={**_naglowek(tenant_a["token"]), "X-Forwarded-Proto": "http"},
        follow_redirects=False,
    )
    assert odpowiedz.status_code == 403
    assert odpowiedz.json()["detail"] == "wymagane połączenie HTTPS"


def test_skrypt_bez_tokenu_po_http_jest_przekierowywany(client, monkeypatch):
    """Sam skrypt nie niesie sekretu, więc tu przekierowanie jest w porządku
    i pozwala działać wywołaniu curl -L."""
    from cmdb_server.config import get_settings

    monkeypatch.setattr(get_settings(), "require_https", True)
    odpowiedz = client.get(
        "/download/install.sh",
        headers={"X-Forwarded-Proto": "http"},
        follow_redirects=False,
    )
    assert odpowiedz.status_code == 308
    assert odpowiedz.headers["location"].startswith("https://")


# --- powtarzalność paczki ---------------------------------------------------

def test_paczka_jest_deterministyczna(tmp_path):
    """Te same źródła muszą dawać ten sam skrót.

    Inaczej każde przebudowanie zmieniałoby SHA-256 i nie dałoby się
    stwierdzić, czy paczka faktycznie się zmieniła.
    """
    zrodla = Path(__file__).resolve().parent.parent.parent / "agent"
    if not (zrodla / "cmdb_agent").is_dir():
        pytest.skip("źródła agenta niedostępne")

    pierwsza = pakiet.zbuduj(zrodla, tmp_path / "a")
    druga = pakiet.zbuduj(zrodla, tmp_path / "b")

    assert pierwsza["sha256"] == druga["sha256"]
    assert (tmp_path / "a" / pakiet.NAZWA_ARCHIWUM).read_bytes() == \
           (tmp_path / "b" / pakiet.NAZWA_ARCHIWUM).read_bytes()


def test_wersja_paczki_pochodzi_ze_zrodel(tmp_path):
    """Żeby nie trzeba jej było nigdzie wpisywać ręcznie."""
    zrodla = tmp_path / "agent"
    (zrodla / "cmdb_agent").mkdir(parents=True)
    (zrodla / "packaging").mkdir()
    (zrodla / "cmdb_agent" / "__init__.py").write_text(
        '__version__ = "9.9.9"\n', encoding="utf-8"
    )
    (zrodla / "packaging" / "install-agent.sh").write_text("#!/bin/sh\n", encoding="utf-8")

    metadane = pakiet.zbuduj(zrodla, tmp_path / "cel")
    assert metadane["version"].startswith("9.9.9+src.")
    # Zainstalowany agent zgłosi dokładnie ten numer - jest wpisany w paczkę.
    assert pakiet.sprawdz_paczke(pakiet.sciezka_archiwum(tmp_path / "cel")) == metadane["version"]


def test_wersja_z_ci_zostaje_bez_skrotu(tmp_path):
    """Publikacja porównuje numer paczki z numerem wydania nadanym przez CI."""
    zrodla = tmp_path / "agent"
    (zrodla / "cmdb_agent").mkdir(parents=True)
    (zrodla / "packaging").mkdir()
    (zrodla / "cmdb_agent" / "__init__.py").write_text(
        '__version__ = "0.6.124+1"\n', encoding="utf-8"
    )
    (zrodla / "packaging" / "install-agent.sh").write_text("#!/bin/sh\n", encoding="utf-8")

    metadane = pakiet.zbuduj(zrodla, tmp_path / "cel")
    assert metadane["version"] == "0.6.124+1"
    assert pakiet.sprawdz_paczke(pakiet.sciezka_archiwum(tmp_path / "cel")) == "0.6.124+1"


def test_zmiana_kodu_agenta_daje_nowa_wersje(tmp_path):
    """Bez tego nowy kod wchodził pod starym numerem i nikt się nie aktualizował."""
    zrodla = tmp_path / "agent"
    (zrodla / "cmdb_agent").mkdir(parents=True)
    (zrodla / "packaging").mkdir()
    (zrodla / "cmdb_agent" / "__init__.py").write_text('__version__ = "9.9.9"\n', encoding="utf-8")
    (zrodla / "packaging" / "install-agent.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    pierwsza = pakiet.zbuduj(zrodla, tmp_path / "a")["version"]
    assert pakiet.zbuduj(zrodla, tmp_path / "b")["version"] == pierwsza
    (zrodla / "cmdb_agent" / "nutanix.py").write_text("X = 1\n", encoding="utf-8")
    assert pakiet.zbuduj(zrodla, tmp_path / "c")["version"] != pierwsza


def test_katalog_bez_zrodel_zglasza_czytelny_blad(tmp_path):
    with pytest.raises(pakiet.BrakZrodel):
        pakiet.zbuduj(tmp_path / "nie-ma-tu-agenta", tmp_path / "cel")


# --- strona w panelu --------------------------------------------------------

def _zaloguj_do_firmy(client, make_user, tenant):
    make_user(tenant["id"], "admin@firma-a.pl", "haslo-do-testow-123")
    from .test_tenant_isolation import _login

    _login(client, "admin@firma-a.pl", "haslo-do-testow-123")


def test_strona_pokazuje_gotowe_polecenie(client, tenant_a, make_user, paczka):
    _zaloguj_do_firmy(client, make_user, tenant_a)
    strona = client.get("/pobierz")
    assert strona.status_code == 200
    assert "/download/install.sh" in strona.text
    assert paczka["version"] in strona.text
    assert paczka["sha256"] in strona.text


def test_strona_nie_wypisuje_tokenu(client, tenant_a, make_user, paczka):
    """W bazie są wyłącznie skróty tokenów - strona nie ma skąd go wziąć
    i nie może udawać, że ma."""
    _zaloguj_do_firmy(client, make_user, tenant_a)
    strona = client.get("/pobierz")
    assert tenant_a["token"] not in strona.text
    assert "TWOJ_TOKEN" in strona.text


def test_strona_wymaga_zalogowania(client):
    odpowiedz = client.get("/pobierz", follow_redirects=False)
    assert odpowiedz.status_code in (302, 303, 307)
    assert "/login" in odpowiedz.headers["location"]


def test_strona_mowi_wprost_gdy_brak_paczki(client, tenant_a, make_user, tmp_path, monkeypatch):
    """Lepiej napisać, że paczki nie ma, niż pokazać polecenie, które zwróci błąd."""
    monkeypatch.setattr(pakiet, "katalog_paczki", lambda: tmp_path / "pusto")
    _zaloguj_do_firmy(client, make_user, tenant_a)
    strona = client.get("/pobierz")
    assert strona.status_code == 200
    assert "nie przygotowano paczki" in strona.text


# --- zakończenia linii ------------------------------------------------------
#
# Na Windows git domyślnie wystawia w kopii roboczej CRLF. Paczka budowana jest
# wprost z plików na dysku, więc bez normalizacji na maszynę docelowa trafiałby
# skrypt, którego pierwsza linia kończy się znakiem powrotu karetki - a Linux
# szuka wtedy interpretera o nazwie "bash" z tym znakiem i odmawia startu.

def _z_crlf(dane: bytes) -> bytes:
    return dane.replace(chr(10).encode(), (chr(13) + chr(10)).encode())


def test_paczka_ma_skrypty_z_zakonczeniami_lf(client, tenant_a, paczka):
    odpowiedz = client.get("/download/agent-linux.tar.gz", headers=_naglowek(tenant_a["token"]))
    with tarfile.open(fileobj=io.BytesIO(odpowiedz.content)) as archiwum:
        skrypt = archiwum.extractfile("cmdb-agent/packaging/install-agent.sh").read()

    assert chr(13).encode() not in skrypt, "skrypt z CRLF nie uruchomi się na Linuksie"
    assert skrypt.startswith(b"#!/usr/bin/env bash" + chr(10).encode())


def test_zrodla_z_crlf_daja_paczke_z_lf(tmp_path):
    """Sedno zabezpieczenia: nawet gdy kopia robocza ma CRLF, paczka ma LF."""
    zrodla = tmp_path / "agent"
    (zrodla / "cmdb_agent").mkdir(parents=True)
    (zrodla / "packaging").mkdir()
    (zrodla / "cmdb_agent" / "__init__.py").write_text(
        '__version__ = "1.0.0"\n', encoding="utf-8"
    )
    (zrodla / "packaging" / "install-agent.sh").write_bytes(
        _z_crlf(b"#!/usr/bin/env bash\necho gotowe\n")
    )

    katalog = tmp_path / "cel"
    pakiet.zbuduj(zrodla, katalog)

    with tarfile.open(pakiet.sciezka_archiwum(katalog)) as archiwum:
        skrypt = archiwum.extractfile("cmdb-agent/packaging/install-agent.sh").read()
    assert skrypt == b"#!/usr/bin/env bash\necho gotowe\n"


def test_wydawany_skrypt_startowy_ma_lf(client):
    """Ten sam problem dotyczy skryptu wydawanego pod /download/install.sh."""
    tresc = client.get("/download/install.sh").content
    assert chr(13).encode() not in tresc


def test_skrypty_w_repozytorium_maja_lf():
    """Wychwytuje przypadkowe zapisanie skryptu z CRLF - np. edytorem
    ustawionym na zakończenia windowsowe."""
    korzen = Path(__file__).resolve().parent.parent.parent
    winne = [
        sciezka.relative_to(korzen).as_posix()
        for sciezka in korzen.rglob("*.sh")
        if ".git" not in sciezka.parts and chr(13).encode() in sciezka.read_bytes()
    ]
    assert not winne, f"skrypty z CRLF nie zadziałają na Linuksie: {winne}"


# --- paczka źródeł jako pełnoprawne wydanie ---------------------------------
#
# O to chodziło: jedna paczka obsługuje każdą architekturę (agent stoi na samej
# bibliotece standardowej), a mimo to podlega tym samym regułom co plik dla
# Windows - wersji aktywnej i wersji próbnej per firma.

def _wydanie_zrodel(wersja: str = "0.9.9"):
    """Wpisuje do magazynu dodatkową paczkę źródeł o wskazanej wersji."""
    import hashlib
    from cmdb_server.config import get_settings
    from cmdb_server.models import AgentRelease

    katalog = Path(get_settings().release_dir)
    katalog.mkdir(parents=True, exist_ok=True)
    tresc = f"paczka {wersja}".encode()
    odcisk = hashlib.sha256(tresc).hexdigest()
    (katalog / f"linux-zrodla-{odcisk}.tar.gz").write_bytes(tresc)

    with SessionLocal() as db:
        wydanie = AgentRelease(
            version=wersja, os_family="linux", arch=pakiet.ARCH_ZRODLA,
            filename=f"cmdb-agent-{wersja}.tar.gz",
            storage_name=f"linux-zrodla-{odcisk}.tar.gz",
            sha256=odcisk, size_bytes=len(tresc), created_by="test",
        )
        db.add(wydanie)
        db.commit()
        return wydanie.id


def test_paczka_pasuje_do_kazdej_architektury(client, tenant_a, paczka, make_user):
    """Sedno wyboru: jedna paczka dla Raspberry Pi i dla serwera x86.
    Wymaganie zgodności architektury odcięłoby ją od wszystkich maszyn."""
    csrf = _superadmin(client, make_user)
    with SessionLocal() as db:
        wydanie = db.execute(
            select(AgentRelease.id).where(AgentRelease.arch == pakiet.ARCH_ZRODLA)
        ).scalar_one()
    _oznacz_oficjalna(client, csrf, wydanie)

    for maszyna, arch in (("pi-aarch64-001", "aarch64"), ("serwer-x86-001", "x86_64")):
        token = client.post(
            "/api/v1/agents/enroll",
            headers=_naglowek(tenant_a["token"]),
            json={"machine_id": maszyna,
                  "identity": {"hostname": maszyna, "os_family": "linux", "arch": arch},
                  "agent_version": "0.1.0"},
        ).json()["agent_token"]

        oferta = client.get("/api/v1/agent/version", headers=_naglowek(token)).json()
        assert oferta["available"] is True, f"{arch} nie dostał paczki"
        assert oferta["kind"] == "zrodla"


def test_oferta_mowi_czym_jest_wydanie(client, tenant_a, make_user):
    """Podmiana katalogu plikiem wykonywalnym - albo odwrotnie - zostawiłaby
    maszynę bez działającego agenta. Agent musi wiedzieć, co pobiera."""
    csrf = _superadmin(client, make_user)
    _wgraj_wersje(client, csrf, "0.5.0", PLIK_AGENTA, "windows")
    with SessionLocal() as db:
        wydanie = db.execute(
            select(AgentRelease.id).where(AgentRelease.os_family == "windows")
        ).scalar_one()
    _oznacz_oficjalna(client, csrf, wydanie)

    token = client.post(
        "/api/v1/agents/enroll",
        headers=_naglowek(tenant_a["token"]),
        json={"machine_id": "stacja-windows-01",
              "identity": {"hostname": "WIN-01", "os_family": "windows", "arch": "amd64"},
              "agent_version": "0.1.0"},
    ).json()["agent_token"]

    assert client.get("/api/v1/agent/version", headers=_naglowek(token)).json()["kind"] == "plik"


def test_wersja_probna_dziala_takze_dla_linuksa(client, tenant_a, tenant_b, paczka, make_user):
    csrf = _superadmin(client, make_user)
    with SessionLocal() as db:
        oficjalna = db.execute(
            select(AgentRelease.id).where(AgentRelease.arch == pakiet.ARCH_ZRODLA)
        ).scalar_one()
    _oznacz_oficjalna(client, csrf, oficjalna)
    probna = _wydanie_zrodel("0.9.9")

    client.post(
        f"/admin/tenants/{tenant_a['id']}/upgrade",
        data={"zakres": "firma", "os_family": "linux", "release_id": probna,
              "csrf_token": csrf, "powrot": "/admin/wersje"},
        follow_redirects=False,
    )

    wersja_a = client.get(
        "/download/agent-linux.tar.gz", headers=_naglowek(tenant_a["token"])
    ).headers["x-cmdb-version"]
    wersja_b = client.get(
        "/download/agent-linux.tar.gz", headers=_naglowek(tenant_b["token"])
    ).headers["x-cmdb-version"]

    assert wersja_a == "0.9.9"
    assert wersja_b == paczka["version"], "firma bez własnego ustawienia zostaje na oficjalnej"


def test_wgranie_paczki_przez_panel(client, make_user, tmp_path):
    """Paczkę można wgrać tak samo jak plik dla Windows - rozpoznajemy ją po
    zawartości, a nie po nazwie pliku."""
    zrodla = Path(__file__).resolve().parent.parent.parent / "agent"
    if not (zrodla / "cmdb_agent").is_dir():
        pytest.skip("źródła agenta niedostępne")
    katalog = tmp_path / "budowa"
    metadane = pakiet.zbuduj(zrodla, katalog)
    zawartosc = pakiet.sciezka_archiwum(katalog).read_bytes()

    csrf = _superadmin(client, make_user)
    odpowiedz = client.post(
        "/admin/releases",
        data={"version": "", "os_family": "linux", "notes": "", "csrf_token": csrf},
        files={"plik": ("cmdb-agent.tar.gz", io.BytesIO(zawartosc), "application/gzip")},
        follow_redirects=False,
    )
    assert odpowiedz.status_code == 303, odpowiedz.text

    with SessionLocal() as db:
        wydanie = db.execute(
            select(AgentRelease).where(AgentRelease.arch == pakiet.ARCH_ZRODLA)
        ).scalar_one()
    assert wydanie.version == metadane["version"]
    assert wydanie.storage_name.endswith(".tar.gz")


def test_obce_archiwum_jest_odrzucane(client, make_user):
    """Sprawdzamy zawartość, bo maszyna docelowa dostanie dokładnie to,
    co tu wpuścimy."""
    import tarfile as tar_mod

    bufor = io.BytesIO()
    with tar_mod.open(fileobj=bufor, mode="w:gz") as tar:
        dane = b"cokolwiek"
        info = tar_mod.TarInfo("obcy/plik.txt")
        info.size = len(dane)
        tar.addfile(info, io.BytesIO(dane))

    csrf = _superadmin(client, make_user)
    odpowiedz = client.post(
        "/admin/releases",
        data={"version": "0.1.0", "os_family": "linux", "notes": "", "csrf_token": csrf},
        files={"plik": ("obce.tar.gz", io.BytesIO(bufor.getvalue()), "application/gzip")},
        follow_redirects=False,
    )
    assert odpowiedz.status_code == 400
    assert "paczka źródeł agenta" in odpowiedz.text


# --- sprawdzenie żywotności -------------------------------------------------

def test_health_dziala_po_http_mimo_wymogu_https(client, monkeypatch):
    """Docker odpytuje ten endpoint po HTTP z wnętrza kontenera, przed nginx.

    Gdy podlegał wymogowi HTTPS, każde sprawdzenie kończyło się kodem 403
    i kontener był na zawsze uznawany za niesprawny - mimo że serwer działał.
    """
    from cmdb_server.config import get_settings

    monkeypatch.setattr(get_settings(), "require_https", True)
    odpowiedz = client.get(
        "/api/v1/health",
        headers={"X-Forwarded-Proto": "http"},
        follow_redirects=False,
    )
    assert odpowiedz.status_code == 200
    assert odpowiedz.json()["status"] == "ok"


def test_pozostale_api_nadal_wymaga_https(client, tenant_a, monkeypatch):
    """Zwolnienie dotyczy wyłącznie żywotności - reszta API niesie tokeny."""
    from cmdb_server.config import get_settings

    monkeypatch.setattr(get_settings(), "require_https", True)
    odpowiedz = client.get(
        "/api/v1/agent/version",
        headers={"Authorization": f"Bearer {tenant_a['token']}",
                 "X-Forwarded-Proto": "http"},
        follow_redirects=False,
    )
    assert odpowiedz.status_code == 403


# --- obraz produkcyjny ------------------------------------------------------
#
# W obrazie produkcyjnym nie ma źródeł agenta - paczka jest budowana przy
# tworzeniu obrazu i tylko leży na dysku. Rejestracja jej jako wydania musi
# się mimo to odbyć, inaczej instalacja jednym poleceniem zwraca 503.

def _paczka_bez_zrodel(tmp_path, monkeypatch):
    """Odtwarza układ z obrazu: paczka jest, źródeł nie ma."""
    from cmdb_server.config import get_settings

    zrodla = Path(__file__).resolve().parent.parent.parent / "agent"
    if not (zrodla / "cmdb_agent").is_dir():
        pytest.skip("źródła agenta niedostępne")
    katalog = tmp_path / "agent-pakiet"
    metadane = pakiet.zbuduj(zrodla, katalog)
    monkeypatch.setattr(pakiet, "katalog_paczki", lambda: katalog)
    monkeypatch.setattr(get_settings(), "agent_source_dir", "")
    return metadane


def test_paczka_z_obrazu_jest_rejestrowana(client, tmp_path, monkeypatch):
    from cmdb_server.config import get_settings
    from cmdb_server.main import _odswiez_paczke_agenta

    metadane = _paczka_bez_zrodel(tmp_path, monkeypatch)
    _odswiez_paczke_agenta(get_settings())

    with SessionLocal() as db:
        wydanie = db.execute(
            select(AgentRelease).where(AgentRelease.arch == pakiet.ARCH_ZRODLA)
        ).scalar_one()
    assert wydanie.version == metadane["version"]


def test_instalacja_dziala_na_swiezym_serwerze(client, tenant_a, tmp_path, monkeypatch):
    """Sedno: świeżo postawiony serwer musi wydać agenta bez żadnych kroków
    ręcznych. Wcześniej zwracał 503, bo paczka leżała na dysku niewpisana."""
    from cmdb_server.config import get_settings
    from cmdb_server.main import _odswiez_paczke_agenta

    _paczka_bez_zrodel(tmp_path, monkeypatch)
    _odswiez_paczke_agenta(get_settings())

    odpowiedz = client.get(
        "/download/agent-linux.tar.gz", headers=_naglowek(tenant_a["token"])
    )
    assert odpowiedz.status_code == 200, odpowiedz.text


def test_ponowny_start_nie_dubluje_wydania(client, tmp_path, monkeypatch):
    from cmdb_server.config import get_settings
    from cmdb_server.main import _odswiez_paczke_agenta

    _paczka_bez_zrodel(tmp_path, monkeypatch)
    _odswiez_paczke_agenta(get_settings())
    _odswiez_paczke_agenta(get_settings())

    with SessionLocal() as db:
        ile = len(db.execute(
            select(AgentRelease).where(AgentRelease.arch == pakiet.ARCH_ZRODLA)
        ).scalars().all())
    assert ile == 1


# --- instalacja na Windows --------------------------------------------------
#
# Pod /download/agent-windows.exe leży SAM AGENT, bo to jego podmienia
# samoaktualizacja. Uruchomiony wprost wypisuje tylko składnie i nie instaluje
# niczego - Windows potrzebuje więc własnego skryptu startowego, tak jak Linux.

def test_skrypt_startowy_windows_jest_publiczny(client):
    odpowiedz = client.get("/download/install.ps1")
    assert odpowiedz.status_code == 200
    assert "param(" in odpowiedz.text


def test_skrypt_windows_ma_wpisany_adres_serwera(client):
    tresc = client.get("/download/install.ps1").text
    assert "@@ADRES_SERWERA@@" not in tresc, "znacznik nie został podmieniony"
    assert '$Server = "http' in tresc


def test_wlasciwy_instalator_windows_jest_wydawany(client):
    """Skrypt startowy pobiera go z serwera, więc musi być osiągalny."""
    odpowiedz = client.get("/download/install-agent.ps1")
    assert odpowiedz.status_code == 200
    assert "ServerUrl" in odpowiedz.text
    assert "AgentExe" in odpowiedz.text


def test_skrypt_windows_sprawdza_skrot_pobranego_agenta(client):
    """Bez tego uszkodzony plik zostałby zainstalowany jako agent."""
    tresc = client.get("/download/install.ps1").text
    assert "X-CMDB-SHA256" in tresc
    assert "Get-FileHash" in tresc


def test_skrypt_windows_wymusza_tls12(client):
    """PowerShell 5.1 negocjuje domyślnie TLS 1.0, którego serwer nie przyjmie."""
    assert "Tls12" in client.get("/download/install.ps1").text


def test_brakujacy_skrypt_daje_czytelny_blad(client, monkeypatch):
    from cmdb_server.api import download

    monkeypatch.setattr(download, "KATALOG_BOOTSTRAP", Path("/nie/ma/takiego"))
    monkeypatch.setattr(download, "_skrypt", download._skrypt.__wrapped__
                        if hasattr(download._skrypt, "__wrapped__") else download._skrypt)
    # Podmieniamy wszystkie miejsca, w których skrypt mógłby leżeć.
    monkeypatch.setattr(Path, "read_text", lambda self, **kw: (_ for _ in ()).throw(OSError()))
    odpowiedz = client.get("/download/install.ps1")
    assert odpowiedz.status_code == 503
    assert "niedostępny" in odpowiedz.json()["detail"]


# --- rejestracja paczki: powtórzenia i wyścig -------------------------------
#
# Funkcje wykonuje każdy proces roboczy przy starcie. Na PostgreSQL z czterema
# procesami kończyło się to błędem "duplicate key value violates unique
# constraint uq_release_version_os_arch" i kontener nie wstawał.

def test_przebudowana_paczka_o_tej_samej_wersji_nie_wywala_startu(tmp_path, monkeypatch):
    """Ograniczenie unikalności obejmuje wersje, nie skrót. Szukanie po skrócie
    nie znajdowało wpisu i próba wstawienia kończyła się błędem."""
    from cmdb_server.config import get_settings

    zrodla = Path(__file__).resolve().parent.parent.parent / "agent"
    if not (zrodla / "cmdb_agent").is_dir():
        pytest.skip("źródła agenta niedostępne")

    katalog = tmp_path / "paczka"
    metadane = pakiet.zbuduj(zrodla, katalog)
    wydania = Path(get_settings().release_dir)

    with SessionLocal() as db:
        pakiet.zarejestruj(db, metadane, katalog, wydania)

    # Ta sama wersja, inna zawartość - dokładnie sytuacja po zmianie w agencie
    # bez podbicia numeru.
    przebudowana = dict(metadane, sha256="b" * 64, size_bytes=metadane["size_bytes"] + 1)
    with SessionLocal() as db:
        wydanie = pakiet.zarejestruj(db, przebudowana, katalog, wydania)

    assert wydanie.sha256 == "b" * 64, "wpis musi opisywać plik, który faktycznie wydajemy"
    with SessionLocal() as db:
        ile = len(db.execute(
            select(AgentRelease).where(AgentRelease.arch == pakiet.ARCH_ZRODLA)
        ).scalars().all())
    assert ile == 1


def test_kolizja_miedzy_procesami_nie_jest_bledem(tmp_path, monkeypatch):
    """Cztery procesy robocze sprawdzają i wstawiają równocześnie. Wygrywa
    jeden, pozostałe mają dostać istniejący wiersz, a nie wyjątek."""
    from sqlalchemy.exc import IntegrityError

    from cmdb_server.config import get_settings
    from cmdb_server.models import AgentRelease as Wydanie

    zrodla = Path(__file__).resolve().parent.parent.parent / "agent"
    if not (zrodla / "cmdb_agent").is_dir():
        pytest.skip("źródła agenta niedostępne")
    katalog = tmp_path / "paczka"
    metadane = pakiet.zbuduj(zrodla, katalog)
    wydania = Path(get_settings().release_dir)

    # Pierwszy proces zdążył przed nami: wiersz powstaje już po naszym
    # sprawdzeniu, a przed naszym zapisem.
    with SessionLocal() as db:
        pierwszy = True

        class _Sesja:
            def __init__(self, prawdziwa):
                self._db = prawdziwa

            def execute(self, *a, **kw):
                return self._db.execute(*a, **kw)

            def add(self, obiekt):
                self._db.add(obiekt)

            def rollback(self):
                self._db.rollback()

            def commit(self):
                nonlocal pierwszy
                if pierwszy:
                    pierwszy = False
                    self._db.rollback()
                    with SessionLocal() as inny:
                        pakiet.zarejestruj(inny, metadane, katalog, wydania)
                    raise IntegrityError("duplicate key", None, Exception())
                self._db.commit()

        wynik = pakiet.zarejestruj(_Sesja(db), metadane, katalog, wydania)

    assert wynik is not None, "przegrany wyścig ma zwrócić istniejący wpis"
    assert wynik.version == metadane["version"]


# --- wariant z ikoną w zasobniku --------------------------------------------
#
# Instalacja z serwera pobierała wyłącznie agenta do katalogu tymczasowego,
# a instalator szuka ikony OBOK niego - więc nic jej tam nie kładło i ikona
# nigdy nie była instalowana. Dokumentacja mówiła "kopiuje ją, jeśli leży
# obok", co było prawda, tylko udokumentowana droga gwarantowała, że nie leży.

def _plik_gui(maszyna: int = 0x8664) -> bytes:
    """Plik PE oznaczony jako program okienkowy (podsystem 2)."""
    from cmdb_server.services import architektura

    trzon = bytearray(b"MZ" + bytes(0x3E))
    trzon[0x3C:0x40] = (0x40).to_bytes(4, "little")
    ogon = bytearray(b"PE" + bytes(2) + maszyna.to_bytes(2, "little") + bytes(200))
    # Pole Subsystem leży 68 bajtów za nagłówkiem COFF.
    pozycja = 4 + 20 + 68
    ogon[pozycja:pozycja + 2] = architektura.PE_GUI.to_bytes(2, "little")
    return bytes(trzon) + bytes(ogon) + b"wariant z ikona" * 20


def test_podsystem_odroznia_ikone_od_agenta():
    """Czytamy nagłówek, nie nazwę pliku: nazwę da się zmienić, a wgrywający
    może się pomylić."""
    import tempfile
    from cmdb_server.services import architektura

    with tempfile.TemporaryDirectory() as katalog:
        okienkowy = Path(katalog) / "tray.exe"
        konsolowy = Path(katalog) / "agent.exe"
        okienkowy.write_bytes(_plik_gui())
        konsolowy.write_bytes(PLIK_AGENTA)

        assert architektura.czy_okienkowy(okienkowy) is True
        assert architektura.czy_okienkowy(konsolowy) is False


def test_wgrany_wariant_z_ikona_dostaje_wlasna_architekture(client, make_user):
    csrf = _superadmin(client, make_user)
    _wgraj_wersje(client, csrf, "0.5.5", PLIK_AGENTA, "windows")
    _wgraj_wersje(client, csrf, "0.5.5", _plik_gui(), "windows")

    with SessionLocal() as db:
        architektury = {
            w.arch for w in db.execute(
                select(AgentRelease).where(AgentRelease.os_family == "windows")
            ).scalars()
        }
    # Ta sama wersja, dwa wpisy - bez rozróżnienia kolidowałyby na kluczu
    # wersja + system + architektura.
    assert architektury == {"x86_64", "tray"}


def test_ikona_nigdy_nie_jest_proponowana_jako_aktualizacja(client, tenant_a, make_user):
    """Sedno zabezpieczenia: podmiana agenta programem okienkowym zostawiłaby
    maszynę bez działającego agenta - zadanie SYSTEM nie ma pulpitu."""
    csrf = _superadmin(client, make_user)
    _wgraj_wersje(client, csrf, "0.5.5", _plik_gui(), "windows")
    with SessionLocal() as db:
        ikona = db.execute(
            select(AgentRelease.id).where(AgentRelease.arch == "tray")
        ).scalar_one()
    _oznacz_oficjalna(client, csrf, ikona)

    token = client.post(
        "/api/v1/agents/enroll",
        headers=_naglowek(tenant_a["token"]),
        json={"machine_id": "stacja-tray-0001",
              "identity": {"hostname": "WIN-TRAY", "os_family": "windows", "arch": "amd64"},
              "agent_version": "0.1.0"},
    ).json()["agent_token"]

    oferta = client.get("/api/v1/agent/version", headers=_naglowek(token)).json()
    assert oferta["available"] is False, "maszyna dostała wariant okienkowy jako agenta"


def test_ikona_jest_wydawana_pod_wlasnym_adresem(client, tenant_a, make_user):
    csrf = _superadmin(client, make_user)
    _wgraj_wersje(client, csrf, "0.5.5", _plik_gui(), "windows")
    with SessionLocal() as db:
        ikona = db.execute(
            select(AgentRelease.id).where(AgentRelease.arch == "tray")
        ).scalar_one()
    _oznacz_oficjalna(client, csrf, ikona)

    odpowiedz = client.get(
        "/download/agent-windows-tray.exe", headers=_naglowek(tenant_a["token"])
    )
    assert odpowiedz.status_code == 200
    assert odpowiedz.headers["x-cmdb-version"] == "0.5.5"


def test_brak_ikony_nie_jest_bledem_instalacji(client, tenant_a):
    """Agent zbiera dane i raportuje bez niej, a nie każda firma ją wgrywa."""
    odpowiedz = client.get(
        "/download/agent-windows-tray.exe", headers=_naglowek(tenant_a["token"])
    )
    assert odpowiedz.status_code == 404
    assert "ikoną" in odpowiedz.json()["detail"]


def test_skrypt_startowy_pobiera_jeden_program():
    """Tray jest częścią agenta; drugi plik nie jest już potrzebny."""
    from cmdb_server.api import download

    tresc = download._skrypt("install.ps1")
    assert "/download/agent-windows.exe" in tresc
    assert "/download/agent-windows-tray.exe" not in tresc
    assert "cmdb-agent-tray.exe" not in tresc


def test_unified_exe_jest_workerem_i_jest_dostepny_do_aktualizacji(client, tenant_a, make_user):
    import json

    csrf = _superadmin(client, make_user)
    metadata = json.dumps({"version": "0.5.9", "os_family": "windows", "entry_mode": "unified"}).encode()
    payload = _plik_gui() + b"\n<<<CMDB-AGENT-META>>>" + metadata + b"<<<KONIEC>>>"
    # Podpis/certyfikat może wystąpić za stopka. Serwer nie wykonuje pliku.
    payload += bytes(8192)
    from .test_admin import _trust_test_worker
    _trust_test_worker(payload, "0.5.9")
    assert _wgraj_wersje(client, csrf, "", payload, "windows").status_code == 303
    with SessionLocal() as db:
        release = db.execute(select(AgentRelease)).scalar_one()
        assert release.arch == "x86_64"
        release_id = release.id
    _oznacz_oficjalna(client, csrf, release_id)
    token = client.post(
        "/api/v1/agents/enroll", headers=_naglowek(tenant_a["token"]),
        json={"machine_id": "unified-upgrade", "identity": {
            "hostname": "UNIFIED", "os_family": "windows", "arch": "amd64"},
            "agent_version": "0.5.8"},
    ).json()["agent_token"]
    offer = client.get("/api/v1/agent/version", headers=_naglowek(token)).json()
    assert offer["available"] is True
    assert offer["version"] == "0.5.9"
    downloaded = client.get("/download/agent-windows.exe", headers=_naglowek(tenant_a["token"]))
    assert downloaded.status_code == 200 and downloaded.content == payload


@pytest.mark.parametrize("marker", [None, "tray", "unknown", True, ["unified"]])
def test_legacy_or_unknown_gui_marker_is_not_worker(client, make_user, marker):
    import json

    csrf = _superadmin(client, make_user)
    metadata = json.dumps({"version": "0.5.9", "os_family": "windows", "entry_mode": marker}).encode()
    payload = _plik_gui() + b"\n<<<CMDB-AGENT-META>>>" + metadata + b"<<<KONIEC>>>"
    assert _wgraj_wersje(client, csrf, "", payload, "windows").status_code == 303
    with SessionLocal() as db:
        assert db.execute(select(AgentRelease)).scalar_one().arch == "tray"


# --- limity rozmiaru przy wgrywaniu -----------------------------------------
#
# Aplikacja rozróżniała wgrywanie wersji od raportu agenta, ale nginx stosował
# jeden limit do wszystkiego. Wariant z ikoną w zasobniku ma ponad 29 MB, więc
# był odrzucany kodem 413, zanim żądanie w ogóle doszło do aplikacji.

def _konfiguracja_nginx() -> str:
    korzen = Path(__file__).resolve().parent.parent.parent
    return (korzen / "deploy" / "nginx" / "cmdb.conf").read_text(encoding="utf-8")


def test_nginx_przepuszcza_duze_pliki_agenta():
    tresc = _konfiguracja_nginx()
    assert "location /admin/releases" in tresc

    # Limit w bloku wgrywania musi być większy niż największy plik agenta.
    import re

    limity = re.findall(r"client_max_body_size\s+(\d+)m", tresc)
    assert limity, "brak limitu rozmiaru w konfiguracji"
    assert max(int(w) for w in limity) >= 64, "za mały limit dla wariantu z ikoną"


def test_podniesiony_limit_dotyczy_tylko_wgrywania():
    """Podniesienie go globalnie pozwoliłoby wysłać setki megabajtów
    na dowolny inny adres."""
    tresc = _konfiguracja_nginx()
    globalny = tresc.split("server {")[0]
    import re

    limity_globalne = [int(w) for w in re.findall(r"client_max_body_size\s+(\d+)m", globalny)]
    assert limity_globalne, "brak limitu globalnego"
    assert max(limity_globalne) <= 16, "limit globalny nie może być podniesiony"


def test_aplikacja_przepuszcza_plik_wielkosci_wariantu_z_ikona(client, make_user):
    """Sprawdzenie od strony aplikacji: limit 8 MB dotyczy raportów, nie wgrywania."""
    from cmdb_server.config import get_settings

    assert get_settings().max_release_bytes >= 32 * 1024 * 1024
    assert get_settings().max_release_bytes > get_settings().max_report_bytes


def test_ikona_wydawana_gdy_aktywny_jest_AGENT(client, tenant_a, make_user):
    """Przypadek z prawdziwego wdrożenia, którego wcześniejszy test nie objął.

    Jako aktywna oznacza się AGENTA - nikt nie oznacza ikony, bo to ona
    miałaby wtedy trafiać na maszyny jako aktualizacja. Tabela wersji
    oficjalnych ma UNIQUE(os_family), więc wyszukiwanie ikony trafiało na wpis
    wskazujący agenta, nie pasowało architektura i kończyło się kodem 404.
    Instalator melduje wtedy "ikona niedostępna" i instaluje bez niej.
    """
    csrf = _superadmin(client, make_user)
    _wgraj_wersje(client, csrf, "0.5.5", PLIK_AGENTA, "windows")
    _wgraj_wersje(client, csrf, "0.5.5", _plik_gui(), "windows")

    with SessionLocal() as db:
        agent = db.execute(
            select(AgentRelease.id).where(AgentRelease.arch == "x86_64")
        ).scalar_one()
    _oznacz_oficjalna(client, csrf, agent)

    odpowiedz = client.get(
        "/download/agent-windows-tray.exe", headers=_naglowek(tenant_a["token"])
    )
    assert odpowiedz.status_code == 200, "ikona musi być wydawana obok aktywnego agenta"
    assert odpowiedz.headers["x-cmdb-version"] == "0.5.5", "wersja ikony ma iść za agentem"


def test_ikona_w_innej_wersji_niz_agent_jest_wydawana(client, tenant_a, make_user):
    """Stara ikona jest użyteczniejsza niż żadna: czyta plik statusu, którego
    format jest stabilny."""
    csrf = _superadmin(client, make_user)
    _wgraj_wersje(client, csrf, "0.5.4", _plik_gui(), "windows")
    _wgraj_wersje(client, csrf, "0.5.5", PLIK_AGENTA, "windows")

    with SessionLocal() as db:
        agent = db.execute(
            select(AgentRelease.id).where(AgentRelease.arch == "x86_64")
        ).scalar_one()
    _oznacz_oficjalna(client, csrf, agent)

    odpowiedz = client.get(
        "/download/agent-windows-tray.exe", headers=_naglowek(tenant_a["token"])
    )
    assert odpowiedz.status_code == 200
    assert odpowiedz.headers["x-cmdb-version"] == "0.5.4"


def test_ikona_wybierana_jest_w_wersji_agenta(client, tenant_a, make_user):
    """Gdy są dwie, bierzemy te pasująca do agenta - obie części mają
    pochodzić z jednego budowania."""
    csrf = _superadmin(client, make_user)
    _wgraj_wersje(client, csrf, "0.5.4", _plik_gui(), "windows")
    _wgraj_wersje(client, csrf, "0.5.5", _plik_gui(0x8664), "windows")
    _wgraj_wersje(client, csrf, "0.5.4", PLIK_AGENTA, "windows")

    with SessionLocal() as db:
        agent = db.execute(
            select(AgentRelease.id).where(
                AgentRelease.arch == "x86_64", AgentRelease.version == "0.5.4"
            )
        ).scalar_one()
    _oznacz_oficjalna(client, csrf, agent)

    odpowiedz = client.get(
        "/download/agent-windows-tray.exe", headers=_naglowek(tenant_a["token"])
    )
    assert odpowiedz.headers["x-cmdb-version"] == "0.5.4"
