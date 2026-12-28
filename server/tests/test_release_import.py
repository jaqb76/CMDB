import base64
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import tarfile
from urllib.request import Request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
from sqlalchemy import select, func

from cmdb_server.config import get_settings
from cmdb_server.db import SessionLocal
from cmdb_server.models import AgentRelease, GlobalAgentTarget, TenantAgentTarget, ReleaseProvenance, ReleaseImportStatus
from cmdb_server.release_manifest import sign, verify, key_id, ManifestError
from cmdb_server.services import release_import, release_trust
from .test_admin import _superadmin, _wgraj_wersje, _oznacz_oficjalna
from .test_pobieranie import _plik_gui


@pytest.fixture
def signed_release(tmp_path, monkeypatch, request):
    settings = get_settings()
    monkeypatch.setattr(settings, "release_dir", str(tmp_path / "releases"))
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    monkeypatch.setattr(settings, "release_public_keys", {key_id(public): base64.b64encode(public).decode()})
    version = "0.6.42+1"
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, content in {"cmdb-agent/cmdb_agent/__init__.py": f'__version__ = "{version}"\n'.encode(),
                              "cmdb-agent/packaging/install-agent.sh": b"#!/bin/sh\n"}.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))
    # Wydanie moze obejmowac jeden system - test wskazuje wtedy, ktore pliki
    # w nim sa. Domyslnie sa wszystkie, tak jak przy zmianie wspolnego kodu.
    rodzaje = getattr(request, "param", ("worker", "setup", "source"))
    contents = {"worker": _plik_gui(), "setup": _plik_gui() + b"setup", "source": stream.getvalue()}
    contents = {kind: tresc for kind, tresc in contents.items() if kind in rodzaje}
    names = {"worker": "cmdb-agent.exe", "setup": f"CMDB-Agent-Setup-{version}.exe", "source": "cmdb-agent-zrodla.tar.gz"}
    payload = {"schema": 2, "repository": settings.release_repository, "ref": settings.release_ref,
        "workflow": ".github/workflows/cmdb-tests.yml", "commit": "a" * 40, "run_id": 123,
        "version": version, "tag": "agent-v" + version,
        "changelog": [{"category": "fixed", "text": "Poprawiono uruchamianie agenta w zasobniku systemowym."}],
        "artifacts": [{"kind": kind, "os": "linux" if kind == "source" else "windows",
            "arch": "zrodla" if kind == "source" else "x86_64", "name": names[kind],
            "size": len(content), "sha256": hashlib.sha256(content).hexdigest(), "protocol": "cmdb-policy-v1"}
            for kind, content in contents.items()]}
    envelope = sign(payload, base64.b64encode(key.private_bytes_raw()).decode())
    obecne = [kind for kind in ("worker", "setup", "source") if kind in contents]
    blobs = {1: json.dumps(envelope).encode()}
    blobs.update({index: contents[kind] for index, kind in enumerate(obecne, 2)})
    row = {"tag_name": payload["tag"], "draft": False, "prerelease": False,
           "assets": [{"id": index, "name": name} for index, name in enumerate(
               ["cmdb-release.json"] + [names[kind] for kind in obecne], 1)]}
    class FakeGithub:
        deadline = float("inf")
        def releases(self, page):
            return [row] if page == 1 else []
        def asset(self, identifier, limit, destination=None):
            data = blobs[identifier]
            if len(data) > limit:
                raise release_import.ImportFailure("limit")
            if destination is None:
                return data
            destination.write(data)
    return settings, row, FakeGithub(), blobs, payload, envelope


def test_import_is_atomic_idempotent_and_does_not_select_any_target(signed_release):
    # Piata pozycja to podpisany manifest - bez niej ostatnie sprawdzenie
    # odwolywalo sie do nazwy, ktorej w tym zasiegu nie ma.
    settings, row, github, _, payload, _ = signed_release
    with SessionLocal() as db:
        assert release_import.import_release(db, row, github, settings) == 2
        assert release_import.import_release(db, row, github, settings) == 0
        releases = db.scalars(select(AgentRelease)).all()
        assert len(releases) == 2 and all(release_trust.distributable(r) for r in releases)
        assert db.scalar(select(func.count(GlobalAgentTarget.id))) == 0
        assert db.scalar(select(func.count(TenantAgentTarget.id))) == 0
        worker = next(r for r in releases if r.os_family == "windows")
        assert worker.provenance.setup_storage_name
        assert worker.changelog == payload["changelog"]


@pytest.mark.parametrize("fault", ["bytes", "signature", "tag", "missing", "unknown_key", "oversize"])
def test_invalid_release_never_enters_catalog(signed_release, fault):
    settings, row, github, blobs, _, _ = signed_release
    if fault == "bytes":
        blobs[2] = b"X" + blobs[2][1:]
    elif fault == "signature":
        envelope = json.loads(blobs[1]); envelope["signature"] = base64.b64encode(b"x" * 64).decode()
        blobs[1] = json.dumps(envelope).encode()
    elif fault == "tag":
        row["tag_name"] = "agent-v0.6.43+1"
    elif fault == "missing":
        row["assets"] = row["assets"][:-1]
    elif fault == "unknown_key":
        settings.release_public_keys = {}
    else:
        blobs[2] += b"too large"
    with SessionLocal() as db:
        with pytest.raises((ManifestError, release_import.ImportFailure)):
            release_import.import_release(db, row, github, settings)
        assert db.scalar(select(func.count(AgentRelease.id))) == 0
        assert db.scalar(select(func.count(ReleaseProvenance.id))) == 0
    assert not list(Path(settings.release_dir).glob("*.exe"))


def test_modified_manifest_wrong_repository_and_key_revocation(signed_release):
    settings, row, github, _, payload, envelope = signed_release
    assert verify(envelope, settings.release_public_keys, settings.release_repository, settings.release_ref) == payload
    with pytest.raises(ManifestError):
        verify(envelope, settings.release_public_keys, "another/repo", settings.release_ref)
    modified = deepcopy(envelope)
    payload["version"] = "0.6.99+1"
    modified["payload"] = base64.b64encode(json.dumps(payload).encode()).decode()
    with pytest.raises(ManifestError):
        verify(modified, settings.release_public_keys, settings.release_repository, settings.release_ref)
    with SessionLocal() as db:
        release_import.import_release(db, row, github, settings)
        releases = db.scalars(select(AgentRelease)).all()
        settings.release_public_keys = {}
        assert all(not release_trust.distributable(r) for r in releases)


def test_deleted_release_is_not_resurrected(signed_release):
    settings, row, github, _, _, _ = signed_release
    with SessionLocal() as db:
        release_import.import_release(db, row, github, settings)
        for release in db.scalars(select(AgentRelease)).all():
            db.delete(release)
        db.commit()
        assert release_import.import_release(db, row, github, settings) == 0
        assert db.scalar(select(func.count(AgentRelease.id))) == 0


def test_tampered_files_and_evidence_block_distribution(signed_release):
    settings, row, github, _, _, _ = signed_release
    with SessionLocal() as db:
        release_import.import_release(db, row, github, settings)
        release = db.scalar(select(AgentRelease).where(AgentRelease.os_family == "windows"))
        path = Path(settings.release_dir) / release.storage_name
        path.write_bytes(path.read_bytes() + b"tampered")
        assert not release_trust.distributable(release)


def test_existing_signed_release_repairs_missing_or_tampered_files(signed_release):
    settings, row, github, blobs, _, _ = signed_release
    with SessionLocal() as db:
        release_import.import_release(db, row, github, settings)
        worker = db.scalar(select(AgentRelease).where(AgentRelease.os_family == "windows"))
        worker_path = Path(settings.release_dir) / worker.storage_name
        setup_path = Path(settings.release_dir) / worker.provenance.setup_storage_name
        worker_path.unlink()
        setup_path.write_bytes(b"tampered")

        # Repair never creates targets or a second catalog row. It restores only
        # the exact bytes already bound to the stored signed manifest.
        assert release_import.import_release(db, row, github, settings) == 0
        assert worker_path.read_bytes() == blobs[2]
        assert setup_path.read_bytes() == blobs[3]
        assert release_trust.distributable(worker)
        assert db.scalar(select(func.count(AgentRelease.id))) == 2
        assert db.scalar(select(func.count(GlobalAgentTarget.id))) == 0


def test_admission_problem_explains_missing_release_file(signed_release):
    settings, row, github, _, _, _ = signed_release
    with SessionLocal() as db:
        release_import.import_release(db, row, github, settings)
        worker = db.scalar(select(AgentRelease).where(AgentRelease.os_family == "windows"))
        (Path(settings.release_dir) / worker.storage_name).unlink()
        assert "Brakuje pliku wydania" in release_trust.admission_problem(worker)


def test_import_status_and_existing_rollout_controls(client, signed_release, make_user, monkeypatch):
    settings, row, github, _, _, _ = signed_release
    csrf = _superadmin(client, make_user)
    monkeypatch.setattr(settings, "release_import_enabled", True)
    monkeypatch.setattr(release_import, "Github", lambda _: github)
    assert release_import.sync_once() == {"imported": 2, "errors": []}
    assert release_import.sync_once() is None  # throttled across workers by DB state
    page = client.get("/admin/wersje")
    assert page.status_code == 200 and "Automatyczny katalog" in page.text
    assert "Wgraj nową wersję" not in page.text
    assert "Paczki Linux pochodzą" in page.text
    assert "Serwer nie zbudował paczki" not in page.text
    assert "Serwer zbudował paczkę w wersji" not in page.text
    assert _wgraj_wersje(client, csrf, trust_worker=False).status_code == 403
    with SessionLocal() as db:
        release = db.scalar(select(AgentRelease).where(AgentRelease.os_family == "windows"))
        release_id = release.id
        assert db.get(ReleaseImportStatus, 1).state == "ok"
    assert client.get(f"/admin/releases/{release_id}/setup").status_code == 200
    assert _oznacz_oficjalna(client, csrf, release_id).status_code == 200
    client.cookies.clear()
    assert client.get(f"/admin/releases/{release_id}/setup", follow_redirects=False).status_code in (303, 403)


def test_redirect_never_forwards_repository_token():
    request = Request("https://api.github.com/repos/owner/repo/releases/assets/1",
                      headers={"Authorization": "Bearer SECRET"})
    handler = release_import.SafeRedirect()
    redirected = handler.redirect_request(request, None, 302, "found", {},
        "https://release-assets.githubusercontent.com/file?signature=example")
    assert not redirected.has_header("Authorization")
    for target in ("http://api.github.com/file", "https://evil.example/file", "https://user@api.github.com/file"):
        with pytest.raises(release_import.ImportFailure):
            handler.redirect_request(request, None, 302, "found", {}, target)


# --- wydanie dotyczace jednego systemu --------------------------------------

@pytest.mark.parametrize("signed_release", [("source",)], indirect=True)
def test_wydanie_tylko_dla_linuksa_wchodzi_do_katalogu(signed_release):
    """Zmiana w skryptach Linuksa nie tworzy nowego pliku dla Windows. Wydanie
    zawiera wtedy sama paczke zrodel - i ma sie zaimportowac, zamiast czekac
    na plik, ktory nie mial powodu powstac."""
    settings, row, github, _, payload, _ = signed_release
    with SessionLocal() as db:
        assert release_import.import_release(db, row, github, settings) == 2
        wydania = db.scalars(select(AgentRelease)).all()
        assert [w.os_family for w in wydania] == ["linux"]
        assert release_trust.distributable(wydania[0])
        # Zaden cel dystrybucji nie zmienia sie przy imporcie - takze tutaj.
        assert db.scalar(select(func.count(GlobalAgentTarget.id))) == 0


@pytest.mark.parametrize("signed_release", [("worker", "setup")], indirect=True)
def test_wydanie_tylko_dla_windows_wchodzi_do_katalogu(signed_release):
    settings, row, github, _, _, _ = signed_release
    with SessionLocal() as db:
        assert release_import.import_release(db, row, github, settings) == 2
        wydania = db.scalars(select(AgentRelease)).all()
        assert [w.os_family for w in wydania] == ["windows"]
        assert wydania[0].provenance.setup_storage_name, "instalator jedzie z workerem"


@pytest.mark.parametrize("brakujacy", ["setup", "worker"])
def test_windows_wystepuje_tylko_w_parze(signed_release, brakujacy):
    """Worker bez instalatora nie ma jak trafic na maszyne, a instalator bez
    workera nie ma czego zainstalowac. Takiego manifestu nie da sie nawet
    podpisac - odmowa zapada przed publikacja, nie dopiero przy imporcie."""
    from cmdb_server.release_manifest import ManifestError, validate

    _, _, _, _, payload, _ = signed_release
    okrojony = dict(payload)
    okrojony["artifacts"] = [a for a in payload["artifacts"] if a["kind"] != brakujacy]

    with pytest.raises(ManifestError):
        validate(okrojony, payload["repository"], payload["ref"])



def _wydanie(db, wersja, system, root, kto="GitHub CI"):
    nazwa = f"{wersja}-{system}.bin"
    (Path(root) / nazwa).write_bytes(b"x")
    row = AgentRelease(version=wersja, os_family=system, arch="x86_64" if system == "windows" else "zrodla",
                       filename="cmdb-agent.exe", storage_name=nazwa, sha256="0" * 64, size_bytes=1,
                       created_by=kto)
    db.add(row)
    db.flush()
    return row


def test_katalog_trzyma_najnowsze_wydania_kazdego_systemu(tmp_path, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "release_dir", str(tmp_path))
    monkeypatch.setattr(settings, "release_keep_per_system", 3)
    with SessionLocal() as db:
        # Kolejnosc liczbowa, nie tekstowa: 0.6.100 jest nowsze niz 0.6.99.
        okna = [_wydanie(db, f"0.6.{n}+1", "windows", tmp_path) for n in (98, 99, 100, 101, 102)]
        linux = [_wydanie(db, f"0.6.{n}+1", "linux", tmp_path) for n in (1, 2)]
        db.add(GlobalAgentTarget(os_family="windows", release_id=okna[0].id, updated_by="test"))
        db.commit()
        usuniete = release_import.przytnij_katalog(db, settings)
        assert usuniete == ["0.6.99+1 (windows)"]
        zostaly = {r.version for r in db.scalars(select(AgentRelease).where(AgentRelease.os_family == "windows"))}
        # Najstarsza zostaje, bo jest wersja oficjalna.
        assert zostaly == {"0.6.98+1", "0.6.100+1", "0.6.101+1", "0.6.102+1"}
        assert not (tmp_path / "0.6.99+1-windows.bin").exists()
        assert len(linux) == db.scalar(select(func.count(AgentRelease.id)).where(AgentRelease.os_family == "linux"))


def test_brak_zapisu_w_katalogu_jest_nazwany_wprost(client, signed_release, make_user, monkeypatch):
    settings, row, github, _, _, _ = signed_release
    monkeypatch.setattr(settings, "release_import_enabled", True)
    monkeypatch.setattr(release_import, "Github", lambda _: github)
    monkeypatch.setattr(release_import.os, "access", lambda *a: False)
    wynik = release_import.sync_once()
    assert wynik["imported"] == 0 and "Brak prawa zapisu do katalogu wydań" in wynik["errors"][0]
    _superadmin(client, make_user)
    for adres in ("/admin", "/admin/wersje"):
        strona = client.get(adres).text
        assert "Nowe wersje agenta nie są pobierane" in strona and "Brak prawa zapisu" in strona, adres


def test_stary_manifest_juz_zaimportowanego_wydania_nie_jest_bledem(signed_release, monkeypatch):
    settings, row, github, _, _, _ = signed_release
    with SessionLocal() as db:
        assert release_import.import_release(db, row, github, settings) == 2
        monkeypatch.setattr(release_import, "verify", lambda *a: (_ for _ in ()).throw(ManifestError("stary")))
        assert release_import.import_release(db, row, github, settings) == 0


# --- agent sprawdza to samo wydanie sam ----------------------------------------
#
# Serwer podpisu pilnuje dla porzadku w katalogu. Przed przejetym serwerem broni
# dopiero agent, wiec koperta musi do niego dojsc nietknieta, a jego wlasna
# implementacja musi rozumiec format, ktory podpisuje publikator.

@pytest.fixture
def agent_podpis(signed_release, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "agent"))
    from cmdb_agent import podpis_wydania
    monkeypatch.setattr(podpis_wydania, "KLUCZE_WYDAWCY", dict(signed_release[0].release_public_keys))
    return podpis_wydania


@pytest.mark.parametrize("system, arch, rodzaj", [
    ("windows", "amd64", "worker"), ("linux", "aarch64", "source")])
def test_offer_carries_the_signed_manifest_the_agent_accepts(
        client, tenant_a, signed_release, agent_podpis, system, arch, rodzaj):
    settings, row, github, _, payload, envelope = signed_release
    with SessionLocal() as db:
        release_import.import_release(db, row, github, settings)
        release = db.scalar(select(AgentRelease).where(AgentRelease.os_family == system))
        db.add(GlobalAgentTarget(os_family=system, release_id=release.id, updated_by="test"))
        db.commit()
    enrolled = client.post("/api/v1/agents/enroll", headers={"Authorization": "Bearer " + tenant_a["token"]},
        json={"machine_id": "podpis-regression", "identity": {"hostname": "HOST", "os_family": system, "arch": arch},
              "agent_version": "0.5.10"}).json()
    offer = client.get("/api/v1/agent/version",
                       headers={"Authorization": "Bearer " + enrolled["agent_token"]}).json()
    assert offer["available"] and offer["manifest"] == envelope

    skrot = next(a["sha256"] for a in payload["artifacts"] if a["kind"] == rodzaj)
    zrodla = offer["kind"] == "zrodla"
    assert agent_podpis.potwierdz({**offer, "sha256": "f" * 64}, zrodla=zrodla,
                                  biezaca="0.5.10")["sha256"] == skrot
    with pytest.raises(agent_podpis.BladPodpisu, match="nie jest nowsza"):
        agent_podpis.potwierdz(offer, zrodla=zrodla, biezaca="0.6.43+1")


def test_manual_upload_is_offered_without_a_signature(client, tenant_a, make_user):
    """Brak podpisu ma byc widoczny jako brak, a nie jako blad oferty."""
    from .test_admin import PLIK_AGENTA, _trust_test_worker
    csrf = _superadmin(client, make_user)
    _trust_test_worker(PLIK_AGENTA, "0.5.10")
    assert _wgraj_wersje(client, csrf, "0.5.10", PLIK_AGENTA).status_code == 303
    with SessionLocal() as db:
        identyfikator = db.scalar(select(AgentRelease)).id
    assert _oznacz_oficjalna(client, csrf, identyfikator).status_code == 200
    enrolled = client.post("/api/v1/agents/enroll", headers={"Authorization": "Bearer " + tenant_a["token"]},
        json={"machine_id": "reczne-regression", "identity": {"hostname": "HOST", "os_family": "windows", "arch": "amd64"},
              "agent_version": "0.5.8"}).json()
    offer = client.get("/api/v1/agent/version",
                       headers={"Authorization": "Bearer " + enrolled["agent_token"]}).json()
    assert offer["available"] is True and offer["manifest"] is None
