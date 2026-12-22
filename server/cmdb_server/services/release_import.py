"""Pull signed GitHub releases into the existing catalog, never set targets."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4

from sqlalchemy import select, text

from ..config import get_settings
from ..db import SessionLocal, engine
from ..models import (AgentRelease, Asset, GlobalAgentTarget, ReleaseImportStatus, ReleaseProvenance,
                      TenantAgentTarget, as_utc, utcnow)
from ..release_manifest import verify, ManifestError, MAX_MANIFEST
from . import architektura, pakiet
from .scoping import audit

log = logging.getLogger(__name__)
LOCK = 0x434D4255
DOWNLOAD_HOSTS = {"api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}


class ImportFailure(ValueError):
    pass


def safe_url(url):
    parts = urlsplit(url)
    if (parts.scheme != "https" or parts.hostname not in DOWNLOAD_HOSTS or
            parts.username or parts.password or parts.port not in (None, 443)):
        raise ImportFailure("Niedozwolony adres pobierania wydania")


class SafeRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        safe_url(newurl)
        result = super().redirect_request(req, fp, code, msg, headers, newurl)
        if result is not None:
            # urllib normally copies auth headers across hosts. Do not leak the
            # read-only repository token to a CDN or pre-signed storage URL.
            result.remove_header("Authorization")
        return result


class Github:
    def __init__(self, settings, deadline=None):
        self.repo = settings.release_repository
        self.token = settings.release_github_token.get_secret_value()
        self.opener = build_opener(SafeRedirect())
        self.deadline = deadline or time.monotonic() + 180

    def _read(self, path, limit, destination=None, binary=False):
        url = "https://api.github.com/repos/" + self.repo + path
        headers = {"Accept": "application/octet-stream" if binary else "application/vnd.github+json",
                   "User-Agent": "CMDB-release-import", "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        data, size = bytearray(), 0
        try:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise ImportFailure("Limit czasu importu; kolejna próba w następnym cyklu")
            with self.opener.open(Request(url, headers=headers), timeout=min(20, remaining)) as response:
                while True:
                    if time.monotonic() >= self.deadline:
                        raise ImportFailure("Limit czasu importu")
                    block = response.read(min(65536, limit + 1 - size))
                    if not block:
                        break
                    size += len(block)
                    if size > limit:
                        raise ImportFailure("Plik wydania przekracza dozwolony rozmiar")
                    if destination is None:
                        data.extend(block)
                    else:
                        destination.write(block)
        except HTTPError as exc:
            # No token, signed URL or response body in logs or the admin panel.
            raise ImportFailure(f"GitHub HTTP {exc.code}; sprawdź dostęp i limit API") from None
        except (URLError, TimeoutError, OSError):
            raise ImportFailure("Błąd połączenia TLS/sieci podczas importu") from None
        return bytes(data)

    def releases(self, page):
        rows = json.loads(self._read(f"/releases?per_page=100&page={page}", 4 * 1024 * 1024))
        if not isinstance(rows, list) or len(rows) > 100:
            raise ImportFailure("Niepoprawna lista wydań GitHub")
        return rows

    def asset(self, identifier, limit, destination=None):
        if type(identifier) is not int or identifier <= 0:
            raise ImportFailure("Niepoprawny identyfikator pliku GitHub")
        return self._read(f"/releases/assets/{identifier}", limit, destination, binary=True)


def check_bytes(path, artifact):
    if path.stat().st_size != artifact["size"]:
        raise ImportFailure("Rozmiar pliku nie zgadza się z podpisanym manifestem")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != artifact["sha256"]:
        raise ImportFailure("SHA-256 pliku nie zgadza się z podpisanym manifestem")


def check_artifact(path, artifact, manifest):
    check_bytes(path, artifact)
    if artifact["kind"] == "worker" and (
            architektura.wykryj_z_pliku(path) != artifact["arch"] or
            architektura.podsystem_pe(path) != architektura.PE_GUI):
        raise ImportFailure("Niepoprawny format połączonego workera Windows")
    if artifact["kind"] == "source" and pakiet.sprawdz_paczke(path) != manifest["version"]:
        raise ImportFailure("Wersja paczki Linux nie zgadza się z manifestem")
    if artifact["kind"] == "setup" and path.read_bytes()[:2] != b"MZ":
        raise ImportFailure("Niepoprawny format instalatora")


def download_artifact(github, asset, artifact, destination, manifest):
    with destination.open("xb") as stream:
        github.asset(asset["id"], artifact["size"], stream)
    check_artifact(destination, artifact, manifest)


def repair_existing(db, existing, envelope, manifest, by_name, github, settings):
    """Restore exact signed bytes for catalog rows without resurrecting deletions."""
    root = Path(settings.release_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    artifacts = {artifact["kind"]: artifact for artifact in manifest["artifacts"]}
    requested = []
    for evidence in existing:
        if evidence.release_id is None:
            continue
        if evidence.envelope != envelope:
            raise ImportFailure("Podpisany manifest istniejącego wydania uległ zmianie")
        row = db.get(AgentRelease, evidence.release_id)
        if row is None:
            # Wydanie skasowano, a slad po nim zostal. To jest wlasnie sytuacja,
            # ktorej ta funkcja ma NIE odwracac - nie blad niezgodnosci.
            # Znacznik release_id=NULL ustawia baza przy kasowaniu, ale sesja,
            # ktora skasowala wiersz, nadal widzi stara wartosc.
            continue
        artifact = artifacts.get(evidence.kind)
        if artifact is None or (
                row.version != manifest["version"] or row.os_family != artifact["os"] or
                row.arch != artifact["arch"] or row.sha256 != artifact["sha256"] or
                row.size_bytes != artifact["size"]):
            raise ImportFailure("Wpis katalogu nie odpowiada podpisanemu manifestowi")
        requested.append((artifact, row.storage_name, evidence))
        if evidence.kind == "worker" and "setup" in artifacts:
            setup = artifacts["setup"]
            if not evidence.setup_storage_name:
                evidence.setup_storage_name = str(uuid4()) + ".exe"
            requested.append((setup, evidence.setup_storage_name, evidence))

    repairs = []
    for artifact, storage_name, _ in requested:
        target = root / storage_name
        if target.resolve().parent != root:
            raise ImportFailure("Niepoprawna ścieżka pliku w katalogu wydań")
        try:
            check_artifact(target, artifact, manifest)
        except (OSError, ImportFailure, pakiet.BrakZrodel):
            if artifact["name"] not in by_name or artifact["size"] > settings.max_release_bytes:
                raise ImportFailure("Brak pliku wydania lub przekroczony limit")
            repairs.append((artifact, target))

    if not repairs:
        return 0
    with tempfile.TemporaryDirectory(prefix=".repair-", dir=root) as temporary:
        downloaded = []
        for artifact, target in repairs:
            path = Path(temporary) / artifact["name"]
            download_artifact(github, by_name[artifact["name"]], artifact, path, manifest)
            downloaded.append((path, target))
        for path, target in downloaded:
            path.replace(target)
    audit(db, None, action="release.repaired", target=manifest["tag"],
          detail={"files": [artifact["kind"] for artifact, _ in repairs]}, actor="release-import")
    db.commit()
    return len(repairs)


def import_release(db, release, github, settings):
    if release.get("draft") or release.get("prerelease") or not str(release.get("tag_name", "")).startswith("agent-v"):
        return 0
    tag = release["tag_name"]
    existing = db.scalars(select(ReleaseProvenance).where(
        ReleaseProvenance.repository == settings.release_repository, ReleaseProvenance.tag == tag)).all()
    if existing and all(item.release_id is None for item in existing):
        # User-deleted releases are tombstoned and never resurrected.
        return 0
    assets = release.get("assets", [])
    if not isinstance(assets, list) or len(assets) > 30:
        raise ImportFailure("Niepoprawna lista plików wydania")
    by_name = {}
    for asset in assets:
        if asset["name"] in by_name:
            raise ImportFailure("Powtórzona nazwa pliku wydania")
        by_name[asset["name"]] = asset
    if "cmdb-release.json" not in by_name:
        return 0  # unrelated/legacy release, never a trusted worker
    envelope = json.loads(github.asset(by_name["cmdb-release.json"]["id"], MAX_MANIFEST))
    try:
        manifest = verify(envelope, settings.release_public_keys, settings.release_repository, settings.release_ref)
    except ManifestError:
        if existing:
            # Wydanie jest juz w katalogu, a jego manifest pochodzi ze starszej
            # wersji protokolu. Naprawiac nie ma czego na podstawie czegos, czego
            # nie umiemy sprawdzic - a zglaszanie tego co cykl jako bledu
            # zaslanialo prawdziwe problemy. O dystrybucji i tak decyduje
            # release_trust, niezaleznie od tego miejsca.
            return 0
        raise
    if manifest["tag"] != tag:
        raise ImportFailure("Tag nie odpowiada podpisanemu manifestowi")
    if existing:
        repair_existing(db, existing, envelope, manifest, by_name, github, settings)
        return 0
    root = Path(settings.release_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    moved = []
    try:
        with tempfile.TemporaryDirectory(prefix=".import-", dir=root) as temporary:
            paths = {}
            for artifact in manifest["artifacts"]:
                if artifact["name"] not in by_name or artifact["size"] > settings.max_release_bytes:
                    raise ImportFailure("Brak pliku wydania lub przekroczony limit")
                path = Path(temporary) / artifact["name"]  # names strictly validated by signed protocol
                download_artifact(github, by_name[artifact["name"]], artifact, path, manifest)
                paths[artifact["kind"]] = (path, artifact)
            # Wydanie moze dotyczyc jednego systemu - zmiana w skryptach
            # Linuksa nie tworzy nowego pliku dla Windows. Bierzemy wiec to,
            # co manifest faktycznie wymienia, zamiast zakladac oba.
            katalogowane = [k for k in ("worker", "source") if k in paths]
            for kind in katalogowane:
                _, artifact = paths[kind]
                collision = db.scalar(select(AgentRelease).where(AgentRelease.version == manifest["version"],
                    AgentRelease.os_family == artifact["os"], AgentRelease.arch == artifact["arch"]))
                if collision is not None:
                    raise ImportFailure("Kolizja wersji; import nigdy nie nadpisuje istniejącego wydania")
            stored = {}
            for kind, (path, artifact) in paths.items():
                suffix = ".tar.gz" if kind == "source" else ".exe"
                target = root / (str(uuid4()) + suffix)
                path.rename(target)
                moved.append(target)
                stored[kind] = target.name
            for kind in katalogowane:
                _, artifact = paths[kind]
                row = AgentRelease(version=manifest["version"], os_family=artifact["os"], arch=artifact["arch"],
                    filename=artifact["name"], storage_name=stored[kind], sha256=artifact["sha256"],
                    size_bytes=artifact["size"], created_by="GitHub CI",
                    notes="CI: " + manifest["commit"], changelog=manifest["changelog"])
                db.add(row)
                db.flush()
                db.add(ReleaseProvenance(release_id=row.id, repository=settings.release_repository,
                    tag=tag, kind=kind, envelope=envelope,
                    setup_storage_name=stored["setup"] if kind == "worker" else None))
            audit(db, None, action="release.imported", target=tag,
                  detail={"repository": settings.release_repository, "commit": manifest["commit"],
                          "run_id": manifest["run_id"]}, actor="release-import")
            # No GlobalAgentTarget, TenantAgentTarget or Asset writes here.
            db.commit()
        return 2
    except Exception:
        db.rollback()
        for path in moved:
            path.unlink(missing_ok=True)
        raise


def _klucz_wersji(wersja: str | None) -> tuple:
    return tuple(int(czesc) for czesc in re.findall(r"\d+", wersja or ""))


def katalog_bez_zapisu(settings) -> str | None:
    """Powod, dla ktorego import nie zapisze plikow - albo None.

    Sprawdzamy przed pobieraniem: bez tego kazde wydanie konczylo sie ogolnym
    "bledem zapisu", a przyczyna (wolumen z wlascicielem root po przeniesieniu
    serwera) lezala niezauwazona tygodniami.
    """
    katalog = Path(settings.release_dir)
    try:
        katalog.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return f"Nie da się utworzyć katalogu wydań {katalog}: {exc.strerror}"
    if not os.access(katalog, os.W_OK | os.X_OK):
        return (f"Brak prawa zapisu do katalogu wydań {katalog} — nowe wersje agenta nie są pobierane. "
                f"Właścicielem katalogu musi być użytkownik serwera (uid {os.getuid()}), np.: "
                f"docker exec -u 0 <kontener serwera> chown {os.getuid()}:{os.getgid()} {katalog}")
    return None


def przytnij_katalog(db, settings) -> list[str]:
    """Zostawia najnowsze wydania kazdego systemu, starsze usuwa.

    Nigdy nie usuwa wersji, ktora jest gdzies docelowa - oficjalnej, firmowej
    ani przypietej do maszyny: agent, ktory jej oczekuje, nie mialby czego
    pobrac. Usuniete wydanie zostawia slad w ReleaseProvenance, wiec import go
    nie przywroci.
    """
    zostaw = settings.release_keep_per_system
    if not zostaw:
        return []
    uzywane = set(db.scalars(select(GlobalAgentTarget.release_id)))
    uzywane |= set(db.scalars(select(TenantAgentTarget.release_id)))
    uzywane |= set(db.scalars(select(Asset.target_release_id).where(Asset.target_release_id.is_not(None))))
    root = Path(settings.release_dir)
    wedlug_systemu: dict[str, list[AgentRelease]] = {}
    for wydanie in db.scalars(select(AgentRelease)):
        wedlug_systemu.setdefault(wydanie.os_family, []).append(wydanie)
    usuniete = []
    for system, lista in sorted(wedlug_systemu.items()):
        lista.sort(key=lambda w: (_klucz_wersji(w.version), as_utc(w.created_at)), reverse=True)
        for wydanie in lista[zostaw:]:
            if wydanie.id in uzywane:
                continue
            pliki = [wydanie.storage_name]
            if wydanie.provenance and wydanie.provenance.setup_storage_name:
                pliki.append(wydanie.provenance.setup_storage_name)
            for nazwa in pliki:
                (root / nazwa).unlink(missing_ok=True)
            db.delete(wydanie)
            usuniete.append(f"{wydanie.version} ({system})")
    if usuniete:
        audit(db, None, action="release.pruned", target=f"{len(usuniete)} wydań",
              detail={"zostaw_na_system": zostaw, "usuniete": usuniete}, actor="release-import")
        db.commit()
    return usuniete


def sync_once():
    settings = get_settings()
    if not settings.release_import_enabled:
        return None
    with engine.connect() as connection:
        acquired = connection.execute(text("SELECT pg_try_advisory_lock(:key)"), {"key": LOCK}).scalar()
        connection.commit()
        if not acquired:
            return None
        try:
            with SessionLocal() as db:
                state = db.get(ReleaseImportStatus, 1)
                if state is None:
                    state = ReleaseImportStatus(id=1, next_page=2)
                    db.add(state)
                now = utcnow()
                if state.last_attempt and (now - as_utc(state.last_attempt)).total_seconds() < settings.release_import_interval:
                    return None
                state.last_attempt, state.state, state.detail = now, "running", None
                db.commit()
                github, count, errors = Github(settings), 0, []
                problem = katalog_bez_zapisu(settings)
                if problem:
                    state.state, state.detail = "error", problem
                    db.commit()
                    return {"imported": 0, "errors": [problem]}
                # Always inspect new releases first. Continue historical backfill
                # over later cycles so a long outage doesn't silently lose builds.
                for page in (1, max(2, state.next_page)):
                    try:
                        releases = github.releases(page)
                        complete = True
                        for release in releases:
                            tag = str(release.get("tag_name", "?"))[:40] if isinstance(release, dict) else "?"
                            if time.monotonic() >= github.deadline:
                                complete = False
                                errors.append("Limit czasu; pozostałe wydania w następnym cyklu")
                                break
                            try:
                                count += import_release(db, release, github, settings)
                            except (ImportFailure, ManifestError, pakiet.BrakZrodel) as exc:
                                errors.append(f"{tag}: {str(exc)[:180]}")
                            except OSError as exc:
                                db.rollback()
                                log.exception("import wydania %s: blad pliku", tag)
                                errors.append(f"{tag}: błąd zapisu pliku w {settings.release_dir} "
                                              f"({exc.strerror or type(exc).__name__})")
                            except Exception as exc:
                                db.rollback()
                                log.exception("import wydania %s przerwany", tag)
                                errors.append(f"{tag}: nieoczekiwany błąd ({type(exc).__name__}); "
                                              "szczegóły w logu serwera")
                        if page > 1 and complete:
                            state.next_page = 2 if len(releases) < 100 else page + 1
                        if page == 1 and len(releases) < 100:
                            state.next_page = 2
                            break
                    except Exception as exc:
                        errors.append(str(exc)[:180] if isinstance(exc, ImportFailure) else "Błąd pobierania listy wydań")
                        break
                try:
                    usuniete = przytnij_katalog(db, settings)
                except Exception as exc:
                    db.rollback()
                    log.exception("porzadkowanie katalogu wydan")
                    usuniete = []
                    errors.append(f"Porządkowanie starych wydań: {type(exc).__name__}; szczegóły w logu serwera")
                state = db.get(ReleaseImportStatus, 1)
                state.state = "error" if errors else "ok"
                if errors:
                    reszta = f" (i jeszcze {len(errors) - 3})" if len(errors) > 3 else ""
                    state.detail = "; ".join(errors[:3]) + reszta
                else:
                    state.detail = f"Dodano plików wydań: {count}. Przypisania maszyn bez zmian."
                    if usuniete:
                        state.detail += (f" Usunięto starsze wydania ({len(usuniete)}) — zostaje "
                                         f"{settings.release_keep_per_system} najnowszych na system.")
                if not errors:
                    state.last_success = utcnow()
                db.commit()
                return {"imported": count, "errors": errors[:3]}
        finally:
            connection.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": LOCK})
            connection.commit()


async def loop():
    if not get_settings().release_import_enabled:
        return
    while True:
        try:
            result = await asyncio.to_thread(sync_once)
            if result and result["errors"]:
                log.warning("import wydań: %s", result["errors"])
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Import wydań przerwany; ponowienie w następnym cyklu")
        await asyncio.sleep(get_settings().release_import_interval)
