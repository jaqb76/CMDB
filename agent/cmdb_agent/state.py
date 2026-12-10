"""Trwały stan agenta - przede wszystkim jego własne poświadczenie.

Plik stanu zawiera sekret, więc zapisujemy go z restrykcyjnymi uprawnieniami:
  * POSIX  - chmod 0600 jeszcze przed zapisem treści,
  * Windows - icacls: tylko SYSTEM i Administratorzy (dziedziczenie wyłączone).
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from functools import lru_cache
from dataclasses import asdict, dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)


@dataclass
class AgentState:
    agent_token: str = ""
    asset_id: str = ""
    tenant_slug: str = ""
    machine_id: str = ""
    server_url: str = ""
    enrolled_at: str = ""

    # Ostatnia UDANA synchronizacja - to jest data pokazywana w oknie statusu.
    # Ustawiana wyłącznie po potwierdzeniu przyjęcia raportu przez serwer.
    last_sync_at: str = ""
    # Ostatnia próba, niezależnie od wyniku - pozwala odróżnić "cisza w eterze"
    # od "agent próbuje, ale serwer odmawia".
    last_attempt_at: str = ""
    last_status: str = "never"      # never | ok | error | offline
    last_error: str = ""
    last_sync_changed: bool = False
    last_report_hash: str = ""
    last_discovery_at: str = ""
    discovery_policy_revision: str = ""
    discovery_status: dict = field(default_factory=dict)

    @property
    def is_enrolled(self) -> bool:
        return bool(self.agent_token and self.asset_id)


def load_state(path: Path) -> AgentState:
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return AgentState()
    except PermissionError:
        # Plik zawiera poświadczenie maszyny, więc czyta go tylko SYSTEM
        # i administratorzy. Dla pozostałych agent zachowuje się jak
        # niezarejestrowany - stan i tak pokazuje im plik statusu.
        log.debug("brak dostępu do %s - bieżący użytkownik nie odczyta stanu", path)
        return AgentState()
    except (json.JSONDecodeError, OSError) as exc:
        log.warning("nie udało się odczytać stanu (%s) - traktuje jako brak rejestracji", exc)
        return AgentState()
    # Bierzemy tylko znane pola i tylko te obecne w pliku - reszta zostaje na
    # wartościach domyślnych. Dzięki temu stan zapisany przez nowszą wersję
    # agenta nie wywraca starszej, a brakujące pole nie nadpisuje domyślnego
    # typu pustym stringiem.
    known = {name: raw[name] for name in AgentState.__dataclass_fields__ if name in raw}
    try:
        return AgentState(**known)
    except TypeError as exc:
        log.warning("niezgodny format stanu (%s) - traktuje jako brak rejestracji", exc)
        return AgentState()


class StateWriteError(RuntimeError):
    """Nie udało się zapisać stanu - zwykle brak uprawnień."""


def save_state(path: Path, state: AgentState) -> None:
    """Zapisuje stan atomowo, z dostępem tylko dla SYSTEM i administratorów.

    Katalog zawężamy PRZED zapisem, żeby plik tymczasowy z poświadczeniem
    odziedziczył restrykcyjne uprawnienia już w chwili powstania - nie ma
    wtedy okna, w którym token leży szeroko dostępny.

    Nie używamy tempfile.mkstemp: gdy proces nie ma prawa zapisu w katalogu,
    mkstemp na Windows nie zgłasza błędu, tylko ponawia probe do 10 000 razy
    (os.access sprawdza atrybut "tylko do odczytu", a nie listę ACL). Agent
    sprawia wtedy wrażenie zawieszonego. Jedna próba przez os.open daje
    natychmiastowy, zrozumiały błąd.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    _harden_directory(path.parent)

    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp_path.unlink(missing_ok=True)
        fd = os.open(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except PermissionError as exc:
        raise StateWriteError(
            f"brak uprawnień do zapisu w {path.parent}. Katalog z poświadczeniem "
            "agenta jest zastrzeżony dla SYSTEM i administratorów - uruchom "
            "agenta jako administrator albo przez zadanie harmonogramu."
        ) from exc
    except OSError as exc:
        raise StateWriteError(
            f"nie mogę utworzyć pliku tymczasowego w {path.parent}: {exc}"
        ) from exc

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(asdict(state), handle, indent=2)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    _harden_file(path)


def _harden_file(path: Path) -> None:
    if os.name == "posix":
        os.chmod(path, 0o600)
        return
    if sys.platform == "win32":
        _icacls(path, is_directory=False)


def _harden_directory(path: Path) -> None:
    if os.name == "posix":
        os.chmod(path, 0o700)
        return
    if sys.platform == "win32":
        _icacls(path, is_directory=True)


def harden_public_directory(path: Path) -> None:
    """Katalog na plik statusu - do odczytu także dla zwykłych użytkowników.

    Agent chodzi jako SYSTEM, a ikona w zasobniku jako zalogowany użytkownik.
    Zamiast rozluźniać dostęp do katalogu z tokenem, publikujemy status
    w osobnym podkatalogu, w którym nie ma żadnych sekretów.
    """
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o755)
        return
    if sys.platform != "win32":  # pragma: no cover
        return
    try:
        subprocess.run(
            ["icacls", str(path), "/grant:r", "*S-1-5-32-545:(OI)(CI)RX"],  # BUILTIN\Users
            check=False,
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover - tylko Windows
        log.warning("nie udało się nadać praw odczytu do %s: %s", path, exc)


@lru_cache(maxsize=1)
def _current_user_sid() -> str | None:
    """SID konta, na którym działa agent."""
    try:
        result = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):  # pragma: no cover - tylko Windows
        return None
    text = result.stdout.decode("utf-8", errors="replace")
    for part in text.replace('"', "").split(","):
        part = part.strip()
        if part.startswith("S-1-"):
            return part
    return None


def icacls_command(path: Path, is_directory: bool, sid: str | None) -> list[str]:
    """Składa polecenie icacls nadające dostęp SYSTEM, administratorom i sid.

    Wydzielone, żeby dało się sprawdzić testem na dowolnym systemie - błąd
    w samych flagach nie daje się zauważyć w działaniu, bo icacls zgłasza
    powodzenie także wtedy, gdy nic nie nada.
    """
    prawa = "(OI)(CI)F" if is_directory else "F"
    grants = [f"*S-1-5-18:{prawa}", f"*S-1-5-32-544:{prawa}"]
    if sid and sid not in {"S-1-5-18", "S-1-5-32-544"}:
        grants.append(f"*{sid}:{prawa}")

    command = ["icacls", str(path), "/inheritance:r"]
    for grant in grants:
        command += ["/grant:r", grant]
    return command


def _icacls(path: Path, is_directory: bool) -> None:
    """Zdejmuje dziedziczenie i zostawia dostęp SYSTEM, administratorom
    oraz kontu, na którym działa agent.

    Rozróżnienie pliku od katalogu jest istotne: flagi dziedziczenia (OI)(CI)
    mają sens wyłącznie dla katalogów. Użyte na pliku icacls przyjmuje bez
    protestu ("Successfully processed 1 files"), ale tworzy ACL, w której nikt
    nie ma żadnych uprawnień - plik staje się nieczytelny także dla agenta,
    i to po cichu. Dla pliku nadajemy więc samo F.

    To ostatnie jest konieczne: bez niego agent uruchomiony na zwykłym koncie
    odbiera dostęp samemu sobie - nie odczyta już własnej konfiguracji ani nie
    zapisze stanu, a katalog użytkownika zostaje trwale zablokowany. Konto
    agenta i tak trzyma token, więc nadanie mu praw niczego nie ujawnia;
    chodzi o odcięcie POZOSTAŁYCH użytkowników maszyny.

    Przy pracy jako SYSTEM (zadanie harmonogramu) SID pokrywa się z już
    nadanym S-1-5-18 i nic nie dokładamy.
    """
    command = icacls_command(path, is_directory, _current_user_sid())
    try:
        subprocess.run(command, check=False, capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover - tylko Windows
        log.warning("nie udało się zawęzić uprawnień do %s: %s", path, exc)
