"""Wspólne funkcje warstwy graficznej: uprawnienia i uruchamianie procesów.

Podział uprawnień:
  * ikona w zasobniku działa jako zalogowany użytkownik i tylko CZYTA status,
  * zapis konfiguracji i wymuszona synchronizacja wymagają administratora,
    więc uruchamiamy je jako osobny proces z podniesieniem uprawnień (UAC).

Dzięki temu nic, co chodzi cały czas na pulpicie, nie potrzebuje praw
administratora ani dostępu do pliku z tokenem.
"""
from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import sys
from pathlib import Path

from ..proces import srodowisko_dla_potomka

log = logging.getLogger(__name__)

TASK_NAME = "CMDB Agent"


def is_windows() -> bool:
    return sys.platform == "win32"


def is_admin() -> bool:
    if not is_windows():
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):  # pragma: no cover - tylko Windows
        return False


def agent_executable(gui: bool = False) -> tuple[str, list[str]]:
    """Zwraca (program, argumenty poprzedzające) do uruchomienia agenta.

    Tray i worker korzystają z jednego cmdb-agent.exe. Szukanie stałej nazwy
    pozwala też uruchomić zaktualizowany plik, gdy stary został przemianowany.
    """
    if getattr(sys, "frozen", False):
        candidate = Path(sys.executable).parent / ("cmdb-agent.exe" if is_windows() else "cmdb-agent")
        if candidate.is_file():
            return str(candidate), []
        return sys.executable, []
    return sys.executable, ["-m", "cmdb_agent.main"]


def _no_window_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if is_windows() else 0


def run_agent(
    args: list[str],
    config_path: Path | None = None,
    timeout: int = 300,
    extra_env: dict[str, str] | None = None,
):
    """Uruchamia agenta i czeka na wynik. Zwraca CompletedProcess.

    extra_env pozwala nadpisać ustawienia na czas jednego wywołania - okno
    ustawień korzysta z tego, żeby rejestracja odpowiadała szybko zamiast
    wyczerpywać pełny budżet ponowień przewidziany dla pracy w tle.
    """
    program, prefix = agent_executable()
    command = [program, *prefix]
    if config_path:
        command += ["--config", str(config_path)]
    command += args

    log.debug("uruchamiam: %s", command)
    return subprocess.run(
        command,
        capture_output=True,
        timeout=timeout,
        creationflags=_no_window_flags(),
        # Ikona jest spakowana onefile - bez wyczyszczenia zmiennych _PYI_*
        # uruchamiany agent odmawia startu.
        env=srodowisko_dla_potomka(extra_env),
    )


def run_agent_elevated(
    args: list[str], config_path: Path | None = None, gui: bool = False
) -> bool:
    """Uruchamia agenta z podniesieniem uprawnień (okno UAC).

    Zwraca True, jeśli użytkownik zaakceptował monit. Nie czekamy na wynik -
    ShellExecute nie daje uchwytu do procesu bez dodatkowej gimnastyki,
    a i tak odświeżamy status z pliku.
    """
    if not is_windows():  # pragma: no cover - podnoszenie uprawnien tylko na Windows
        result = run_agent(args, config_path)
        return result.returncode == 0

    program, prefix = agent_executable(gui=gui)
    parameters = list(prefix)
    if config_path:
        parameters += ["--config", str(config_path)]
    parameters += args
    quoted = subprocess.list2cmdline(parameters)

    previous_reset = os.environ.get("PYINSTALLER_RESET_ENVIRONMENT")
    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    try:
        # Wartości > 32 oznaczają powodzenie; 5 (ACCESS_DENIED) = użytkownik odmówił.
        # SW_HIDE dla pracy w tle; tylko konfiguracja ma otworzyć okno.
        result = ctypes.windll.shell32.ShellExecuteW(None, "runas", program, quoted, None, 1 if gui else 0)
        return int(result) > 32
    except (AttributeError, OSError) as exc:  # pragma: no cover - tylko Windows
        log.error("nie udało się podnieść uprawnień: %s", exc)
        return False
    finally:
        if previous_reset is None:
            os.environ.pop("PYINSTALLER_RESET_ENVIRONMENT", None)
        else:
            os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = previous_reset


def trigger_scheduled_task() -> bool:
    """Wymusza przebieg zadania harmonogramu (działa jako SYSTEM).

    Instalator nadaje grupie Użytkownicy prawo uruchomienia tego zadania,
    więc zwykle nie trzeba podnosić uprawnień.
    """
    if not is_windows():
        return False
    try:
        result = subprocess.run(
            ["schtasks", "/Run", "/TN", TASK_NAME],
            capture_output=True,
            timeout=30,
            creationflags=_no_window_flags(),
            env=srodowisko_dla_potomka(),
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("nie udało się uruchomić zadania '%s': %s", TASK_NAME, exc)
        return False


def open_in_shell(path: Path) -> None:
    """Otwiera plik domyślnym programem systemu (dziennik agenta)."""
    try:
        if is_windows():
            os.startfile(str(path))  # noqa: S606 - celowo, to jest akcja uzytkownika
        elif sys.platform == "darwin":  # pragma: no cover
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except (OSError, AttributeError) as exc:
        log.warning("nie mogę otworzyć %s: %s", path, exc)
