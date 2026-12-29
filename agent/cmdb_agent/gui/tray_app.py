"""Ikona agenta w zasobniku systemowym.

Model watkow (wazny, bo latwo go zepsuc):

  watek glowny  - petla tkinter (okna MUSZA powstawac i zyc w tym watku),
  watek ikony   - pystray z wlasna petla komunikatow Windows.

Menu ikony nie dotyka widgetow bezposrednio: wrzuca polecenie do kolejki,
ktora watek glowny odpytuje przez root.after(). To jedyny bezpieczny sposob
polaczenia dwoch petli zdarzen - wolanie tkinter prosto z watku ikony
konczy sie zawieszeniem albo cichym uszkodzeniem interfejsu.

Ikona nie wymaga uprawnien administratora: czyta wylacznie plik statusu,
a operacje wymagajace uprawnien (ustawienia, wymuszona synchronizacja)
uruchamia jako osobny, podniesiony proces.
"""
from __future__ import annotations

import logging
import queue
import threading
import subprocess
import sys
from pathlib import Path
import tkinter as tk
from tkinter import messagebox

from .. import status as status_module
from ..config import AgentConfig, default_config_path
from .common import is_windows, open_in_shell, run_agent_elevated, trigger_scheduled_task
from .status_window import StatusWindow
from ..proces import srodowisko_dla_potomka, flagi_bez_okna
from . import appearance, instance
from .appearance import brand_window

log = logging.getLogger(__name__)

POLL_MS = 200
TRAY_REFRESH_MS = 30_000

# Kolor paska stanu na ikonie w zasobniku - widoczny bez otwierania czegokolwiek.
ICON_COLORS = {
    "ok": (34, 160, 90),
    "error": (210, 50, 50),
    "offline": (230, 160, 20),
    "never": (140, 150, 162),
    "not_configured": (140, 150, 162),
}


def _make_icon_image(state: str):
    """Znak marki na kafelku, dol kafelka w barwie stanu - bez dolaczanych plikow.

    Pasek stanu lezy ponizej znaku, wiec go nie zaslania, a przy 16 px w
    zasobniku nadal ma trzy piksele wysokosci - dosc, zeby kolor byl widoczny.
    """
    from PIL import Image, ImageDraw

    size = 64
    image = appearance.mark_image(size=size, tile=True)
    color = ICON_COLORS.get(state, ICON_COLORS["never"])
    band = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ImageDraw.Draw(band).rounded_rectangle((0, 0, size - 1, size - 1), radius=14, fill=color + (255,))
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rectangle((0, 51, size, size), fill=255)
    image.paste(band, (0, 0), mask)
    return image


class TrayApp:
    def __init__(self, config: AgentConfig):
        self.config = config
        self.commands: queue.Queue = queue.Queue()
        self.icon = None
        self._current_state = ""
        self.restart_requested = False
        self._executable_signature = self._file_signature()

        # Przed pierwszym oknem, inaczej Windows zdazy nadac przyciskowi
        # na pasku zadan identyfikator wyliczony z nazwy procesu.
        appearance.use_app_identity()
        self.root = tk.Tk()
        self.root.withdraw()          # ikona zyje w zasobniku, nie na pasku zadan
        self.root.title("Nexassert Agent")
        brand_window(self.root)

        self.status_window = StatusWindow(
            self.root,
            config,
            on_sync=self.request_sync,
            on_settings=self.open_settings,
            on_open_log=self.open_log,
        )

    # --- polecenia z menu (wykonywane w watku glownym) --------------------

    def request_sync(self) -> None:
        """Wymusza przebieg. Najpierw zadanie harmonogramu (dziala jako SYSTEM
        i zbierze komplet danych), a gdy sie nie da - podniesienie uprawnien."""
        if is_windows() and trigger_scheduled_task():
            log.info("wymuszono przebieg zadania harmonogramu")
            return
        log.info("zadanie niedostepne - uruchamiam agenta z podniesieniem uprawnien")
        if not run_agent_elevated(["run"]):
            messagebox.showwarning(
                "Synchronizacja",
                "Nie udało się uruchomić synchronizacji.\n\n"
                "Agent zsynchronizuje się samoczynnie przy następnym przebiegu "
                "zaplanowanego zadania.",
            )

    def open_settings(self) -> None:
        """Ustawienia wymagaja zapisu do katalogu programu, wiec zawsze
        uruchamiamy je jako osobny, podniesiony proces."""
        if not run_agent_elevated(["configure"], gui=True):
            messagebox.showwarning(
                "Ustawienia",
                "Zmiana ustawień wymaga uprawnień administratora.\n\n"
                "Uruchom ponownie i potwierdź monit systemu Windows.",
            )

    def _connection_target(self) -> tuple[str, str | None]:
        """Adres serwera i plik CA dla sprawdzenia polaczenia.

        Ikona chodzi jako zwykly uzytkownik, a agent.conf jest zastrzezony dla
        SYSTEM i administratorow - wiec konfiguracja jest tu zwykle pusta,
        choc agent jest skonfigurowany. Adres bierzemy wtedy z publicznego
        statusu, tak samo jak okno statusu.
        """
        if self.config.server_url:
            return self.config.server_url, self.config.ca_bundle
        snapshot = status_module.read(self.config)
        return snapshot.server_url, snapshot.ca_bundle or None

    def run_diagnostics(self) -> None:
        """Diagnostyka jest tylko odczytem sieci - nie wymaga uprawnien."""
        server_url, ca_bundle = self._connection_target()
        if not server_url:
            messagebox.showinfo(
                "Diagnostyka", "Agent nie ma jeszcze ustawionego adresu serwera."
            )
            return
        from ..diagnose import render_report

        report, healthy = render_report(server_url, ca_bundle)
        if healthy:
            messagebox.showinfo("Diagnostyka połączenia", report)
        else:
            messagebox.showwarning("Diagnostyka połączenia", report)

    def open_log(self) -> None:
        log_path = self.config.data_dir / "agent.log"
        if not log_path.is_file():
            messagebox.showinfo("Dziennik", f"Dziennik nie istnieje jeszcze:\n{log_path}")
            return
        open_in_shell(log_path)

    def show_status(self) -> None:
        self.status_window.show()

    def quit(self) -> None:
        if self.icon is not None:
            self.icon.stop()
        self.root.quit()

    # --- most miedzy watkiem ikony a watkiem glownym ----------------------

    def _enqueue(self, name: str):
        def handler(*_args):
            self.commands.put(name)

        return handler

    def _poll_commands(self) -> None:
        try:
            while True:
                command = self.commands.get_nowait()
                handler = {
                    "status": self.show_status,
                    "sync": self.request_sync,
                    "settings": self.open_settings,
                    "doctor": self.run_diagnostics,
                    "log": self.open_log,
                    "quit": self.quit,
                }.get(command)
                if handler:
                    try:
                        handler()
                    except Exception:  # zaden blad menu nie moze ubic ikony
                        log.exception("blad obslugi polecenia '%s'", command)
        except queue.Empty:
            pass
        self.root.after(POLL_MS, self._poll_commands)

    # --- ikona ------------------------------------------------------------

    def _build_icon(self):
        import pystray

        menu = pystray.Menu(
            pystray.MenuItem("Status agenta...", self._enqueue("status"), default=True),
            pystray.MenuItem("Synchronizuj teraz", self._enqueue("sync")),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Ustawienia...", self._enqueue("settings")),
            pystray.MenuItem("Sprawdź połączenie", self._enqueue("doctor")),
            pystray.MenuItem("Pokaż dziennik", self._enqueue("log")),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Zakończ", self._enqueue("quit")),
        )
        snapshot = status_module.read(self.config)
        self._current_state = snapshot.last_status
        return pystray.Icon(
            "cmdb-agent",
            _make_icon_image(snapshot.last_status),
            self._tooltip(snapshot),
            menu,
        )

    @staticmethod
    def _tooltip(snapshot) -> str:
        if snapshot.last_sync_at:
            when = status_module.format_relative(snapshot.last_sync_at)
            return f"Nexassert Agent - ostatnia synchronizacja {when}"
        return "Nexassert Agent - brak synchronizacji"

    def _refresh_icon(self) -> None:
        """Kolor i podpowiedz ikony odswiezane cyklicznie z pliku statusu."""
        try:
            signature = self._file_signature()
            if self._executable_signature is not None and signature is not None and signature != self._executable_signature:
                # Restart w tej samej sesji uzytkownika, nigdy jako SYSTEM.
                self.restart_requested = True
                self.quit()
                return
            snapshot = status_module.read(self.config)
            if self.icon is not None:
                self.icon.title = self._tooltip(snapshot)
                if snapshot.last_status != self._current_state:
                    self.icon.icon = _make_icon_image(snapshot.last_status)
                    self._current_state = snapshot.last_status
        except Exception:
            log.exception("nie udalo sie odswiezyc ikony")
        self.root.after(TRAY_REFRESH_MS, self._refresh_icon)

    @staticmethod
    def _file_signature():
        if sys.platform != "win32" or not getattr(sys, "frozen", False):
            return None
        try:
            info = Path(sys.executable).stat()
            return info.st_mtime_ns, info.st_size
        except OSError:
            return None

    # --- uruchomienie -----------------------------------------------------

    def run(self) -> int:
        self.icon = self._build_icon()
        threading.Thread(target=self.icon.run, name="cmdb-tray", daemon=True).start()

        self.root.after(POLL_MS, self._poll_commands)
        self.root.after(TRAY_REFRESH_MS, self._refresh_icon)

        # Takze pierwszy start jest cichy. Okna otwieraja tylko akcje menu.
        self.root.mainloop()
        return 0


def run_tray(config: AgentConfig) -> int:
    try:
        import pystray  # noqa: F401
        from PIL import Image  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "brak bibliotek interfejsu graficznego (pystray, Pillow): " + str(exc)
        ) from exc

    token = instance.acquire()
    if token is False:
        return 0
    app = None
    try:
        log.info("uruchamiam ikone w zasobniku, konfiguracja: %s", default_config_path())
        app = TrayApp(config)
        result = app.run()
    finally:
        instance.release(token)
        if app is not None:
            app.root.destroy()
    if app.restart_requested:
        arguments = [sys.executable]
        if config._source_path:
            arguments += ["--config", str(config._source_path)]
        subprocess.Popen([*arguments, "gui"], creationflags=flagi_bez_okna(), env=srodowisko_dla_potomka())
    return result
