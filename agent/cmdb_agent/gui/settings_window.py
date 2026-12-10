"""Okno konfiguracji agenta: adres serwera i token rejestracyjny.

Uruchamiane na wyraźne żądanie użytkownika z menu
ikony w zasobniku. Zapisuje konfiguracje i od razu rejestruje maszynę,
żeby użytkownik od razu wiedział, czy dane są poprawne - zamiast czekać
do pierwszego przebiegu zadania.

Wymaga uprawnień administratora (zapis do katalogu programu), dlatego
uruchamiane jest w osobnym, podniesionym procesie.
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, replace
from uuid import uuid4
import logging
import queue
import subprocess
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from ..config import (
    INTERACTIVE_MAX_RETRIES,
    INTERACTIVE_PROCESS_TIMEOUT,
    INTERACTIVE_TIMEOUT_SECONDS,
    AgentConfig,
    default_config_path,
)
from ..state import load_state, _harden_file
from .. import status as status_module
from .common import is_admin, run_agent
from .appearance import apply_style

log = logging.getLogger(__name__)

PADDING = {"padx": 12, "pady": 6}

# Budżet rejestracji z okna - stale w config.py, żeby dało się je sprawdzić
# testem bez uruchamiania interfejsu graficznego.
INTERACTIVE_ENV = {
    "CMDB_AGENT_TIMEOUT": str(INTERACTIVE_TIMEOUT_SECONDS),
    "CMDB_AGENT_MAX_RETRIES": str(INTERACTIVE_MAX_RETRIES),
}
ENROLL_PROCESS_TIMEOUT = INTERACTIVE_PROCESS_TIMEOUT
TIMEOUT_RETURNCODE = -1


class SettingsWindow:
    def __init__(self, config: AgentConfig, config_path: Path | None = None):
        self.config = config
        self.config_path = config_path or default_config_path()
        self.saved = False
        self.results: queue.Queue = queue.Queue()
        self.check_results: queue.Queue = queue.Queue()

        self.root = tk.Tk()
        apply_style(self.root)
        self.root.title("Nexassert Agent - konfiguracja")
        self.root.resizable(False, False)
        self.root.minsize(640, 0)
        self.root.columnconfigure(0, weight=1)

        self.server_var = tk.StringVar(value=config.server_url)
        self.token_var = tk.StringVar(value=config.enrollment_token)
        self.ca_var = tk.StringVar(value=config.ca_bundle or "")
        # Przy świeżej konfiguracji proponujemy 4 h - tyle samo, co domyślnie w instalatorze.
        default_hours = max(1, config.report_interval_seconds // 3600) if config.server_url else 4
        self.interval_var = tk.StringVar(value=str(default_hours))
        self.processes_var = tk.BooleanVar(value=config.collect_processes)
        self.show_token_var = tk.BooleanVar(value=False)
        self.message_var = tk.StringVar(value="")

        self._build()
        self._center()

    # --- budowa okna ------------------------------------------------------

    def _build(self) -> None:
        frame = ttk.Frame(self.root, padding=24)
        frame.grid(sticky="nsew")

        ttk.Label(
            frame,
            text="Połączenie z Nexassert",
            style="Title.TLabel",
        ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 12))

        ttk.Label(frame, text="Adres serwera").grid(row=1, column=0, sticky="w", pady=4, padx=(0, 14))
        server_entry = ttk.Entry(frame, textvariable=self.server_var, width=48)
        server_entry.grid(row=1, column=1, columnspan=2, sticky="we", pady=4)
        ttk.Label(
            frame, text="np. https://cmdb.twojafirma.pl  (wymagane https)", foreground="#666"
        ).grid(row=2, column=1, columnspan=2, sticky="w")

        ttk.Label(frame, text="Token rejestracyjny").grid(row=3, column=0, sticky="w", pady=4, padx=(0, 14))
        self.token_entry = ttk.Entry(frame, textvariable=self.token_var, width=48, show="*")
        self.token_entry.grid(row=3, column=1, columnspan=2, sticky="we", pady=4)
        ttk.Checkbutton(
            frame, text="Pokaż token", variable=self.show_token_var, command=self._toggle_token
        ).grid(row=4, column=1, sticky="w")

        ttk.Separator(frame, orient="horizontal").grid(
            row=5, column=0, columnspan=3, sticky="we", pady=12
        )

        ttk.Label(frame, text="Certyfikat CA").grid(row=6, column=0, sticky="w", pady=4, padx=(0, 14))
        ttk.Entry(frame, textvariable=self.ca_var, width=38).grid(row=6, column=1, sticky="we", pady=4)
        ttk.Button(frame, text="Wybierz...", command=self._pick_ca).grid(row=6, column=2, sticky="w")
        ttk.Label(
            frame,
            text="tylko gdy serwer ma certyfikat wewnętrznego CA firmy",
            foreground="#666",
        ).grid(row=7, column=1, columnspan=2, sticky="w")

        ttk.Label(frame, text="Co ile godzin").grid(row=8, column=0, sticky="w", pady=4, padx=(0, 14))
        ttk.Spinbox(frame, from_=1, to=24, textvariable=self.interval_var, width=6).grid(
            row=8, column=1, sticky="w", pady=4
        )

        ttk.Checkbutton(
            frame, text="Zbieraj listę uruchomionych procesów", variable=self.processes_var
        ).grid(row=9, column=1, columnspan=2, sticky="w", pady=4)

        if is_admin():
            discovery = ttk.LabelFrame(frame, text="Wykrywanie urządzeń w sieci", padding=8)
            discovery.grid(row=10, column=0, columnspan=3, sticky="we", pady=(12, 4))
            ttk.Label(discovery, text="Zarządzane centralnie przez administratora Nexassert.",
                      wraplength=500).pack(anchor="w")
            self.discovery_state_var = tk.StringVar(value="Odczytywanie stanu…")
            ttk.Label(discovery, textvariable=self.discovery_state_var, wraplength=500,
                      foreground="#526176").pack(anchor="w", pady=(6, 0))
            self._refresh_discovery()

        self.message = ttk.Label(frame, textvariable=self.message_var, wraplength=520)
        self.message.grid(row=11, column=0, columnspan=3, sticky="w", pady=(12, 4))

        self.progress = ttk.Progressbar(frame, mode="indeterminate", length=520)

        buttons = ttk.Frame(frame)
        buttons.grid(row=13, column=0, columnspan=3, sticky="we", pady=(12, 0))
        # Sprawdzenie połączenia nie zapisuje niczego - można go użyć, zanim
        # zdecydujemy się na rejestracje.
        self.check_button = ttk.Button(
            buttons, text="Sprawdź połączenie", command=self._on_check
        )
        self.check_button.pack(side="left")
        self.save_button = ttk.Button(
            buttons, text="Zapisz ustawienia", command=self._on_save, style="Primary.TButton"
        )
        self.save_button.pack(side="right", padx=(8, 0))
        ttk.Button(buttons, text="Anuluj", command=self.root.destroy).pack(side="right")

        frame.columnconfigure(1, weight=1)
        server_entry.focus_set()

        if not is_admin():
            self._set_message(
                "Uwaga: okno nie ma uprawnień administratora - zapis konfiguracji "
                "może się nie powieść.",
                "#8a6100",
            )

    def _refresh_discovery(self):
        snapshot = status_module.read(self.config)
        self.discovery_state_var.set(status_module.discovery_label(snapshot))
        self.root.after(5000, self._refresh_discovery)

    def _center(self) -> None:
        self.root.update_idletasks()
        width = self.root.winfo_width()
        height = self.root.winfo_height()
        x = (self.root.winfo_screenwidth() - width) // 2
        y = (self.root.winfo_screenheight() - height) // 3
        self.root.geometry(f"+{x}+{y}")

    def _toggle_token(self) -> None:
        self.token_entry.configure(show="" if self.show_token_var.get() else "*")

    def _pick_ca(self) -> None:
        selected = filedialog.askopenfilename(
            title="Wybierz plik certyfikatu CA",
            filetypes=[("Certyfikaty", "*.pem *.crt *.cer"), ("Wszystkie pliki", "*.*")],
        )
        if selected:
            self.ca_var.set(selected)

    def _set_message(self, text: str, color: str = "#333") -> None:
        self.message_var.set(text)
        self.message.configure(foreground=color)

    # --- walidacja i zapis ------------------------------------------------

    def _collect(self) -> AgentConfig | None:
        server = self.server_var.get().strip().rstrip("/")
        token = self.token_var.get().strip()

        if not server:
            self._set_message("Podaj adres serwera.", "#a52222")
            return None
        if not server.startswith("https://"):
            self._set_message(
                "Adres musi zaczynać się od https:// - agent nie wysyła danych "
                "ani tokenu po nieszyfrowanym połączeniu.",
                "#a52222",
            )
            return None
        enrolled = self._already_enrolled(server)
        if not token and not enrolled:
            self._set_message("Podaj token rejestracyjny otrzymany od administratora.", "#a52222")
            return None
        if token and not token.startswith("cmdb_ent_"):
            self._set_message(
                "To nie wygląda na token rejestracyjny - powinien zaczynać się od 'cmdb_ent_'.",
                "#a52222",
            )
            return None

        ca = self.ca_var.get().strip()
        if ca and not Path(ca).is_file():
            self._set_message(f"Nie znaleziono pliku certyfikatu: {ca}", "#a52222")
            return None

        try:
            hours = max(1, min(24, int(self.interval_var.get())))
        except ValueError:
            self._set_message("Odstęp między raportami musi być liczbą godzin.", "#a52222")
            return None

        # Starsze instalacje zachowały zużyty bootstrap w agent.conf. Samo
        # zapisanie ustawień nie jest żądaniem ponownej rejestracji tym tokenem.
        if enrolled and token == self.config.enrollment_token:
            token = ""

        candidate = replace(self.config,
            server_url=server,
            enrollment_token=token,
            ca_bundle=ca or None,
            report_interval_seconds=hours * 3600,
            collect_processes=self.processes_var.get(),
            data_dir=self.config.data_dir,
        )
        try:
            candidate.validate()
        except ValueError as exc:
            self._set_message(str(exc), "#a52222")
            return None
        return candidate

    def _already_enrolled(self, server: str) -> bool:
        state = load_state(self.config.state_path)
        return state.is_enrolled and state.server_url.rstrip("/") == server.rstrip("/")

    def _write_config(self, candidate: AgentConfig) -> bool:
        tmp = self.config_path.with_name(f".{self.config_path.name}.{uuid4().hex}.tmp")
        try:
            # Zachowaj także ustawienia nieznane starszemu oknu konfiguracji.
            try:
                payload = json.loads(self.config_path.read_text(encoding="utf-8-sig"))
            except FileNotFoundError:
                payload = {}
            payload.update({k: str(v) if isinstance(v, Path) else v for k, v in asdict(candidate).items()
                            if not k.startswith(("_", "discovery_")) and k != "config_access_denied"})
            # Remove obsolete local scan controls, never persist server policy.
            payload = {k: v for k, v in payload.items() if not k.startswith("discovery_")}
            if not candidate.enrollment_token:
                payload.pop("enrollment_token", None)
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                _harden_file(tmp)
                json.dump(payload, handle, indent=2, ensure_ascii=False)
            os.replace(tmp, self.config_path)
            return True
        except (OSError, ValueError) as exc:
            messagebox.showerror("Zapis konfiguracji", f"Nie mogę zapisać konfiguracji: {exc}")
            return False
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    def _on_check(self) -> None:
        """Diagnostyka połączenia - bez zapisywania konfiguracji."""
        server = self.server_var.get().strip().rstrip("/")
        if not server.startswith("https://"):
            self._set_message("Podaj adres serwera zaczynający się od https://", "#a52222")
            return

        self.check_button.configure(state="disabled", text="Sprawdzam...")
        self._set_message("Sprawdzam połączenie...", "#333")
        ca = self.ca_var.get().strip() or None
        threading.Thread(
            target=self._check_worker, args=(server, ca), daemon=True
        ).start()
        self._poll_check_result()

    def _check_worker(self, server: str, ca: str | None) -> None:
        from ..diagnose import render_report

        try:
            report, healthy = render_report(server, ca)
            self.check_results.put((report, healthy))
        except Exception as exc:
            self.check_results.put((f"Diagnostyka nie powiodła się: {exc}", False))

    def _poll_check_result(self) -> None:
        try:
            report, healthy = self.check_results.get_nowait()
        except queue.Empty:
            self.root.after(150, self._poll_check_result)
            return

        self.check_button.configure(state="normal", text="Sprawdź połączenie")
        self._set_message(
            "Połączenie z serwerem działa." if healthy else "Połączenie nie działa - szczegóły poniżej.",
            "#1c6b34" if healthy else "#a52222",
        )
        self._show_report(report)

    def _show_report(self, report: str) -> None:
        window = tk.Toplevel(self.root)
        window.title("Diagnostyka połączenia")
        text = tk.Text(window, width=94, height=20, wrap="word", font=("Consolas", 9))
        text.insert("1.0", report)
        text.configure(state="disabled")
        text.pack(side="left", fill="both", expand=True, padx=10, pady=10)
        scroll = ttk.Scrollbar(window, command=text.yview)
        scroll.pack(side="right", fill="y")
        text.configure(yscrollcommand=scroll.set)
        ttk.Button(window, text="Zamknij", command=window.destroy).pack(pady=(0, 10))

    def _on_save(self) -> None:
        candidate = self._collect()
        if candidate is None:
            return
        if not self._write_config(candidate):
            return

        if self._already_enrolled(candidate.server_url) and not candidate.enrollment_token:
            self.saved = True
            messagebox.showinfo("Gotowe", "Zapisano ustawienia. Zostaną użyte przy następnej synchronizacji. "
                                "Możesz wybrać Synchronizuj teraz z menu ikony.")
            self.root.destroy()
            return

        self.save_button.configure(state="disabled")
        self.progress.grid(row=12, column=0, columnspan=3, sticky="we")
        self.progress.start(12)
        self._set_message("Rejestruję maszynę na serwerze...", "#333")

        # Rejestracja idzie przez sieć - w osobnym wątku, żeby okno nie zamarło.
        threading.Thread(target=self._enroll_worker, daemon=True).start()
        self._poll_enroll_result()

    def _enroll_worker(self) -> None:
        """Wątek roboczy NIE dotyka widgetów - wynik wraca kolejka.

        Tkinter nie jest wielowątkowy: wolanie root.after() spoza wątku
        z pętlą główną potrafi rzucić "main thread is not in main loop"
        albo po cichu uszkodzić interfejs. Kolejka odpytywana z wątku
        głównego to jedyny bezpieczny most.
        """
        try:
            result = run_agent(
                ["enroll"],
                self.config_path,
                timeout=ENROLL_PROCESS_TIMEOUT,
                extra_env=INTERACTIVE_ENV,
            )
            output = (result.stderr or b"").decode("utf-8", errors="replace")
            self.results.put((result.returncode, output))
        except subprocess.TimeoutExpired:
            self.results.put((TIMEOUT_RETURNCODE, ""))
        except Exception as exc:  # okno nie może zniknąć bez komunikatu
            self.results.put((1, str(exc)))

    def _poll_enroll_result(self) -> None:
        try:
            returncode, output = self.results.get_nowait()
        except queue.Empty:
            self.root.after(150, self._poll_enroll_result)
            return
        self._enroll_done(returncode, output)

    def _enroll_done(self, returncode: int, output: str) -> None:
        self.progress.stop()
        self.progress.grid_remove()
        self.save_button.configure(state="normal")

        if returncode == 0:
            self.saved = True
            state = load_state(self.config.state_path)
            firma = state.tenant_slug or "(nieznana)"
            messagebox.showinfo(
                "Gotowe",
                f"Maszyna została zarejestrowana w firmie: {firma}\n\n"
                "Agent będzie raportował automatycznie zgodnie z harmonogramem.",
            )
            self.root.destroy()
            return

        reason = _explain_failure(returncode, output)
        self._set_message(reason, "#a52222")
        messagebox.showerror("Rejestracja nie powiodła się", reason)

    def run(self) -> bool:
        self.root.mainloop()
        return self.saved


def _explain_failure(returncode: int, output: str) -> str:
    """Zamienia kod wyjścia i log na komunikat zrozumiały dla użytkownika."""
    if returncode == TIMEOUT_RETURNCODE:
        return (
            "Rejestracja nie odpowiedziała w wyznaczonym czasie.\n\n"
            "Najczęstsze przyczyny:\n"
            "- zapora blokuje połączenie (pakiety są odrzucane po cichu, "
            "więc agent czeka do końca limitu),\n"
            "- adres 'localhost' rozwiązuje się na IPv6, a serwer nasłuchuje "
            "tylko na IPv4 - spróbuj wpisać https://127.0.0.1:8443,\n"
            "- serwer nie zdążył wystartować.\n\n"
            "Szczegóły znajdziesz w dzienniku agenta (menu ikony: Pokaż dziennik)."
        )
    lowered = output.lower()
    if "certificate_verify_failed" in lowered or "certificate verify failed" in lowered:
        return (
            "Nie udało się zweryfikować certyfikatu serwera. Jeśli serwer używa "
            "certyfikatu wewnętrznego CA firmy, wskaż plik CA w polu 'Certyfikat CA'."
        )
    if returncode == 2 or "401" in output:
        return (
            "Serwer odrzucił token. Sprawdź, czy token nie został wycofany "
            "i czy skopiowałeś go w całości."
        )
    if returncode == 3:
        return (
            "Brak łączności z serwerem. Sprawdź adres, połączenie sieciowe "
            "i czy zapora przepuszcza ruch HTTPS do serwera Nexassert."
        )
    if returncode == 4:
        return (
            "Odcisk certyfikatu serwera nie zgadza się z przypiętym. "
            "Skontaktuj się z administratorem - może to oznaczać podszycie się pod serwer."
        )
    tail = output.strip().splitlines()[-1] if output.strip() else "brak szczegółów"
    return f"Rejestracja nie powiodła się (kod {returncode}): {tail}"


def open_settings(config: AgentConfig, config_path: Path | None = None) -> bool:
    return SettingsWindow(config, config_path).run()
