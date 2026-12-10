"""Konfiguracja agenta.

Priorytet: argumenty CLI > zmienne środowiskowe > plik konfiguracyjny > domyślne.
Plik konfiguracyjny leży obok stanu agenta:
  Windows: %ProgramData%\\CMDB\\agent.conf
  Linux:   /etc/cmdb-agent/agent.conf
"""
from __future__ import annotations

import json
import logging
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path


# --- budżet rejestracji uruchamianej z okna ustawień -------------------------
# Rejestracja w tle może sobie pozwolić na cierpliwość (4 próby po 60 s).
# Rejestracja z okna jest interaktywna - ktoś na nią patrzy - więc skracamy
# budżet, żeby użytkownik dostał odpowiedź w kilkanaście sekund zamiast po
# czterech minutach.
INTERACTIVE_TIMEOUT_SECONDS = 15
INTERACTIVE_MAX_RETRIES = 2

# Limit podprocesu MUSI być większy niż budżet agenta, inaczej okno ubija go,
# zanim ten zdąży zwrócić zrozumiały błąd - i zamiast "brak łączności"
# użytkownik widzi surowy wyjątek Pythona. Pilnuje tego test.
INTERACTIVE_PROCESS_TIMEOUT = 120


def default_data_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("ProgramData", r"C:\ProgramData")
        return Path(base) / "CMDB"
    if sys.platform == "darwin":
        return Path("/Library/Application Support/cmdb-agent")
    return Path("/var/lib/cmdb-agent")


def default_config_path() -> Path:
    if sys.platform == "win32":
        return default_data_dir() / "agent.conf"
    return Path("/etc/cmdb-agent/agent.conf")


@dataclass
class AgentConfig:
    # Adres serwera CMDB. Wyłącznie https - agent odmawia wysyłki po http.
    server_url: str = ""
    # Token rejestracyjny firmy (używany tylko przy pierwszym uruchomieniu).
    enrollment_token: str = ""
    # Własny plik CA - dla wewnętrznego PKI firmy.
    ca_bundle: str | None = None
    # Opcjonalne przypięcie certyfikatu: SHA-256 certyfikatu serwera (hex).
    pin_sha256: str | None = None

    report_interval_seconds: int = 3600
    # Losowe rozproszenie startu, żeby 500 maszyn nie uderzyło w serwer naraz.
    jitter_seconds: int = 300
    timeout_seconds: int = 60
    max_retries: int = 4

    # Zbieranie listy procesów bywa uznawane za nadmiarowe - można wyłączyć.
    collect_processes: bool = True
    collect_services: bool = True
    collect_updates: bool = True
    # Wykrywanie BRAKUJĄCYCH poprawek. Na Linuksie to odczyt z lokalnego
    # indeksu pakietów - szybkie i bez ruchu sieciowego. Na Windows oznacza
    # odpytanie usługi Windows Update, które potrafi trwać kilka minut.
    collect_pending_updates: bool = True
    # Linux: agent sam pobiera indeks pakietów (apt update / dnf makecache)
    # do WŁASNEGO katalogu danych, nie ruszając systemowego. Bez tego na
    # maszynach, na których nikt nie robi "apt update", lista braków opiera
    # się na indeksie sprzed miesięcy. Wymaga dostępu maszyny do repozytoriów.
    refresh_package_index: bool = True
    # Co ile godzin najwyżej odświeżać ten indeks.
    package_index_max_age_hours: int = 24
    # Maksymalna liczba pozycji na listę - zabezpieczenie przed gigantycznym raportem.
    max_items_per_section: int = 5000

    # Runtime values from the authenticated CMDB policy only. Local files/env
    # and the GUI cannot enable/configure discovery (see _apply).
    discovery_enabled: bool = False
    discovery_auto_subnets: bool = True
    discovery_cidrs: list[str] = field(default_factory=list)
    discovery_interval_seconds: int = 86400
    discovery_max_hosts: int = 1024
    discovery_rate: int = 32
    discovery_budget_seconds: int = 300

    data_dir: Path = field(default_factory=default_data_dir)
    log_level: str = "INFO"

    # Ustawiane, gdy plik konfiguracyjny istnieje, ale bieżący użytkownik nie
    # ma do niego dostępu - agent działa dalej na wartościach domyślnych,
    # a polecenie może o tym poinformować.
    config_access_denied: Path | None = None
    _source_path: Path | None = field(default=None, init=False, repr=False)

    @property
    def state_path(self) -> Path:
        return self.data_dir / "agent-state.json"

    @property
    def spool_dir(self) -> Path:
        return self.data_dir / "spool"

    def validate(self) -> None:
        from .discovery import validate_config
        validate_config(self)
        if not self.server_url:
            raise ValueError("nie ustawiono adresu serwera (--server / CMDB_AGENT_SERVER_URL)")
        if not self.server_url.startswith("https://"):
            raise ValueError(
                "adres serwera musi zaczynać się od https:// - agent nie wysyła "
                "danych ani tokenów po nieszyfrowanym połączeniu"
            )
        if self.ca_bundle and not Path(self.ca_bundle).is_file():
            raise ValueError(f"nie znaleziono pliku CA: {self.ca_bundle}")
        if self.pin_sha256 and len(self.pin_sha256.replace(":", "")) != 64:
            raise ValueError("pin_sha256 musi być 64-znakowym skrótem SHA-256 w zapisie hex")


_ENV_MAP = {
    "CMDB_AGENT_SERVER_URL": "server_url",
    "CMDB_AGENT_TOKEN": "enrollment_token",
    "CMDB_AGENT_CA_BUNDLE": "ca_bundle",
    "CMDB_AGENT_PIN_SHA256": "pin_sha256",
    "CMDB_AGENT_INTERVAL": "report_interval_seconds",
    "CMDB_AGENT_TIMEOUT": "timeout_seconds",
    "CMDB_AGENT_MAX_RETRIES": "max_retries",
    "CMDB_AGENT_LOG_LEVEL": "log_level",
}

_INT_FIELDS = {
    "report_interval_seconds",
    "jitter_seconds",
    "timeout_seconds",
    "max_retries",
    "max_items_per_section",
    "package_index_max_age_hours",
    "discovery_interval_seconds", "discovery_max_hosts", "discovery_rate", "discovery_budget_seconds",
}
_BOOL_FIELDS = {"collect_processes", "collect_services", "collect_updates",
                "collect_pending_updates", "refresh_package_index",
                "discovery_enabled", "discovery_auto_subnets"}


def load_config(config_path: Path | None = None, overrides: dict | None = None) -> AgentConfig:
    config = AgentConfig()
    path = config_path or default_config_path()

    try:
        # utf-8-sig, a nie utf-8: Windows PowerShell 5.1 zapisuje pliki
        # z "-Encoding UTF8" wraz ze znacznikiem BOM, tak samo Notatnik.
        # json.loads na takim tekście kończy się błędem "Unexpected UTF-8 BOM".
        # utf-8-sig zdejmuje znacznik, gdy jest, i nie przeszkadza, gdy go nie ma.
        raw_text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raw_text = None
    except PermissionError:
        # Sytuacja normalna na Windows: agent.conf zawiera token firmowy, więc
        # instalator zawęża do niego dostęp do SYSTEM i administratorów.
        # Zwykły użytkownik uruchamiający 'show' czy 'status' ma dostać
        # zrozumiałą informację, a nie ślad stosu.
        config.config_access_denied = path
        raw_text = None
    except OSError as exc:
        raise ValueError(f"nie mogę odczytać pliku konfiguracyjnego {path}: {exc}") from exc

    if raw_text is not None:
        try:
            _apply(config, json.loads(raw_text))
        except json.JSONDecodeError as exc:
            raise ValueError(f"niepoprawny plik konfiguracyjny {path}: {exc}") from exc

    env_values = {
        field_name: os.environ[env_name]
        for env_name, field_name in _ENV_MAP.items()
        if os.environ.get(env_name)
    }
    _apply(config, env_values)

    if overrides:
        _apply(config, {k: v for k, v in overrides.items() if v is not None})

    config._source_path = path
    return config


def _apply(config: AgentConfig, values: dict) -> None:
    for key, value in values.items():
        if key.startswith("discovery_"):
            continue
        if key.startswith("_") or not hasattr(config, key):
            continue
        if key in _INT_FIELDS:
            value = int(value)
        elif key in _BOOL_FIELDS:
            value = str(value).strip().lower() in {"1", "true", "yes", "tak", "on"}
        elif key == "data_dir":
            value = Path(value)
        setattr(config, key, value)


def forget_enrollment_token(config: AgentConfig) -> None:
    """Usuwa zużyty bootstrap z konfiguracji dopiero po zapisaniu klucza maszyny.

    Plik zarządzany zewnętrznie może być tylko do odczytu. Wtedy ostrzegamy,
    ale nie odrzucamy już poprawnie zapisanego poświadczenia agenta.
    """
    from .state import _harden_file
    token, config.enrollment_token = config.enrollment_token, ""
    os.environ.pop("CMDB_AGENT_TOKEN", None)
    path = config._source_path
    if path is None or not path.is_file():
        return
    from uuid import uuid4
    tmp = path.with_name(f".{path.name}.{uuid4().hex}.enroll.tmp")
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or data.get("enrollment_token") != token:
            return
        data.pop("enrollment_token", None)
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            _harden_file(tmp)
            json.dump(data, handle, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except Exception as exc:
        logging.getLogger(__name__).warning(
            "nie usunięto tokenu rejestracyjnego z konfiguracji; usuń go ręcznie (%s)", type(exc).__name__)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
