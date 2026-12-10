"""Konfiguracja i trwały stan agenta."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import time

import pytest

from cmdb_agent.config import AgentConfig, load_config
from cmdb_agent.state import AgentState, StateWriteError, load_state, save_state


def test_http_server_url_is_rejected():
    """Token wędruje w nagłówku - po http wyciekałby otwartym tekstem."""
    config = AgentConfig(server_url="http://cmdb.firma.pl")
    with pytest.raises(ValueError, match="https"):
        config.validate()


def test_missing_server_url_is_rejected():
    with pytest.raises(ValueError, match="adresu serwera"):
        AgentConfig().validate()


def test_missing_ca_file_is_rejected(tmp_path):
    config = AgentConfig(server_url="https://cmdb.firma.pl", ca_bundle=str(tmp_path / "brak.pem"))
    with pytest.raises(ValueError, match="CA"):
        config.validate()


def test_malformed_pin_is_rejected():
    config = AgentConfig(server_url="https://cmdb.firma.pl", pin_sha256="za-krotki")
    with pytest.raises(ValueError, match="SHA-256"):
        config.validate()


def test_valid_config_passes(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----", encoding="utf-8")
    config = AgentConfig(
        server_url="https://cmdb.firma.pl", ca_bundle=str(ca), pin_sha256="ab" * 32
    )
    config.validate()


def test_precedence_file_then_env_then_cli(tmp_path, monkeypatch):
    config_file = tmp_path / "agent.conf"
    config_file.write_text(
        json.dumps({"server_url": "https://z-pliku.pl", "report_interval_seconds": 111}),
        encoding="utf-8",
    )
    monkeypatch.setenv("CMDB_AGENT_SERVER_URL", "https://ze-srodowiska.pl")

    config = load_config(config_file, overrides={"server_url": "https://z-cli.pl"})
    assert config.server_url == "https://z-cli.pl"          # CLI wygrywa
    assert config.report_interval_seconds == 111            # z pliku, nienadpisane

    config = load_config(config_file, overrides={"server_url": None})
    assert config.server_url == "https://ze-srodowiska.pl"  # środowisko nad plikiem


def test_state_round_trip_and_permissions(tmp_path):
    """Zapis i odczyt stanu, z uprawnieniami zawężonymi do właściciela.

    Na Windows katalog jest zastrzegany dla SYSTEM i administratorów, więc
    zwykły użytkownik dostaje czytelny błąd zamiast zapisu - to zamierzone,
    bo w pliku leży poświadczenie maszyny.
    """
    path = tmp_path / "sub" / "agent-state.json"
    state = AgentState(
        agent_token="cmdb_agt_abcdefghijkl_sekret",
        asset_id="asset-1",
        tenant_slug="firma",
        machine_id="win-uuid-1",
    )

    try:
        save_state(path, state)
    except StateWriteError as exc:
        assert os.name == "nt", "na POSIX zapis do własnego katalogu musi się udać"
        assert "administrator" in str(exc).lower()
        return

    loaded = load_state(path)
    assert loaded.agent_token == state.agent_token
    assert loaded.is_enrolled

    if os.name == "posix":
        # Plik zawiera sekret - nie może być czytelny dla innych użytkowników.
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode == 0o600, oct(mode)
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_save_state_fails_fast_without_permissions(tmp_path):
    """Regresja: przy braku uprawnień tempfile.mkstemp na Windows nie zgłaszał
    błędu, tylko ponawiał probe do 10 000 razy - agent wyglądał na zawieszony.
    Zapis ma się kończyć natychmiast, powodzeniem albo czytelnym błędem."""
    path = tmp_path / "sub" / "agent-state.json"
    started = time.monotonic()
    try:
        save_state(path, AgentState(agent_token="t", asset_id="a"))
    except StateWriteError:
        pass
    assert time.monotonic() - started < 5.0, "zapis stanu trwał podejrzanie długo"


def test_corrupted_state_is_treated_as_not_enrolled(tmp_path):
    path = tmp_path / "agent-state.json"
    path.write_text("{to nie jest json", encoding="utf-8")
    assert load_state(path).is_enrolled is False


def test_unknown_fields_in_state_are_ignored(tmp_path):
    """Stan zapisany przez nowszą wersję agenta nie może wywrócić starszej."""
    path = tmp_path / "agent-state.json"
    path.write_text(
        json.dumps({"agent_token": "t", "asset_id": "a", "pole_z_przyszlosci": 1}),
        encoding="utf-8",
    )
    assert load_state(path).agent_token == "t"


# --- uprawnienia na Windows -------------------------------------------------

def test_icacls_uses_inheritance_flags_only_for_directories():
    """Flagi (OI)(CI) opisują dziedziczenie i mają sens wyłącznie dla katalogów.

    Użyte na pliku icacls przyjmuje bez protestu - zgłasza "Successfully
    processed 1 files" - ale tworzy ACL, w której nikt nie ma żadnych
    uprawnień. Plik staje się nieczytelny także dla agenta, i to po cichu.
    """
    from cmdb_agent.state import icacls_command

    katalog = icacls_command(Path(r"C:\ProgramData\CMDB"), True, None)
    plik = icacls_command(Path(r"C:\ProgramData\CMDB\agent-state.json"), False, None)

    assert all("(OI)(CI)F" in a for a in katalog if a.startswith("*"))
    assert not any("(OI)" in a for a in plik), "flagi dziedziczenia na pliku"
    assert all(a.endswith(":F") for a in plik if a.startswith("*"))


def test_icacls_grants_access_to_the_account_running_the_agent():
    """Bez tego agent na zwykłym koncie odbiera dostęp samemu sobie: nie
    odczyta własnej konfiguracji ani stanu, a katalog zostaje zablokowany."""
    from cmdb_agent.state import icacls_command

    sid = "S-1-5-21-111-222-333-1001"
    polecenie = icacls_command(Path("/tmp/x"), True, sid)
    assert f"*{sid}:(OI)(CI)F" in polecenie
    assert "*S-1-5-18:(OI)(CI)F" in polecenie          # SYSTEM
    assert "*S-1-5-32-544:(OI)(CI)F" in polecenie      # Administratorzy


def test_icacls_does_not_duplicate_system_grant():
    """Zadanie harmonogramu działa jako SYSTEM - nie dokładamy drugiego wpisu."""
    from cmdb_agent.state import icacls_command

    polecenie = icacls_command(Path("/tmp/x"), True, "S-1-5-18")
    assert polecenie.count("*S-1-5-18:(OI)(CI)F") == 1


def test_config_with_utf8_bom_is_accepted(tmp_path):
    """Windows PowerShell 5.1 zapisuje pliki z "-Encoding UTF8" wraz ze
    znacznikiem BOM, tak samo Notatnik. Parser JSON w Pythonie kończy się
    wtedy błędem "Unexpected UTF-8 BOM" - agent nie wstawał po instalacji.
    """
    path = tmp_path / "agent.conf"
    tresc = json.dumps({"server_url": "https://cmdb.firma.pl", "report_interval_seconds": 900})
    path.write_bytes(b"\xef\xbb\xbf" + tresc.encode("utf-8"))   # BOM + JSON

    config = load_config(path)
    assert config.server_url == "https://cmdb.firma.pl"
    assert config.report_interval_seconds == 900


def test_config_without_bom_still_works(tmp_path):
    path = tmp_path / "agent.conf"
    path.write_text(json.dumps({"server_url": "https://bez-bom.pl"}), encoding="utf-8")
    assert load_config(path).server_url == "https://bez-bom.pl"


def test_config_with_polish_characters(tmp_path):
    """Ścieżka do certyfikatu może zawierać polskie znaki."""
    path = tmp_path / "agent.conf"
    sciezka_ca = tmp_path / "certyfikat-firmy.pem"
    sciezka_ca.write_text("-----BEGIN CERTIFICATE-----", encoding="utf-8")
    path.write_bytes(
        b"\xef\xbb\xbf" + json.dumps({
            "server_url": "https://cmdb.firma.pl",
            "ca_bundle": str(sciezka_ca),
        }, ensure_ascii=False).encode("utf-8")
    )
    config = load_config(path)
    config.validate()
    assert config.ca_bundle == str(sciezka_ca)


def test_broken_config_gives_readable_error_not_traceback(tmp_path, capsys):
    """Uszkodzony agent.conf kończył się śladem stosu, a w wersji spakowanej
    dodatkowo komunikatem PyInstallera "Failed to execute script" - z czego
    nie wynikało nic użytecznego."""
    from cmdb_agent.main import main

    cfg = tmp_path / "agent.conf"
    cfg.write_text("{to nie jest poprawny json", encoding="utf-8")

    kod = main(["--config", str(cfg), "status"])
    assert kod == 1
