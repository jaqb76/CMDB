"""Ikona w zasobniku jako zwykly uzytkownik - bez dostepu do agent.conf.

Na Windows agent.conf jest zastrzezony dla SYSTEM i administratorow, a ikona
startuje przy logowaniu bez podniesienia uprawnien. Konfiguracja jest wtedy
pusta, choc agent jest skonfigurowany - i ikona nie moze z tego wnioskowac,
ze adresu serwera nie ma. Bez wyswietlacza, sieci i uprawnien administratora.
"""
import json
import logging
from unittest.mock import Mock

import pytest

from cmdb_agent import diagnose, main as agent_main, status
from cmdb_agent.config import AgentConfig
from cmdb_agent.gui import tray_app
from cmdb_agent.state import AgentState


def _bez_dostepu(tmp_path) -> AgentConfig:
    config = AgentConfig(data_dir=tmp_path)
    config.config_access_denied = tmp_path / "agent.conf"
    return config


@pytest.mark.parametrize("polecenie,ostrzega", [("gui", False), ("status", True), ("doctor", True)])
def test_ostrzezenie_o_agent_conf_tylko_poza_ikona(monkeypatch, tmp_path, caplog, polecenie, ostrzega):
    monkeypatch.setattr(agent_main, "load_config", lambda *_: _bez_dostepu(tmp_path))
    # setup_logging zdejmuje wszystkie handlery, takze ten, ktorym slucha caplog.
    monkeypatch.setattr(agent_main, "setup_logging", lambda _: None)
    monkeypatch.setattr(agent_main, "load_state", lambda _: AgentState())
    for nazwa in ("do_gui", "do_status", "do_doctor"):
        monkeypatch.setattr(agent_main, nazwa, Mock(return_value=0))
    caplog.set_level(logging.DEBUG)

    assert agent_main.main([polecenie]) == 0

    ostrzezenia = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    if ostrzega:
        # Z wiersza polecen rada "uruchom jako administrator" jest trafna.
        assert any("uruchom wiersz polecen jako administrator" in m for m in ostrzezenia)
    else:
        assert ostrzezenia == []
        assert any("publiczny status" in r.getMessage() for r in caplog.records)


def _ikona(config: AgentConfig):
    app = tray_app.TrayApp.__new__(tray_app.TrayApp)
    app.config = config
    return app


@pytest.fixture
def diagnostyka(monkeypatch):
    render = Mock(return_value=("raport", True))
    okno = Mock()
    monkeypatch.setattr(diagnose, "render_report", render)
    monkeypatch.setattr(tray_app, "messagebox", okno)
    return render, okno


def test_sprawdz_polaczenie_bez_uprawnien_bierze_adres_z_publicznego_statusu(tmp_path, diagnostyka):
    render, okno = diagnostyka
    ca = str(tmp_path / "firma-ca.pem")
    # Tak publikuje status zadanie SYSTEM, ktore konfiguracje czyta.
    status.publish(AgentConfig(server_url="https://cmdb.example", ca_bundle=ca, data_dir=tmp_path),
                   AgentState())

    _ikona(AgentConfig(data_dir=tmp_path)).run_diagnostics()

    render.assert_called_once_with("https://cmdb.example", ca)
    okno.showinfo.assert_called_once_with("Diagnostyka połączenia", "raport")


def test_status_ze_starszej_wersji_bez_pliku_ca(tmp_path, diagnostyka):
    # Plik zapisany przez workera sprzed tej zmiany nie ma pola ca_bundle.
    render, _ = diagnostyka
    publiczny = tmp_path / "public"
    publiczny.mkdir()
    (publiczny / "status.json").write_text(json.dumps({"server_url": "https://cmdb.example"}))

    _ikona(AgentConfig(data_dir=tmp_path)).run_diagnostics()

    render.assert_called_once_with("https://cmdb.example", None)


def test_ikona_z_uprawnieniami_uzywa_wlasnej_konfiguracji(monkeypatch, tmp_path, diagnostyka):
    render, _ = diagnostyka
    monkeypatch.setattr(tray_app.status_module, "read", Mock(side_effect=AssertionError("niepotrzebny")))

    _ikona(AgentConfig(server_url="https://cmdb.example", data_dir=tmp_path)).run_diagnostics()

    render.assert_called_once_with("https://cmdb.example", None)


def test_bez_adresu_nigdzie_nie_sprawdza_polaczenia(tmp_path, diagnostyka):
    render, okno = diagnostyka

    _ikona(AgentConfig(data_dir=tmp_path)).run_diagnostics()

    render.assert_not_called()
    assert "adresu serwera" in okno.showinfo.call_args.args[1]
