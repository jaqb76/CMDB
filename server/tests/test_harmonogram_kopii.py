"""Harmonogram kopii: terminy, rodzaj kopii, ponawianie i formularz w panelu.

Samego pg_dump pilnuje test_kopie.py - tutaj liczy sie, KIEDY kopia powstaje.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from cmdb_server.config import get_settings
from cmdb_server.db import SessionLocal
from cmdb_server.models import AuditLog, HarmonogramKopii, utcnow
from cmdb_server.services import harmonogram_kopii as hk
from cmdb_server.services import kopie

from .test_tenant_isolation import _extract_csrf, _login

HASLO = "haslo-harmonogramu-2026"


def _utc(*czesci) -> datetime:
    return datetime(*czesci, tzinfo=timezone.utc)


def _harmonogram(**pola) -> HarmonogramKopii:
    domyslne = dict(wlaczony=True, dni="0123456", godzina="03:00", dzien_tygodniowy=6,
                    dziennych=7, tygodniowych=4, obowiazuje_od=_utc(2026, 1, 1))
    return HarmonogramKopii(**{**domyslne, **pola})


@pytest.fixture
def utworzone(monkeypatch, tmp_path):
    """Atrapa tworzenia kopii: zapisuje, o co poproszono."""
    lista: list = []
    monkeypatch.setattr(get_settings(), "kopie_dir", str(tmp_path / "kopie"))
    monkeypatch.setattr(kopie, "utworz", lambda rodzaj, autor: (
        lista.append(rodzaj) or SimpleNamespace(nazwa="x", rozmiar=1, rodzaj=rodzaj)))
    monkeypatch.setattr(kopie, "rotuj", lambda **limity: lista.append(limity) or [])
    return lista


def _ustaw_zalegly(**pola) -> None:
    with SessionLocal() as db:
        wpis = hk.wczytaj(db)
        wpis.obowiazuje_od = utcnow() - timedelta(days=9)
        for nazwa, wartosc in pola.items():
            setattr(wpis, nazwa, wartosc)
        db.commit()


# --- terminy ----------------------------------------------------------------

def test_godzina_jest_lokalna_latem_i_zima():
    wpis = _harmonogram()
    assert hk.nastepny_termin(wpis, _utc(2026, 1, 10, 12)) == _utc(2026, 1, 11, 2)
    assert hk.nastepny_termin(wpis, _utc(2026, 7, 10, 12)) == _utc(2026, 7, 11, 1)


def test_nastepny_termin_omija_dni_wolne():
    # 2026-12-24 to czwartek; kopie tylko w poniedzialki.
    wpis = _harmonogram(dni="0")
    assert hk.nastepny_termin(wpis, _utc(2026, 12, 24, 12)) == _utc(2026, 12, 28, 2)
    assert hk.najdluzsza_przerwa_godzin(wpis) == 7 * 24
    assert hk.nastepny_termin(_harmonogram(wlaczony=False), _utc(2026, 12, 24, 12)) is None


def test_zalegly_termin():
    teraz = _utc(2026, 12, 24, 9)
    termin = _utc(2026, 12, 24, 2)
    assert hk.zalegly_termin(_harmonogram(), teraz) == termin
    assert hk.zalegly_termin(_harmonogram(wlaczony=False), teraz) is None
    # Zrobiona.
    assert hk.zalegly_termin(_harmonogram(ostatni_sukces=_utc(2026, 12, 24, 2, 1)), teraz) is None
    # Ustawienia zapisane juz po tej godzinie - nie startujemy w srodku dnia.
    assert hk.zalegly_termin(_harmonogram(obowiazuje_od=_utc(2026, 12, 24, 8)), teraz) is None
    # Nieudana proba: ponowienie dopiero po godzinie.
    assert hk.zalegly_termin(_harmonogram(ostatnia_proba=_utc(2026, 12, 24, 8, 30)), teraz) is None
    assert hk.zalegly_termin(_harmonogram(ostatnia_proba=_utc(2026, 12, 24, 7, 30)), teraz) == termin


# --- wykonanie --------------------------------------------------------------

def test_swieza_instalacja_nie_robi_kopii_od_razu(utworzone):
    assert hk.przebieg() is None
    assert utworzone == []


def test_przebieg_robi_kopie_raz(utworzone):
    _ustaw_zalegly(dziennych=3, tygodniowych=0)
    assert hk.przebieg() is not None
    assert hk.przebieg() is None
    assert utworzone == ["dzienna", {"dziennych": 3, "tygodniowych": 0}]


def test_nadrobiona_kopia_niedzielna_jest_tygodniowa(utworzone):
    hk.wykonaj("harmonogram", _utc(2026, 12, 27, 2))
    hk.wykonaj("harmonogram", _utc(2026, 12, 28, 2))
    assert [u for u in utworzone if isinstance(u, str)] == ["tygodniowa", "dzienna"]


def test_blad_zostaje_w_harmonogramie(utworzone, monkeypatch):
    def wybuchnij(*_a, **_k):
        raise kopie.BladKopii("za mało miejsca na dysku")

    _ustaw_zalegly()
    monkeypatch.setattr(kopie, "utworz", wybuchnij)
    with pytest.raises(kopie.BladKopii):
        hk.przebieg()
    with SessionLocal() as db:
        wpis = hk.wczytaj(db)
        assert "za mało miejsca" in wpis.ostatni_blad
        assert wpis.ostatni_sukces is None
    assert hk.przebieg() is None, "ponowienie dopiero po godzinie"


# --- panel ------------------------------------------------------------------

def _dane(csrf: str, **zmiany) -> dict:
    return {"csrf_token": csrf, "wlaczony": "true", "dni": ["0", "2", "4"], "godzina": "22:30",
            "dzien_tygodniowy": "4", "dziennych": "5", "tygodniowych": "2", **zmiany}


def test_panel_zapisuje_harmonogram(client, tenant_a, make_user, utworzone):
    make_user(None, "szef@mojadomena.pl", HASLO)
    _login(client, "szef@mojadomena.pl", HASLO)
    csrf = _extract_csrf(client.get("/admin/kopie").text)

    assert client.post("/admin/kopie/harmonogram", data=_dane("zly"),
                       follow_redirects=False).status_code == 403
    odp = client.post("/admin/kopie/harmonogram", data=_dane(csrf), follow_redirects=False)
    assert "komunikat=" in odp.headers["location"]

    with SessionLocal() as db:
        wpis = hk.wczytaj(db)
        assert (wpis.dni, wpis.godzina, wpis.dzien_tygodniowy) == ("024", "22:30", 4)
        assert (wpis.dziennych, wpis.tygodniowych) == (5, 2)
        assert db.query(AuditLog).filter_by(action="kopia.harmonogram").count() == 1
    strona = client.get("/admin/kopie").text
    assert 'value="22:30"' in strona
    assert "Następna kopia" in strona


@pytest.mark.parametrize("zmiana", [
    {"dni": []}, {"dni": ["9"]}, {"godzina": "25:00"}, {"dziennych": "0"}, {"dzien_tygodniowy": "6"},
])
def test_panel_odrzuca_zle_ustawienia(client, tenant_a, make_user, utworzone, zmiana):
    make_user(None, "szef@mojadomena.pl", HASLO)
    _login(client, "szef@mojadomena.pl", HASLO)
    csrf = _extract_csrf(client.get("/admin/kopie").text)

    odp = client.post("/admin/kopie/harmonogram", data=_dane(csrf, **zmiana), follow_redirects=False)
    assert "blad=" in odp.headers["location"]
    with SessionLocal() as db:
        assert hk.wczytaj(db).godzina == "03:00"


def test_harmonogram_zmienia_tylko_superadmin(client, tenant_a, make_user):
    make_user(tenant_a["id"], "operator@bongo.pl", HASLO)
    _login(client, "operator@bongo.pl", HASLO)
    assert client.post("/admin/kopie/harmonogram", data=_dane("x"),
                       follow_redirects=False).status_code == 403
