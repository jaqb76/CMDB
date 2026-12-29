"""Podpis wydania sprawdzany przez agenta.

Scenariusz, przed ktorym to broni: ktos przejal serwer CMDB. Moze podac
dowolna wersje, dowolny skrot i dowolny plik - agent ma mimo to nie uruchomic
niczego, czego nie podpisal wydawca. Kazdy test nizej to jedna z rzeczy,
ktorych przejety serwer moze sprobowac.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from unittest.mock import Mock

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from cmdb_agent import podpis_wydania, upgrade
from cmdb_agent.config import AgentConfig
from cmdb_agent.state import AgentState

SKROT_EXE, SKROT_SETUP, SKROT_ZRODEL = "a" * 64, "b" * 64, "c" * 64


def _b64(dane: bytes) -> str:
    return base64.b64encode(dane).decode()


def _wpis(klucz: Ed25519PrivateKey) -> dict[str, str]:
    publiczny = klucz.public_key().public_bytes_raw()
    return {podpis_wydania.identyfikator_klucza(publiczny): _b64(publiczny)}


def _koperta(klucz: Ed25519PrivateKey, wersja="9.9.9+1", bez=(), **zmiany) -> dict:
    pliki = [
        {"kind": "worker", "os": "windows", "sha256": SKROT_EXE},
        {"kind": "setup", "os": "windows", "sha256": SKROT_SETUP},
        {"kind": "source", "os": "linux", "sha256": SKROT_ZRODEL},
    ]
    opis = {"version": wersja, "artifacts": [p for p in pliki if p["kind"] not in bez], **zmiany}
    tresc = json.dumps(opis).encode()
    return {"key_id": next(iter(_wpis(klucz))), "payload": _b64(tresc),
            "signature": _b64(klucz.sign(podpis_wydania.KONTEKST + tresc))}


@pytest.fixture
def wydawca(monkeypatch):
    klucz = Ed25519PrivateKey.generate()
    monkeypatch.setattr(podpis_wydania, "KLUCZE_WYDAWCY", _wpis(klucz))
    return klucz


def _potwierdz(koperta, wersja="9.9.9+1", zrodla=True, biezaca="0.6.1+1", **oferta):
    return podpis_wydania.potwierdz(
        {"version": wersja, "manifest": koperta, "sha256": "f" * 64, **oferta},
        zrodla=zrodla, biezaca=biezaca)


# --- sam algorytm -------------------------------------------------------------

@pytest.mark.parametrize("klucz, tresc, podpis", [
    # RFC 8032, rozdzial 7.1, TEST 1-3
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
])
def test_wektory_z_rfc_8032(klucz, tresc, podpis):
    klucz, tresc, podpis = map(bytes.fromhex, (klucz, tresc, podpis))
    assert podpis_wydania.podpis_poprawny(klucz, tresc, podpis)
    assert not podpis_wydania.podpis_poprawny(klucz, tresc + b"x", podpis)


def test_zgodnosc_z_biblioteka_cryptography():
    """Wlasna implementacja ma dawac te same odpowiedzi co sprawdzona."""
    for numer in range(40):
        prywatny = Ed25519PrivateKey.generate()
        klucz, tresc = prywatny.public_key().public_bytes_raw(), os.urandom(numer * 7)
        dobry = prywatny.sign(tresc)
        assert podpis_wydania.podpis_poprawny(klucz, tresc, dobry)

        zepsuty = bytearray(dobry)
        zepsuty[numer % 64] ^= 1 << (numer % 8)
        try:
            Ed25519PublicKey.from_public_bytes(klucz).verify(bytes(zepsuty), tresc)
            wzorzec = True
        except InvalidSignature:
            wzorzec = False
        assert podpis_wydania.podpis_poprawny(klucz, tresc, bytes(zepsuty)) is wzorzec is False


def test_przerobiona_kopia_podpisu_jest_odrzucana():
    """s + L spelnia to samo rownanie - bez sprawdzenia zakresu przeszloby."""
    prywatny = Ed25519PrivateKey.generate()
    podpis = prywatny.sign(b"tresc")
    s = int.from_bytes(podpis[32:], "little") + podpis_wydania._L
    przerobiony = podpis[:32] + s.to_bytes(32, "little")
    assert not podpis_wydania.podpis_poprawny(
        prywatny.public_key().public_bytes_raw(), b"tresc", przerobiony)


@pytest.mark.parametrize("klucz, podpis", [
    (b"", b"\0" * 64), (b"\0" * 31, b"\0" * 64), (b"\xff" * 32, b"\0" * 64), (b"\1" * 32, b"\0" * 63)])
def test_smieci_nie_sa_podpisem_i_nie_wywracaja_agenta(klucz, podpis):
    assert podpis_wydania.podpis_poprawny(klucz, b"tresc", podpis) is False


# --- czego przejety serwer moze sprobowac -------------------------------------

def test_wydanie_wydawcy_przechodzi_a_skrot_pochodzi_z_podpisu(wydawca):
    """Skrot z odpowiedzi serwera nie ma zadnego znaczenia."""
    assert _potwierdz(_koperta(wydawca), zrodla=True)["sha256"] == SKROT_ZRODEL
    assert _potwierdz(_koperta(wydawca), zrodla=False)["sha256"] == SKROT_EXE


@pytest.mark.parametrize("koperta", [None, {}, ""])
def test_wydanie_bez_podpisu_odpada(wydawca, koperta):
    with pytest.raises(podpis_wydania.BladPodpisu, match="nie przekazal podpisu"):
        _potwierdz(koperta)


def test_podpis_obcym_kluczem_odpada(wydawca):
    obcy = Ed25519PrivateKey.generate()
    with pytest.raises(podpis_wydania.BladPodpisu, match="nieznany klucz"):
        _potwierdz(_koperta(obcy))
    # Ten sam obcy podpis, ale podszyty pod identyfikator prawdziwego klucza.
    udawana = {**_koperta(obcy), "key_id": next(iter(_wpis(wydawca)))}
    with pytest.raises(podpis_wydania.BladPodpisu, match="nieprawidlowy"):
        _potwierdz(udawana)


def test_zmieniony_opis_odpada(wydawca):
    koperta = _koperta(wydawca)
    tresc = base64.b64decode(koperta["payload"]).replace(SKROT_ZRODEL.encode(), b"d" * 64)
    with pytest.raises(podpis_wydania.BladPodpisu, match="nieprawidlowy"):
        _potwierdz({**koperta, "payload": _b64(tresc)})


@pytest.mark.parametrize("wersja, biezaca", [
    ("0.6.100+1", "0.6.266+2"),   # stare wydanie, prawdziwy podpis
    ("0.6.266+1", "0.6.266+2"),   # wczesniejsze budowanie tego samego numeru
    ("0.6.266+2", "0.6.266+2"),
    ("0.6.99+1", "0.6.100+1"),    # porownanie liczb, a nie napisow
    ("0.5.10", "0.6.1+1"),
])
def test_starsze_wydanie_odpada_mimo_prawdziwego_podpisu(wydawca, wersja, biezaca):
    with pytest.raises(podpis_wydania.BladPodpisu, match="nie jest nowsza"):
        _potwierdz(_koperta(wydawca, wersja), wersja=wersja, biezaca=biezaca)


@pytest.mark.parametrize("wersja, biezaca", [
    ("0.6.266+2", "0.6.266+1"), ("0.6.100+1", "0.6.99+1"),
    # Paczka zbudowana przez sam serwer ma po plusie skrot, nie numer.
    ("0.6.1+1", "0.5.10+src.12ab34cd"), ("0.6.1+1", "0.5.10"),
])
def test_nowsze_wydanie_przechodzi(wydawca, wersja, biezaca):
    assert _potwierdz(_koperta(wydawca, wersja), wersja=wersja, biezaca=biezaca)["version"] == wersja


def test_podpis_innej_wersji_niz_oglaszana_odpada(wydawca):
    with pytest.raises(podpis_wydania.BladPodpisu, match="podpis dotyczy wersji"):
        _potwierdz(_koperta(wydawca, "9.9.8+1"), wersja="9.9.9+1")


def test_setup_nie_zastapi_agenta(wydawca):
    """Instalator ma rownie wazny podpis, ale nie jest programem agenta."""
    with pytest.raises(podpis_wydania.BladPodpisu, match="nie zawiera pliku"):
        _potwierdz(_koperta(wydawca, bez=("worker",)), zrodla=False)
    with pytest.raises(podpis_wydania.BladPodpisu, match="nie zawiera pliku"):
        _potwierdz(_koperta(wydawca, bez=("source",)), zrodla=True)


@pytest.mark.parametrize("koperta", [
    "napis", ["lista"], {"key_id": []}, {"key_id": "x"},
    {"key_id": None, "payload": "!", "signature": "!"}])
def test_uszkodzona_koperta_daje_powod_a_nie_wyjatek(wydawca, koperta):
    with pytest.raises(podpis_wydania.BladPodpisu):
        _potwierdz(koperta)
    prawdziwa = _koperta(wydawca)
    for pole in ("payload", "signature"):
        for wartosc in (None, 7, "###", "ą"):
            with pytest.raises(podpis_wydania.BladPodpisu):
                _potwierdz({**prawdziwa, pole: wartosc})


@pytest.mark.parametrize("zmiany", [
    {"version": None}, {"version": "9.9.9+src.x"}, {"artifacts": None}, {"artifacts": ["x"]},
    {"artifacts": [{"kind": "source", "os": "linux"}]},
    {"artifacts": [{"kind": "source", "os": "linux", "sha256": "krotki"}]}])
def test_podpisany_ale_niepelny_opis_odpada(wydawca, zmiany):
    with pytest.raises(podpis_wydania.BladPodpisu):
        _potwierdz(_koperta(wydawca, **zmiany))


def test_agent_bez_wbudowanego_klucza_nie_przyjmuje_niczego(monkeypatch):
    klucz = Ed25519PrivateKey.generate()
    monkeypatch.setattr(podpis_wydania, "KLUCZE_WYDAWCY", {})
    with pytest.raises(podpis_wydania.BladPodpisu, match="nie ma wbudowanego klucza"):
        _potwierdz(_koperta(klucz))


def test_drugi_klucz_pozwala_wymienic_pierwszy(monkeypatch):
    stary, nowy = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    monkeypatch.setattr(podpis_wydania, "KLUCZE_WYDAWCY", {**_wpis(stary), **_wpis(nowy)})
    for klucz in (stary, nowy):
        assert _potwierdz(_koperta(klucz))["version"] == "9.9.9+1"


def test_wbudowane_klucze_sa_poprawne():
    """Literowka w kluczu odcielaby flote od aktualizacji."""
    for identyfikator, zapis in podpis_wydania.KLUCZE_WYDAWCY.items():
        klucz = base64.b64decode(zapis, validate=True)
        assert len(klucz) == 32 and podpis_wydania._punkt(klucz) is not None
        assert podpis_wydania.identyfikator_klucza(klucz) == identyfikator


# --- droga od oferty do pobrania ----------------------------------------------

class _Klient:
    """Przejety serwer: podaje wlasny plik i pasujacy do niego skrot."""

    def __init__(self, oferta: dict, plik: bytes):
        self.oferta, self.plik = {"available": True, **oferta}, plik
        self.pobrano, self.zgloszenia = 0, []

    def get(self, sciezka, token):
        return self.oferta

    def download(self, sciezka, token, cel, limit):
        self.pobrano += 1
        Path(cel).write_bytes(self.plik)
        return hashlib.sha256(self.plik).hexdigest()


@pytest.fixture
def maszyna(tmp_path, monkeypatch):
    """Zainstalowany agent, ktory zapisuje kazda probe uruchomienia czegos."""
    program = tmp_path / "cmdb-agent.exe"
    program.write_bytes(b"dzialajacy agent")
    uruchomienia = Mock(side_effect=AssertionError("kandydat nie moze byc uruchomiony"))
    monkeypatch.setattr(upgrade.subprocess, "run", uruchomienia)
    monkeypatch.setattr(upgrade, "_zglos", lambda klient, token, *reszta: klient.zgloszenia.append(reszta))

    def zastosuj(klient, zrodla):
        monkeypatch.setattr(upgrade, "wlasny_plik", lambda: None if zrodla else program)
        monkeypatch.setattr(upgrade, "diagnoza_instalacji", lambda: (tmp_path, None))
        wynik = upgrade.zastosuj(AgentConfig(), AgentState(agent_token="token"), klient)
        assert program.read_bytes() == b"dzialajacy agent"
        uruchomienia.assert_not_called()
        return wynik
    return zastosuj


@pytest.mark.parametrize("zrodla", [True, False])
def test_przejety_serwer_nie_podsunie_wlasnego_programu(wydawca, maszyna, zrodla):
    zlosliwy = b"\x1f\x8bzlosliwy" if zrodla else b"MZzlosliwy"
    oferta = {"version": "9.9.9+1", "kind": "zrodla" if zrodla else "plik",
              "sha256": hashlib.sha256(zlosliwy).hexdigest()}

    # Bez podpisu agent nawet nie pobiera pliku.
    klient = _Klient(oferta, zlosliwy)
    assert maszyna(klient, zrodla) is None
    assert klient.pobrano == 0
    assert klient.zgloszenia[0][:2] == ("9.9.9+1", "odrzucona")
    assert "podpisu" in klient.zgloszenia[0][2]

    # Z prawdziwym podpisem, ale cudzym plikiem: skrot sie nie zgadza.
    klient = _Klient({**oferta, "manifest": _koperta(wydawca)}, zlosliwy)
    assert maszyna(klient, zrodla) is None
    assert klient.pobrano == 1
    assert klient.zgloszenia[0][1] == "blad" and "podpisanym opisem" in klient.zgloszenia[0][2]


def test_podpisana_paczka_instaluje_sie_naprawde(wydawca, tmp_path, monkeypatch):
    """Druga strona: kontrola nie moze zatrzymac prawdziwej aktualizacji.

    Cala droga bez zaslepek poza siecia - razem z probnym uruchomieniem paczki.
    """
    from .test_upgrade_zrodla import _instalacja, _paczka

    (tmp_path / "budowanie").mkdir()
    dane = _paczka(tmp_path / "budowanie", wersja="9.9.9+1").read_bytes()
    korzen = _instalacja(tmp_path)
    monkeypatch.setattr(upgrade, "wlasny_plik", lambda: None)
    monkeypatch.setattr(upgrade, "diagnoza_instalacji", lambda: (korzen, None))
    monkeypatch.setattr(upgrade, "_zglos", lambda klient, token, *reszta: klient.zgloszenia.append(reszta))

    skrot = hashlib.sha256(dane).hexdigest()
    koperta = _koperta(wydawca, artifacts=[{"kind": "source", "os": "linux", "sha256": skrot}])
    klient = _Klient({"version": "9.9.9+1", "kind": "zrodla", "sha256": skrot, "manifest": koperta}, dane)

    assert upgrade.zastosuj(AgentConfig(), AgentState(agent_token="token"), klient) == "9.9.9+1"
    assert klient.zgloszenia[0][1] == "ok"
    assert "9.9.9+1" in (korzen / "cmdb_agent" / "__init__.py").read_text(encoding="utf-8")
