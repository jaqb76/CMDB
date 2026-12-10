"""Porównywanie wersji pakietów według reguł dpkg.

Przypadki pochodzą z Debian Policy 5.6.12 i z zestawu testów samego dpkg.
Błąd tutaj jest cichy w najgorszy sposób: podatność uznana za naprawiona nie
pojawi się w żadnym raporcie i nikt się o niej nie dowie.
"""
from __future__ import annotations

import pytest
from cmdb_server.services.wersje_pakietow import porownaj, rozbierz, starsza_niz


@pytest.mark.parametrize(
    "mniejsza, wieksza",
    [
        # Podstawy.
        ("1.0", "1.1"),
        ("1.0", "2.0"),
        ("1.0-1", "1.0-2"),
        ("1.0", "1.0-1"),
        # Człony liczbowe porównujemy jako liczby, nie jako tekst.
        # Tekstowo "1.10" < "1.9", co jest odwrotnością prawdy.
        ("1.9", "1.10"),
        ("1.2", "1.11"),
        ("2.4.9", "2.4.10"),
        # Wiodące zera nie mają znaczenia.
        ("1.007", "1.8"),
        # Tylda jest przed wszystkim, także przed końcem łańcucha - dzięki
        # temu wersje przedwydawnicze wypadają przed wydaniem końcowym.
        ("1.0~rc1", "1.0"),
        ("1.0~rc1", "1.0~rc2"),
        ("1.0~", "1.0"),
        ("1.0~beta", "1.0~rc1"),
        # Epoka bije wszystko.
        ("2.0", "1:1.0"),
        ("1:1.0", "2:0.1"),
        # Litery idą przed pozostałymi znakami.
        ("1.0a", "1.0+"),
        # Prawdziwe wersje z Debiana i Ubuntu.
        ("3.0.11-1~deb12u2", "3.0.11-1~deb12u3"),
        ("3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.15"),
        ("1:8.9p1-3", "1:8.9p1-3ubuntu0.6"),
        ("22.08.8-6", "22.08.8-6+deb12u1"),
    ],
)
def test_kolejnosc_wersji(mniejsza, wieksza):
    assert porownaj(mniejsza, wieksza) == -1, f"{mniejsza} powinna być starsza niż {wieksza}"
    assert porownaj(wieksza, mniejsza) == 1, f"{wieksza} powinna być nowsza niż {mniejsza}"


@pytest.mark.parametrize(
    "a, b",
    [
        ("1.0", "1.0"),
        ("1.0-1", "1.0-1"),
        ("0:1.0", "1.0"),          # brak epoki znaczy epokę zero
        ("1.007", "1.7"),          # wiodące zera bez znaczenia
        ("2.4.10", "2.4.10"),
    ],
)
def test_wersje_rowne(a, b):
    assert porownaj(a, b) == 0, f"{a} i {b} powinny być równe"


def test_rozbior_wersji():
    assert rozbierz("1:2.3.4-5") == (1, "2.3.4", "5")
    assert rozbierz("2.3.4") == (0, "2.3.4", "")
    assert rozbierz("2.3.4-5") == (0, "2.3.4", "5")


def test_rewizja_to_wszystko_po_ostatnim_mysliku():
    """Wersja górna może zawierać myślniki - rewizja jest ostatnim członem."""
    assert rozbierz("1.0-2-3") == (0, "1.0-2", "3")


# --- pytanie, które faktycznie zadajemy -------------------------------------

def test_pakiet_starszy_niz_poprawka_jest_podatny():
    assert starsza_niz("3.0.11-1~deb12u2", "3.0.11-1~deb12u3") is True


def test_pakiet_z_poprawka_nie_jest_podatny():
    assert starsza_niz("3.0.11-1~deb12u3", "3.0.11-1~deb12u3") is False


def test_pakiet_nowszy_niz_poprawka_nie_jest_podatny():
    assert starsza_niz("3.0.11-1~deb12u4", "3.0.11-1~deb12u3") is False


def test_backport_nie_jest_uznawany_za_podatny():
    """Sedno całego problemu: dystrybucje latają wstecznie, nie zmieniając
    numeru głównego. Wersja 22.08.8-6+deb12u1 zawiera poprawkę, której numer
    upstream 22.08.8 nie zdradza."""
    assert starsza_niz("22.08.8-6+deb12u1", "22.08.8-6+deb12u1") is False
    assert starsza_niz("22.08.8-6", "22.08.8-6+deb12u1") is True


def test_brak_wersji_nie_jest_podatnoscia():
    """Nieznana wersja to powód do milczenia, nie do alarmu."""
    assert starsza_niz("", "1.0") is False
    assert starsza_niz("1.0", "") is False
    assert starsza_niz(None, "1.0") is False
