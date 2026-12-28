"""Podpis wydania sprawdzany PRZEZ AGENTA, zanim cokolwiek pobierze.

Skrot SHA-256 z odpowiedzi serwera chroni przed uszkodzeniem pliku, ale nie
przed samym serwerem: kto go przejmie, poda wlasny plik razem z pasujacym
skrotem. Aktualizacja jest zdalnym uruchamianiem kodu jako SYSTEM albo root,
wiec wlamanie na jedna maszyne oznaczaloby przejecie calej floty.

Dlatego zaufanie nie pochodzi z serwera, tylko z klucza wydawcy wpisanego
w kod agenta. Klucz prywatny jest wylacznie w srodowisku publikacji CI -
serwer CMDB go nie ma i nie potrzebuje, przekazuje jedynie podpisany opis
wydania, ktory dostal z GitHuba.

Serwer nie moze tego wylaczyc: nie ma pola w odpowiedzi, polityki ani opcji
w panelu, ktora by te kontrole pomijala. Gdyby byla, wlamywacz by jej uzyl.

Ed25519 jest tu napisany od podstaw, bo biblioteka standardowa go nie ma,
a agent swiadomie nie ma zaleznosci. To wylacznie WERYFIKACJA: dziala na
danych publicznych, wiec brak stalego czasu wykonania niczego nie zdradza.
Zgodnosc z biblioteka cryptography pilnuja testy.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re

# Klucze publiczne wydawcy: identyfikator -> klucz (32 bajty, base64). To ta
# sama para, ktora serwer ma w CMDB_RELEASE_PUBLIC_KEYS. Klucz publiczny nie
# jest tajemnica.
#
# Wymiana klucza: najpierw wydanie podpisane STARYM kluczem, ktore ma tu oba
# wpisy, a dopiero gdy flota na nie przejdzie - podpisywanie nowym. Agent bez
# nowego klucza odrzuci kazde kolejne wydanie i zostanie reczna instalacja.
#
# Pusty slownik znaczy "nie przyjmuj niczego". Takiego agenta nie da sie
# wydac: scripts/publish_agent.py wymaga, zeby pakiet uznawal wlasny podpis.
KLUCZE_WYDAWCY: dict[str, str] = {
    "6696d597b3ce85ba": "mUc7DuatEYWXy8NGHqWzbFrbsLZ9v+BpQBvLZP7S7ZM=",
}

# Ten sam przedrostek co w server/cmdb_server/release_manifest.py - zgodnosci
# pilnuje test serwera, ktory podpisuje wydanie i podaje je temu modulowi.
KONTEKST = b"CMDB-RELEASE-V1\x00"

_WERSJA = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)(?:\+([0-9]+))?")
_SKROT = re.compile(r"[0-9a-f]{64}")


class BladPodpisu(Exception):
    """Wydania nie wolno zainstalowac. Tresc trafia do panelu przy maszynie."""


# --- Ed25519 (RFC 8032), sama weryfikacja -----------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_PIERWIASTEK_Z_MINUS_1 = pow(2, (_P - 1) // 4, _P)


def _dodaj(a, b):
    """Suma punktow we wspolrzednych rozszerzonych (X, Y, Z, T)."""
    m = (a[1] - a[0]) * (b[1] - b[0]) % _P
    n = (a[1] + a[0]) * (b[1] + b[0]) % _P
    t = 2 * a[3] * b[3] * _D % _P
    z = 2 * a[2] * b[2] % _P
    e, f, g, h = n - m, z - t, z + t, n + m
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _razy(skalar: int, punkt):
    wynik = (0, 1, 1, 0)
    while skalar:
        if skalar & 1:
            wynik = _dodaj(wynik, punkt)
        punkt = _dodaj(punkt, punkt)
        skalar >>= 1
    return wynik


def _punkt(dane: bytes):
    """Punkt krzywej z 32 bajtow albo None, gdy zapis jest niepoprawny."""
    y = int.from_bytes(dane, "little")
    znak = y >> 255
    y &= (1 << 255) - 1
    if y >= _P:
        return None  # zapis niekanoniczny - ten sam punkt ma jeden poprawny
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _PIERWIASTEK_Z_MINUS_1 % _P
    if (x * x - x2) % _P:
        return None
    if x == 0 and znak:
        return None
    if x & 1 != znak:
        x = _P - x
    return (x, y, 1, x * y % _P)


_B = _punkt((4 * pow(5, _P - 2, _P) % _P).to_bytes(32, "little"))


def podpis_poprawny(klucz: bytes, tresc: bytes, podpis: bytes) -> bool:
    if len(klucz) != 32 or len(podpis) != 64:
        return False
    a, r = _punkt(klucz), _punkt(podpis[:32])
    s = int.from_bytes(podpis[32:], "little")
    # s >= L to przerobiona kopia prawdziwego podpisu - RFC 8032 kaze odrzucic.
    if a is None or r is None or s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(podpis[:32] + klucz + tresc).digest(), "little") % _L
    lewa, prawa = _razy(s, _B), _dodaj(r, _razy(h, a))
    return ((lewa[0] * prawa[2] - prawa[0] * lewa[2]) % _P == 0
            and (lewa[1] * prawa[2] - prawa[1] * lewa[2]) % _P == 0)


# --- opis wydania -----------------------------------------------------------

def identyfikator_klucza(klucz: bytes) -> str:
    return hashlib.sha256(klucz).hexdigest()[:16]


def odczytaj_manifest(koperta, klucze: dict[str, str] | None = None) -> dict:
    """Tresc opisu wydania, o ile podpisal go znany wydawca."""
    klucze = KLUCZE_WYDAWCY if klucze is None else klucze
    if not klucze:
        raise BladPodpisu("ten agent nie ma wbudowanego klucza wydawcy - zainstaluj wydanie recznie")
    if not koperta:
        # Panel pokazuje pierwsze 120 znakow powodu - dalej nie ma po co pisac.
        raise BladPodpisu("serwer nie przekazal podpisu wydania - zaktualizuj serwer, wlacz import "
                          "wydan albo zainstaluj recznie")
    try:
        identyfikator = koperta["key_id"]
        if identyfikator not in klucze:
            raise BladPodpisu(f"wydanie podpisal nieznany klucz ({str(identyfikator)[:16]})")
        klucz = base64.b64decode(klucze[identyfikator], validate=True)
        tresc = base64.b64decode(koperta["payload"], validate=True)
        podpis = base64.b64decode(koperta["signature"], validate=True)
        if not podpis_poprawny(klucz, KONTEKST + tresc, podpis):
            raise BladPodpisu("podpis wydania jest nieprawidlowy")
        manifest = json.loads(tresc)
        if not isinstance(manifest, dict):
            raise ValueError
        return manifest
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise BladPodpisu("opis wydania ma niepoprawny format") from exc


def _numer(wersja: str) -> tuple[int, int, int, int]:
    """Numer do porownania: 0.6.266+2 -> (0, 6, 266, 2).

    Paczka zbudowana przez sam serwer ma po plusie skrot, a nie numer - liczy
    sie wtedy jak budowanie zerowe.
    """
    trafienie = _WERSJA.match(wersja)
    if trafienie is None:
        return (0, 0, 0, 0)
    ogon = trafienie.group(4) if trafienie.end() == len(wersja) else None
    return (int(trafienie[1]), int(trafienie[2]), int(trafienie[3]), int(ogon or 0))


def potwierdz(oferta: dict, *, zrodla: bool, biezaca: str) -> dict:
    """Oferta serwera, w ktorej wersje i skrot potwierdzil wydawca.

    Z odpowiedzi serwera nie bierzemy na slowo niczego: numer musi byc tym
    z podpisanego opisu, a skrot pobieranego pliku pochodzi WYLACZNIE z niego.
    """
    manifest = odczytaj_manifest(oferta.get("manifest"))

    wersja = manifest.get("version")
    if not isinstance(wersja, str) or not _WERSJA.fullmatch(wersja):
        raise BladPodpisu("podpisany opis nie ma poprawnego numeru wersji")
    if wersja != oferta.get("version"):
        raise BladPodpisu(f"serwer podaje wersje {oferta.get('version')}, "
                          f"a podpis dotyczy wersji {wersja}")
    # Dawne wydanie tez ma prawdziwy podpis, ale moze miec znane dziury. Bez
    # tego warunku przejety serwer cofnalby flote do najslabszej wersji.
    if _numer(wersja) <= _numer(biezaca):
        raise BladPodpisu(f"wersja {wersja} nie jest nowsza od {biezaca} - "
                          "starsza mozna zainstalowac tylko recznie na maszynie")

    # Pliki .exe wydajemy wylacznie dla Windows, a zrodla wylacznie dla Linuksa.
    # "setup" ma tak samo wazny podpis, ale to instalator, a nie agent.
    rodzaj, system = ("source", "linux") if zrodla else ("worker", "windows")
    for plik in manifest.get("artifacts") or ():
        if isinstance(plik, dict) and (plik.get("kind"), plik.get("os")) == (rodzaj, system):
            skrot = plik.get("sha256")
            if not isinstance(skrot, str) or not _SKROT.fullmatch(skrot):
                break
            return {**oferta, "version": wersja, "sha256": skrot}
    raise BladPodpisu(f"podpisane wydanie {wersja} nie zawiera pliku dla tej maszyny")
