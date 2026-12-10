"""Porównywanie wersji pakietów według reguł dpkg.

Serce dopasowywania podatności. Pytanie brzmi zawsze tak samo: czy wersja
zainstalowana jest starsza niż ta, w której lukę naprawiono. Zwykle
porównanie tekstowe daje tu źle odpowiedzi, i to w obie strony:

    "1.10" < "1.9"        tekstowo, choć 1.10 jest nowsze
    "1.0~rc1" > "1.0"     tekstowo, choć wersja przedwydawnicza jest starsza

Błąd w te stronę jest groźniejszy: podatność uznana za naprawiona nie pojawi
się w żadnym raporcie i nikt się o niej nie dowie.

Reguły są opisane w Debian Policy 5.6.12. Wersja ma postać:

    [epoka:]wersja-gorna[-rewizja]

Porównuje się kolejno epokę, wersje górna i rewizje. W każdej części idziemy
naprzemiennie: fragment nieliczbowy porównywany znak po znaku według
zmodyfikowanego porządku ASCII, potem fragment liczbowy porównywany jako
liczba. W porządku znaków tylda jest PRZED wszystkim, także przed końcem
łańcucha - dzięki temu "1.0~rc1" wypada przed "1.0". Litery idą przed
pozostałymi znakami.
"""
from __future__ import annotations

import re

# Wersja Debiana: opcjonalna epoka, wersja górna, opcjonalna rewizja.
_WZORZEC = re.compile(r"^(?:(\d+):)?([^:]*?)(?:-([^:-]*))?$")


def _ranga(znak: str) -> int:
    """Pozycja znaku w porządku dpkg.

    Tylda jest przed pustą pozycją, litery przed resztą znaków. Wartości są
    dobrane tak, żeby zwykle porównanie liczb dawało właściwa kolejność.
    """
    if znak == "~":
        return -1
    if znak.isalpha():
        return ord(znak)
    # Znaki niebędące literami mają być PO literach.
    return ord(znak) + 256


def _porownaj_czesc(a: str, b: str) -> int:
    """Porównuje jedną część wersji (górną albo rewizję)."""
    i = j = 0
    while i < len(a) or j < len(b):
        # Fragment nieliczbowy - znak po znaku według porządku dpkg.
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ranga_a = _ranga(a[i]) if i < len(a) and not a[i].isdigit() else 0
            ranga_b = _ranga(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ranga_a != ranga_b:
                return -1 if ranga_a < ranga_b else 1
            if i < len(a) and not a[i].isdigit():
                i += 1
            if j < len(b) and not b[j].isdigit():
                j += 1

        # Fragment liczbowy - jako liczba, więc wiodące zera nie mają znaczenia.
        poczatek_a, poczatek_b = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        liczba_a = int(a[poczatek_a:i] or "0")
        liczba_b = int(b[poczatek_b:j] or "0")
        if liczba_a != liczba_b:
            return -1 if liczba_a < liczba_b else 1

    return 0


def rozbierz(wersja: str) -> tuple[int, str, str]:
    """Rozkłada wersje na epokę, wersje górna i rewizje."""
    dopasowanie = _WZORZEC.match((wersja or "").strip())
    if dopasowanie is None:
        return (0, (wersja or "").strip(), "")
    epoka, gorna, rewizja = dopasowanie.groups()
    return (int(epoka or 0), gorna or "", rewizja or "")


def porownaj(a: str, b: str) -> int:
    """-1 gdy a < b, 0 gdy równe, 1 gdy a > b."""
    epoka_a, gorna_a, rewizja_a = rozbierz(a)
    epoka_b, gorna_b, rewizja_b = rozbierz(b)

    if epoka_a != epoka_b:
        return -1 if epoka_a < epoka_b else 1
    wynik = _porownaj_czesc(gorna_a, gorna_b)
    if wynik:
        return wynik
    return _porownaj_czesc(rewizja_a, rewizja_b)


def starsza_niz(zainstalowana: str, naprawiona: str) -> bool:
    """Czy zainstalowana wersja jest starsza niż ta z poprawką.

    To jedyne pytanie, które zadajemy przy dopasowywaniu podatności: pakiet
    jest podatny dokładnie wtedy, gdy ma wersje starsza niż naprawiona.
    """
    if not zainstalowana or not naprawiona:
        return False
    return porownaj(zainstalowana, naprawiona) < 0


# --- jądro ------------------------------------------------------------------

# Nazwa wydania jądra z uname: "7.0.0-1011-aws" albo "6.8.0-51-generic".
# Interesuje nas człon ABI, czyli "7.0.0-1011" - to on rośnie z każdą
# aktualizacja jądra i to jego podają wersje pakietów.
_ABI_JADRA = re.compile(r"^(\d+\.\d+\.\d+-\d+)")


def abi_jadra(wydanie: str | None) -> str | None:
    """Człon ABI z nazwy wydania jądra albo z wersji pakietu.

    "7.0.0-1011-aws"  -> "7.0.0-1011"
    "7.0.0-1008.8"    -> "7.0.0-1008"

    Wersja pakietu jądra ma na końcu numer kompilacji ("-1008.8"), którego
    uname nie podaje. Porównanie pełnych wersji byłoby więc porównywaniem
    dwóch różnych rzeczy - do rozstrzygnięcia, czy działa nowsze jądro,
    wystarczy i musi wystarczyć sam człon ABI.
    """
    if not wydanie:
        return None
    dopasowanie = _ABI_JADRA.match(wydanie.strip())
    return dopasowanie.group(1) if dopasowanie else None


def dzialajace_jadro_starsze(uruchomione: str | None, naprawione: str | None) -> bool | None:
    """Czy DZIAŁAJĄCE jądro jest starsze niż to z poprawką.

    Zwraca None, gdy nie da się tego ustalić - wtedy zostaje zwykle
    porównanie wersji pakietu, bo lepiej zgłosić za dużo niż przemilczeć.
    """
    a, b = abi_jadra(uruchomione), abi_jadra(naprawione)
    if a is None or b is None:
        return None
    return porownaj(a, b) < 0


# --- RPM (Red Hat i pochodne) -----------------------------------------------
#
# RPM porównuje wersje inaczej niż dpkg i pomylenie jednych reguł z drugimi
# daje źle odpowiedzi na granicach: w RPM znaki nie będące litera ani cyfra
# są tylko separatorami ("1.0_1" == "1.0.1"), segment liczbowy jest zawsze
# nowszy niż literowy, a po tyldzie jest daszek ("1.0^git1" jest PO "1.0",
# ale przed "1.0.1"). Implementacja odwzorowuje rpmvercmp() z rpm 4.x.
#
# Wersja RPM ma postać [epoka:]wersja-wydanie ("1:3.0.7-27.el9_4").

def _segmenty_rpm(a: str, b: str) -> int:
    """rpmvercmp: porównanie jednej części (wersji albo wydania)."""
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not a[i].isalnum() and a[i] not in "~^":
            i += 1
        while j < len(b) and not b[j].isalnum() and b[j] not in "~^":
            j += 1

        # Tylda sortuje przed wszystkim, także przed końcem napisu.
        if (i < len(a) and a[i] == "~") or (j < len(b) and b[j] == "~"):
            if not (i < len(a) and a[i] == "~"):
                return 1
            if not (j < len(b) and b[j] == "~"):
                return -1
            i += 1
            j += 1
            continue

        # Daszek sortuje przed wszystkim OPRÓCZ końca napisu.
        if (i < len(a) and a[i] == "^") or (j < len(b) and b[j] == "^"):
            if i >= len(a):
                return -1
            if j >= len(b):
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue

        if not (i < len(a) and j < len(b)):
            break

        poczatek_a, poczatek_b = i, j
        if a[i].isdigit():
            liczbowy = True
            while i < len(a) and a[i].isdigit():
                i += 1
            while j < len(b) and b[j].isdigit():
                j += 1
        else:
            liczbowy = False
            while i < len(a) and a[i].isalpha():
                i += 1
            while j < len(b) and b[j].isalpha():
                j += 1

        seg_a, seg_b = a[poczatek_a:i], b[poczatek_b:j]
        if not seg_b:
            # Różne rodzaje segmentów: liczbowy jest zawsze nowszy.
            return 1 if liczbowy else -1
        if liczbowy:
            seg_a, seg_b = seg_a.lstrip("0"), seg_b.lstrip("0")
            if len(seg_a) != len(seg_b):
                return -1 if len(seg_a) < len(seg_b) else 1
        if seg_a != seg_b:
            return -1 if seg_a < seg_b else 1

    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def rozbierz_rpm(wersja: str) -> tuple[int | None, str, str]:
    """Rozkłada wersje RPM na epokę, wersje i wydanie.

    Epoka None znaczy "nie podano" - to coś innego niż 0, patrz starsza_niz_rpm.
    """
    tekst = (wersja or "").strip()
    epoka: int | None = None
    if ":" in tekst:
        przed, tekst = tekst.split(":", 1)
        epoka = int(przed) if przed.isdigit() else 0
    wersja_gorna, _, wydanie = tekst.rpartition("-")
    if not wersja_gorna:
        return epoka, wydanie, ""
    return epoka, wersja_gorna, wydanie


def porownaj_rpm(a: str, b: str, *, pomin_epoke: bool = False) -> int:
    """-1 gdy a < b, 0 gdy równe, 1 gdy a > b - według reguł RPM."""
    epoka_a, wersja_a, wydanie_a = rozbierz_rpm(a)
    epoka_b, wersja_b, wydanie_b = rozbierz_rpm(b)
    if not pomin_epoke:
        epoka_a, epoka_b = epoka_a or 0, epoka_b or 0
        if epoka_a != epoka_b:
            return -1 if epoka_a < epoka_b else 1
    wynik = _segmenty_rpm(wersja_a, wersja_b)
    if wynik:
        return wynik
    return _segmenty_rpm(wydanie_a, wydanie_b)


def starsza_niz_rpm(zainstalowana: str, naprawiona: str) -> bool:
    """Czy zainstalowany pakiet RPM jest starszy niż ten z poprawką.

    Nowy agent podaje epokę zawsze ("0:1.2-3") w polu "evr", starsze - nigdy. Brak
    dwukropka znaczy więc "epoka nieznana", a nie "epoka 0". Porównanie
    nieznanej epoki z "1:..." z danych Red Hata uznałoby każdy pakiet z epoką
    za podatny - to setki fałszywych alarmów. Epoka w obrębie jednego wydania
    RHEL praktycznie się nie zmienia, więc gdy jej nie znamy, porównujemy
    samą wersję i wydanie.
    """
    if not zainstalowana or not naprawiona:
        return False
    nieznana_epoka = ":" not in zainstalowana
    return porownaj_rpm(zainstalowana, naprawiona, pomin_epoke=nieznana_epoka) < 0


# Architektura na końcu nazwy wydania jądra RHEL: "5.14.0-427.13.1.el9_4.x86_64".
_ARCH_JADRA_RPM = re.compile(r"\.(x86_64|aarch64|ppc64le|s390x|i686|noarch)$")


def dzialajace_jadro_starsze_rpm(uruchomione: str | None, naprawione: str | None) -> bool | None:
    """Odpowiednik dzialajace_jadro_starsze() dla RHEL.

    uname podaje "5.14.0-427.13.1.el9_4.x86_64", czyli wersje i wydanie
    pakietu jądra z doklejoną architekturą - po jej odcięciu da się porównać
    wprost z wersją z poprawką.
    """
    if not uruchomione or not naprawione:
        return None
    bez_arch = _ARCH_JADRA_RPM.sub("", uruchomione.strip())
    # Warianty jądra: "...el9_4.x86_64+debug", "...el9_4.x86_64+rt".
    bez_arch = _ARCH_JADRA_RPM.sub("", bez_arch.split("+", 1)[0])
    if "-" not in bez_arch:
        return None
    return porownaj_rpm(bez_arch, naprawione, pomin_epoke=True) < 0
