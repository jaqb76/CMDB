"""Wykresy kołowe (pierścienie) dla widoku raportu w panelu.

Dlaczego osobno od wersji pocztowej: wiadomość i strona mają różne
ograniczenia. Klient poczty wycina sekcje <style> i nie renderuje SVG, więc
w mailu zostają tabele z tłem komórki. Przeglądarka nie ma żadnego z tych
ograniczeń - upieranie się przy wspólnym rysunku obniża jakość obu.

Pierścień rysujemy jednym okręgiem na segment, sterując stroke-dasharray:
widoczny jest wyłącznie kawałek o długości udziału, reszta obwodu zostaje
pusta. Nie wymaga to liczenia luku ani atrybutu "d", więc nie ma tu miejsca
na błąd zaokrąglenia, który rozjeżdża rysunek.

Wszystko powstaje po stronie serwera, bo polityka bezpieczeństwa nie
dopuszcza skryptów spoza serwisu ani skryptów wpisanych w stronę.
"""
from __future__ import annotations

from math import pi

# Barwy odróżniają od siebie sąsiednie segmenty, a nie niosą znaczenia.
# Dobrane tak, żeby zachować czytelność na jasnym i na ciemnym tle - stąd
# średnie nasycenie zamiast pasteli, które na ciemnym tle się zlewają.
PALETA = [
    "#3b82f6", "#22c55e", "#f59e0b", "#ef4444", "#a855f7",
    "#06b6d4", "#ec4899", "#84cc16", "#6366f1", "#f97316",
]

PROMIEN = 60.0
GRUBOSC = 26.0
BOK = 160.0

# Więcej segmentów niż barw w palecie oznacza powtórki, a wykres kołowy
# z kilkunastoma kawałkami i tak przestaje być czytelny. Nadmiar łączymy.
MAKS_SEGMENTOW = len(PALETA) - 1
POZOSTALE = "pozostałe"


def _skrot(pozycje: list[tuple[str, int]]) -> list[tuple[str, int]]:
    if len(pozycje) <= MAKS_SEGMENTOW + 1:
        return pozycje
    uszeregowane = sorted(pozycje, key=lambda p: p[1], reverse=True)
    czolo = uszeregowane[:MAKS_SEGMENTOW]
    reszta = sum(wartosc for _, wartosc in uszeregowane[MAKS_SEGMENTOW:])
    return czolo + [(POZOSTALE, reszta)]


def pierscien(pozycje: list[tuple[str, int]]) -> dict:
    """Dane gotowe do wstawienia w SVG i w legendę.

    Zwraca None-podobny pusty wynik, gdy nie ma czego rysować - pusty
    pierścień wprowadzałby w błąd, sugerując, że wszystkie wartości są zerowe.
    """
    pozycje = [(etykieta, wartosc) for etykieta, wartosc in pozycje if wartosc]
    suma = sum(wartosc for _, wartosc in pozycje)
    if not suma:
        return {"segmenty": [], "suma": 0, "obwod": 0.0, "promien": PROMIEN,
                "grubosc": GRUBOSC, "bok": BOK, "srodek": BOK / 2}

    pozycje = _skrot(pozycje)
    obwod = 2 * pi * PROMIEN
    segmenty = []
    narastajaco = 0.0

    for numer, (etykieta, wartosc) in enumerate(pozycje):
        udzial = wartosc * 100 / suma
        dlugosc = obwod * wartosc / suma
        segmenty.append(
            {
                "etykieta": etykieta,
                "wartosc": wartosc,
                "udzial": round(udzial, 1),
                "barwa": PALETA[numer % len(PALETA)],
                # Widoczny kawałek, potem przerwa do końca obwodu.
                "dasharray": f"{dlugosc:.3f} {obwod - dlugosc:.3f}",
                # Ujemne przesuniecie odsuwa segment od początku okręgu;
                # obrót całej grupy o -90 stopni zaczyna wykres u góry.
                "dashoffset": f"{-narastajaco:.3f}",
            }
        )
        narastajaco += dlugosc

    return {
        "segmenty": segmenty,
        "suma": suma,
        "obwod": round(obwod, 3),
        "promien": PROMIEN,
        "grubosc": GRUBOSC,
        "bok": BOK,
        "srodek": BOK / 2,
    }


# Przy podziale według wagi barwa niesie znaczenie, więc nie może być brana
# z ogólnej palety. W wersji pocztowej krytyczne i wysokie mają ten sam
# czerwony - na pierścieniu byłyby nieodróżnialne, więc rozdzielamy odcienie.
PALETA_WAGI = {
    "krytyczne (9+)": "#b91c1c",
    "wysokie (7-9)": "#ef4444",
    "średnie (4-7)": "#f59e0b",
    "niskie (<4)": "#3b82f6",
    "bez oceny": "#94a3b8",
}


def z_paskow(paski: list[dict], barwy: dict[str, str] | None = None) -> dict:
    """Pierścień z danych przygotowanych dla wersji pocztowej.

    Źródło liczb pozostaje jedno - strona i wiadomość pokazują te same
    wartości, różnią się wyłącznie sposobem narysowania.
    """
    wynik = pierscien([(p["etykieta"], p["wartosc"]) for p in paski])
    if barwy:
        for segment in wynik["segmenty"]:
            segment["barwa"] = barwy.get(segment["etykieta"], segment["barwa"])
    return wynik
