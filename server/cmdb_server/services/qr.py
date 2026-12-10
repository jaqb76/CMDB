"""Kody QR wstawiane wprost w stronę portalu.

Kod jest rysowany jako SVG w kodzie strony, a nie jako osobny obrazek: nie ma
wtedy drugiego zapytania do serwera, nie trzeba pilnować buforowania i kod
skaluje się na ekranie telefonu bez rozmycia. Waga to około dwóch kilobajtów.

Biblioteka segno jest czystym Pythonem bez zależności - portal pracuje
u klientów w sieciach bez dostępu do internetu, więc generowanie kodu po
stronie przeglądarki (skrypt z CDN) odpadało.
"""
from __future__ import annotations

import segno

# Poziom korekcji błędów. "M" (15%) wystarcza kodowi oglądanemu na ekranie
# albo wydrukowanemu na kartce; wyższy zagęszcza obraz, a im gęstszy kod, tym
# gorzej skanuje go starszy telefon z zabrudzonym obiektywem.
KOREKCJA = "m"

# Pusty pas wokół kodu w modułach. Specyfikacja wymaga co najmniej czterech.
MARGINES = 4


def svg(adres: str, *, skala: int = 5, ciemny: str = "#0B3C6E") -> str:
    """Kod QR z adresem jako gotowy fragment SVG.

    Jasne pola zostają białe także w ciemnym motywie: czytnik szuka kontrastu
    między ciemnym a jasnym modułem, a kod narysowany na granatowym tle strony
    część telefonów po prostu pomija.

    Rozmiar ustala CSS (``.apk-kod svg``), nie atrybuty: SVG ma sam
    ``viewBox``, więc skaluje się do pudelka. Ze sztywnymi width/height
    i paddingiem z CSS (``box-sizing: border-box``) przeglądarka ucinała prawy
    i dolny brzeg kodu, a takiego kodu żaden telefon nie odczytał.

    Margines to 4 moduły - minimum ze specyfikacji QR. Przy 2 część czytników
    nie znajdowała kodu, a każde przycięcie od razu zjadało jego krawędź.
    """
    kod = segno.make(adres, error=KOREKCJA)
    return kod.svg_inline(scale=skala, border=MARGINES, dark=ciemny, light="#ffffff",
                          omitsize=True)
