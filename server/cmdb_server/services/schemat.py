"""Schemat słownika firmowego: jakie pola ma wpis i jak sprawdzać wartości.

Schemat jest DANYMI, nie kolumnami. Każda firma ma własny i może go zmieniać
bez migracji bazy - inaczej dodanie jednego atrybutu wymagałoby wydania serwera,
a firmy różnią się dokładnie tym, co chcą śledzić.

Rozdzielamy dwie rzeczy, które łatwo pomylić:

* **typ** mówi, czym wartość JEST - decyduje o przechowywaniu, sortowaniu
  i porównywaniu; liczba da się posortować, data porównać,
* **format** mówi, jak wartość WYGLĄDA - decyduje o sprawdzaniu, podpowiedzi
  i kontrolce w formularzu.

Kod pocztowy nie jest osobnym typem, tylko tekstem o formacie. Gdyby każdy taki
przypadek robić typem, skończyłoby się na kilkudziesięciu typach różniących się
wyłącznie wzorcem.

Sprawdzanie MUSI działać po stronie serwera; formularz w przeglądarce jest
wygoda, a nie zabezpieczeniem. Ten sam schemat jedzie do formularza i wraca
tutaj przy zapisie.
"""
from __future__ import annotations

import re
from datetime import date
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# --- limity -----------------------------------------------------------------
#
# Bez górnej granicy pierwsze wklejenie kolumn z arkusza zamienia formularz
# w coś, czego nikt nie otworzy. Wartości z zapasem: wzorzec ma kilkanaście pól.
MAKS_POL = 40
MAKS_OPCJI = 50
MAKS_ETYKIETY = 60
MAKS_TEKSTU = 500
MAKS_NOTATKI = 2000

TYPY = ("tekst", "notatka", "liczba", "data", "logiczna", "wybor", "odwolanie")

# Schemat pól właściwych dla rodzaju sprzętu - odróżniamy go od schematów
# słownikowych, bo rządzą nim inne reguły.
KATEGORIA_SPRZETU = "sprzet"

# Role wiążą funkcje systemu ze schematem. Funkcja pyta o role, nie o nazwę
# pola - dzięki temu zmiana etykiety na "E-mail serwisu" niczego nie psuje.
# Jedno pole na role: dwa adresy zgłoszeń to pytanie, na które system nie
# umiałby odpowiedzieć.
ROLE: dict[str, str] = {
    "email_zgloszen": "adres, na który idą zgłoszenia serwisowe",
    "kanal_zgloszen": "sposób kontaktu z dostawcą",
    "telefon_wsparcia": "numer wsparcia technicznego",
    "miasto": "miasto lokalizacji - do zestawień",
    "budynek": "budynek - do zestawień",
    "kierownik": "osoba odpowiedzialna za dział",
    "lokalizacja_osoby": "miejsce, w którym pracuje osoba",
}


# --- formaty ----------------------------------------------------------------

def _norm_kod_pocztowy(wartosc: str) -> str:
    cyfry = re.sub(r"\D", "", wartosc)
    return f"{cyfry[:2]}-{cyfry[2:]}" if len(cyfry) == 5 else wartosc


def _norm_email(wartosc: str) -> str:
    return wartosc.strip().lower()


def _norm_telefon(wartosc: str) -> str:
    """Numer w jednej postaci, żeby dwa zapisy tego samego były tym samym."""
    czysty = re.sub(r"[^\d+]", "", wartosc)
    if czysty.startswith("00"):
        czysty = "+" + czysty[2:]
    if not czysty.startswith("+") and len(czysty) == 9:
        czysty = "+48" + czysty          # numer krajowy bez prefiksu
    if czysty.startswith("+48") and len(czysty) == 12:
        reszta = czysty[3:]
        return f"+48 {reszta[:2]} {reszta[2:5]} {reszta[5:7]} {reszta[7:]}"
    return czysty


def _norm_url(wartosc: str) -> str:
    czysty = wartosc.strip()
    if czysty and not re.match(r"^https?://", czysty, re.I):
        czysty = "https://" + czysty
    return czysty


def _norm_nip(wartosc: str) -> str:
    return re.sub(r"\D", "", wartosc)


def _suma_nip(cyfry: str) -> bool:
    """Suma kontrolna NIP - sprawdza więcej niż długość.

    Bez niej "1111111111" przechodzi jako poprawny numer, a to jest właśnie
    ten rodzaj danych, który wpisuje się, żeby formularz przestał marudzić.
    """
    if len(cyfry) != 10 or not cyfry.isdigit():
        return False
    wagi = (6, 5, 7, 2, 3, 4, 5, 6, 7)
    suma = sum(waga * int(cyfra) for waga, cyfra in zip(wagi, cyfry)) % 11
    return suma != 10 and suma == int(cyfry[9])


FORMATY: dict[str, dict] = {
    "kod_pocztowy": {
        "wzorzec": r"^\d{2}-\d{3}$",
        "normalizuj": _norm_kod_pocztowy,
        "przyklad": "00-950",
        "kontrolka": "text",
        "blad": "kod pocztowy ma postać 00-000",
    },
    "email": {
        "wzorzec": r"^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+$",
        "normalizuj": _norm_email,
        "przyklad": "serwis@dostawca.pl",
        "kontrolka": "email",
        "blad": "to nie wygląda na adres e-mail",
    },
    "telefon": {
        "wzorzec": r"^\+?[\d ]{6,20}$",
        "normalizuj": _norm_telefon,
        "przyklad": "+48 22 579 00 00",
        "kontrolka": "tel",
        "blad": "numer może zawierać tylko cyfry, spacje i prefiks +",
    },
    "url": {
        "wzorzec": r"^https?://[^\s/]+\.[^\s]*$",
        "normalizuj": _norm_url,
        "przyklad": "https://support.dostawca.pl",
        "kontrolka": "url",
        "blad": "to nie wygląda na adres strony",
    },
    "nip": {
        "wzorzec": r"^\d{10}$",
        "normalizuj": _norm_nip,
        "przyklad": "1234563218",
        "kontrolka": "text",
        "blad": "NIP ma 10 cyfr i poprawną sumę kontrolną",
        "dodatkowe": _suma_nip,
    },
    "godziny": {
        "wzorzec": r"^.{1,60}$",
        "normalizuj": lambda w: " ".join(w.split()),
        "przyklad": "pn-pt 8:00-17:00",
        "kontrolka": "text",
        "blad": "opis godzin jest za długi",
    },
}


# --- schemat ----------------------------------------------------------------

class Pole(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=False)

    # Klucz jest tożsamością pola: po nim leżą wartości w istniejących wpisach.
    # Etykietę zmienia się dowolnie, klucza nigdy - zmiana klucza to w istocie
    # usunięcie pola i dodanie nowego.
    klucz: str = Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")
    etykieta: str = Field(min_length=1, max_length=MAKS_ETYKIETY)
    typ: Literal[TYPY] = "tekst"  # type: ignore[valid-type]
    format: str | None = None
    opcje: list[str] = Field(default_factory=list, max_length=MAKS_OPCJI)
    wymagane: bool = False
    w_etykiecie: bool = False
    rola: str | None = None
    grupa: str = Field(default="Pozostałe", max_length=MAKS_ETYKIETY)
    podpowiedz: str | None = Field(default=None, max_length=120)
    cel: str | None = None          # dla typu "odwolanie": osoba albo kategoria
    min: float | None = None
    max: float | None = None

    @model_validator(mode="after")
    def spojnosc(self):
        if self.format is not None:
            if self.format not in FORMATY:
                raise ValueError(f"nieznany format: {self.format}")
            if self.typ != "tekst":
                raise ValueError("format dotyczy wyłącznie pól tekstowych")
        if self.typ == "wybor" and not self.opcje:
            raise ValueError("pole wyboru wymaga listy opcji")
        if self.typ != "wybor" and self.opcje:
            raise ValueError("opcje ma tylko pole wyboru")
        if self.typ == "odwolanie" and not self.cel:
            raise ValueError("odwołanie wymaga wskazania celu")
        if self.rola is not None and self.rola not in ROLE:
            raise ValueError(f"nieznana rola: {self.rola}")
        if self.min is not None and self.max is not None and self.min > self.max:
            raise ValueError("min nie może być większe od max")
        return self


class Schemat(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kategoria: str
    wersja: int = Field(default=1, ge=1)
    pola: list[Pole] = Field(default_factory=list, max_length=MAKS_POL)

    @field_validator("pola")
    @classmethod
    def bez_powtorzen(cls, pola):
        klucze = [pole.klucz for pole in pola]
        if len(set(klucze)) != len(klucze):
            raise ValueError("klucze pól muszą być różne")
        role = [pole.rola for pole in pola if pole.rola]
        if len(set(role)) != len(role):
            raise ValueError("jedna rola może być przypisana tylko do jednego pola")
        return pola

    @model_validator(mode="after")
    def ma_etykiete(self):
        # Zestaw pól sprzętu etykiety nie buduje: nazwa maszyny jest jej własna
        # kolumna, a nie składanka z atrybutów. Wymóg dotyczy więc wyłącznie
        # wpisów słownikowych, które poza polami nie mają czym się przedstawić.
        if self.kategoria == KATEGORIA_SPRZETU:
            return self
        if self.pola and not any(p.w_etykiecie for p in self.pola):
            raise ValueError("co najmniej jedno pole musi budować etykietę wpisu")
        return self

    def pole(self, klucz: str) -> Pole | None:
        return next((p for p in self.pola if p.klucz == klucz), None)

    def wg_roli(self, rola: str) -> Pole | None:
        return next((p for p in self.pola if p.rola == rola), None)

    def pola_etykiety(self) -> list[Pole]:
        """Pola budujące czytelny identyfikator wpisu na listach i selectach."""
        wybrane = [p for p in self.pola if p.w_etykiecie]
        # Zgodność z pustymi/starszymi schematami: pierwsze wymagane pole jest
        # lepszym identyfikatorem niż techniczne "Nowy wpis".
        return wybrane or [p for p in self.pola if p.wymagane][:1] or self.pola[:1]

    def grupy(self) -> dict[str, list[Pole]]:
        wynik: dict[str, list[Pole]] = {}
        for pole in self.pola:
            wynik.setdefault(pole.grupa, []).append(pole)
        return wynik


# --- sprawdzanie wartości ---------------------------------------------------

class BladPola(Exception):
    def __init__(self, bledy: dict[str, str]):
        self.bledy = bledy
        super().__init__("; ".join(f"{k}: {v}" for k, v in bledy.items()))


def _sprawdz_pole(pole: Pole, surowa: Any) -> Any:
    """Zwraca wartość gotowa do zapisu albo podnosi ValueError z powodem."""
    if isinstance(surowa, str):
        surowa = surowa.strip()
    if surowa in (None, "", []):
        return None

    if pole.typ == "liczba":
        try:
            liczba = float(str(surowa).replace(",", "."))
        except ValueError:
            raise ValueError("wpisz liczbę")
        if pole.min is not None and liczba < pole.min:
            raise ValueError(f"nie mniej niż {pole.min:g}")
        if pole.max is not None and liczba > pole.max:
            raise ValueError(f"nie więcej niż {pole.max:g}")
        return int(liczba) if liczba.is_integer() else liczba

    if pole.typ == "data":
        try:
            return date.fromisoformat(str(surowa)).isoformat()
        except ValueError:
            raise ValueError("data w postaci RRRR-MM-DD")

    if pole.typ == "logiczna":
        return str(surowa).lower() in {"1", "true", "tak", "on"}

    if pole.typ == "wybor":
        if str(surowa) not in pole.opcje:
            raise ValueError("wybierz wartość z listy")
        return str(surowa)

    if pole.typ == "odwolanie":
        return str(surowa)[:36]

    tekst = str(surowa)
    if pole.typ == "notatka":
        if len(tekst) > MAKS_NOTATKI:
            raise ValueError(f"najwyżej {MAKS_NOTATKI} znaków")
        return tekst

    if pole.format:
        opis = FORMATY[pole.format]
        tekst = opis["normalizuj"](tekst)
        if not re.match(opis["wzorzec"], tekst):
            raise ValueError(opis["blad"])
        dodatkowe = opis.get("dodatkowe")
        if dodatkowe and not dodatkowe(tekst):
            raise ValueError(opis["blad"])
        return tekst

    if len(tekst) > MAKS_TEKSTU:
        raise ValueError(f"najwyżej {MAKS_TEKSTU} znaków")
    return tekst


def sprawdz(schemat: Schemat, dane: dict, *, egzekwuj_wymagane: bool) -> dict:
    """Sprawdza i normalizuje wartości wpisu.

    ``egzekwuj_wymagane`` rozstrzyga napięcie między polami obowiązkowymi
    a słownikiem, który zapełnia się sam. Wpis powstający mimochodem - przy
    zapisie maszyny - pomija te kontrole i zostaje szkicem; wpis edytowany
    świadomie w karcie słownika bez wymaganych pól się nie zapisze. Inaczej
    dodanie maszyny od nieznanego dostawcy zaczynałoby się od wypełniania
    jego metryczki, a wtedy nikt nie wpisałby niczego.
    """
    wynik: dict[str, Any] = {}
    bledy: dict[str, str] = {}
    for pole in schemat.pola:
        try:
            wartosc = _sprawdz_pole(pole, dane.get(pole.klucz))
        except ValueError as exc:
            bledy[pole.klucz] = str(exc)
            continue
        if wartosc is None:
            if pole.wymagane and egzekwuj_wymagane:
                bledy[pole.klucz] = "pole wymagane"
            continue
        wynik[pole.klucz] = wartosc
    if bledy:
        raise BladPola(bledy)
    return wynik


def braki(schemat: Schemat, atrybuty: dict | None) -> list[str]:
    """Etykiety wymaganych pól, których wpis jeszcze nie ma.

    Kompletność pokazujemy, a nie wymuszamy - lista słownika ma odpowiadać na
    pytanie "co jeszcze zostało do uzupełnienia", zamiast blokować prace.
    """
    dane = atrybuty or {}
    return [pole.etykieta for pole in schemat.pola
            if pole.wymagane and dane.get(pole.klucz) in (None, "", [])]
