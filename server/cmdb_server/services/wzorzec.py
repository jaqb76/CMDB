"""Wzorcowy schemat słowników - punkt wyjścia dla nowej firmy.

Firma dostaje KOPIE wzorca i od tej chwili schemat należy wyłącznie do niej.
Późniejsze poprawki wzorca dotyczą tylko firm zakładanych po nich; nic nie
wraca do już działających. Dzięki temu nie ma scalania, wersjonowania ani
podglądu różnic - schemat ma jednego właściciela i jedną historię.

Producent nie ma tu słownika świadomie: zna go agent i czyta wprost ze sprzętu
(kolumna ``manufacturer``). Ręczna lista obok automatycznej tylko rozjeżdżałaby
się z prawdą. ``dostawca`` to kto inny - firma, u której kupiono i która
serwisuje.
"""
from __future__ import annotations

from .schemat import Schemat

WZORCE: dict[str, list[dict]] = {
    "rodzaj": [
        {"klucz": "nazwa", "etykieta": "Nazwa rodzaju", "typ": "tekst",
         "wymagane": True, "w_etykiecie": True, "grupa": "Tożsamość"},
        # Klucz jest tożsamością rodzaju: po nim leżą wpisy sprzętu i po nim
        # rozpoznają go relacje. Etykietę zmienia się dowolnie, klucza nigdy.
        {"klucz": "klucz_rodzaju", "etykieta": "Klucz", "typ": "tekst",
         "wymagane": True, "grupa": "Tożsamość",
         "podpowiedz": "małe litery bez spacji, np. projektor"},
        {"klucz": "opis", "etykieta": "Do czego służy", "typ": "notatka",
         "grupa": "Tożsamość"},
    ],
    "osoba": [
        {"klucz": "imie_nazwisko", "etykieta": "Imię i nazwisko", "typ": "tekst",
         "wymagane": True, "w_etykiecie": True, "grupa": "Tożsamość"},
        {"klucz": "email", "etykieta": "E-mail", "typ": "tekst", "format": "email",
         "wymagane": True, "grupa": "Kontakt", "podpowiedz": "jan.kowalski@firma.pl"},
        {"klucz": "telefon", "etykieta": "Telefon", "typ": "tekst", "format": "telefon",
         "grupa": "Kontakt"},
        {"klucz": "dzial", "etykieta": "Dział", "typ": "odwolanie", "cel": "dzial",
         "grupa": "Organizacja"},
        {"klucz": "lokalizacja", "etykieta": "Lokalizacja", "typ": "odwolanie",
         "cel": "lokalizacja", "rola": "lokalizacja_osoby", "grupa": "Organizacja"},
        {"klucz": "stanowisko", "etykieta": "Stanowisko", "typ": "tekst",
         "grupa": "Organizacja"},
        {"klucz": "notatki", "etykieta": "Notatki", "typ": "notatka", "grupa": "Pozostałe"},
    ],
    "dzial": [
        {"klucz": "nazwa_dzialu", "etykieta": "Dział", "typ": "tekst",
         "wymagane": True, "w_etykiecie": True, "grupa": "Tożsamość",
         "podpowiedz": "np. Infrastruktura IT"},
        {"klucz": "skrot", "etykieta": "Skrót", "typ": "tekst", "grupa": "Tożsamość",
         "podpowiedz": "np. IT", "w_etykiecie": True},
        {"klucz": "dzial_nadrzedny", "etykieta": "Dział nadrzędny", "typ": "odwolanie",
         "cel": "dzial", "grupa": "Struktura"},
        {"klucz": "kierownik", "etykieta": "Kierownik", "typ": "odwolanie",
         "cel": "osoba", "rola": "kierownik", "grupa": "Struktura"},
        {"klucz": "centrum_kosztow", "etykieta": "Centrum kosztów", "typ": "tekst",
         "grupa": "Rozliczenia"},
    ],
    "lokalizacja": [
        {"klucz": "typ_miejsca", "etykieta": "Typ", "typ": "wybor", "wymagane": True,
         "opcje": ["biuro", "serwerownia", "magazyn", "praca zdalna", "inne"],
         "grupa": "Tożsamość"},
        {"klucz": "ulica", "etykieta": "Ulica i numer", "typ": "tekst", "grupa": "Adres",
         "w_etykiecie": True},
        {"klucz": "kod_pocztowy", "etykieta": "Kod pocztowy", "typ": "tekst",
         "format": "kod_pocztowy", "grupa": "Adres", "podpowiedz": "00-950"},
        {"klucz": "miasto", "etykieta": "Miasto", "typ": "tekst", "rola": "miasto",
         "grupa": "Adres", "wymagane": True, "w_etykiecie": True},
        {"klucz": "kraj", "etykieta": "Kraj", "typ": "tekst", "grupa": "Adres",
         "podpowiedz": "Polska"},
        {"klucz": "budynek", "etykieta": "Budynek", "typ": "tekst", "rola": "budynek",
         "grupa": "Umiejscowienie"},
        {"klucz": "pietro", "etykieta": "Piętro", "typ": "tekst", "grupa": "Umiejscowienie"},
        {"klucz": "dzial", "etykieta": "Dział", "typ": "odwolanie", "cel": "dzial",
         "grupa": "Umiejscowienie", "w_etykiecie": True},
        {"klucz": "telefon", "etykieta": "Telefon", "typ": "tekst", "format": "telefon",
         "grupa": "Kontakt", "podpowiedz": "+48 22 579 00 00"},
    ],
    # Lokalizacja nie ma "osoby na miejscu" świadomie. Pole wyglądało jak
    # przypisanie ludzi do miejsca, a znaczyło co innego - kontakt do jednej
    # osoby z kluczem do szafy. Skutek był taki, że na karcie człowieka
    # pojawiało się powiązanie z lokalizacją, którego nikt świadomie nie
    # tworzył. Kto pracuje w danym miejscu, mówi pole "Lokalizacja" przy
    # osobie; kontakt do lokalizacji jest w polu "Telefon".
    "dostawca": [
        {"klucz": "nazwa_firmy", "etykieta": "Dostawca", "typ": "tekst",
         "wymagane": True, "w_etykiecie": True, "grupa": "Tożsamość"},
        {"klucz": "nip", "etykieta": "NIP", "typ": "tekst", "format": "nip",
         "grupa": "Tożsamość", "podpowiedz": "10 cyfr", "w_etykiecie": True},
        {"klucz": "kanal_zgloszen", "etykieta": "Sposób kontaktu", "typ": "wybor",
         "wymagane": True, "opcje": ["portal", "e-mail", "telefon", "serwis u nas"],
         "rola": "kanal_zgloszen", "grupa": "Zgłoszenia"},
        {"klucz": "email_zgloszen", "etykieta": "Adres zgłoszeń", "typ": "tekst",
         "format": "email", "rola": "email_zgloszen", "grupa": "Zgłoszenia",
         "podpowiedz": "serwis@dostawca.pl"},
        {"klucz": "portal_zgloszen", "etykieta": "Portal zgłoszeń", "typ": "tekst",
         "format": "url", "grupa": "Zgłoszenia"},
        {"klucz": "telefon_wsparcia", "etykieta": "Telefon wsparcia", "typ": "tekst",
         "format": "telefon", "rola": "telefon_wsparcia", "grupa": "Zgłoszenia"},
        {"klucz": "godziny_wsparcia", "etykieta": "Godziny wsparcia", "typ": "tekst",
         "format": "godziny", "grupa": "Zgłoszenia", "podpowiedz": "pn-pt 8:00-17:00"},
        {"klucz": "czas_reakcji_h", "etykieta": "Czas reakcji (godz.)", "typ": "liczba",
         "min": 1, "max": 720, "grupa": "Zgłoszenia"},
        {"klucz": "numer_umowy", "etykieta": "Numer umowy", "typ": "tekst", "grupa": "Umowa"},
        {"klucz": "koniec_umowy", "etykieta": "Koniec umowy", "typ": "data", "grupa": "Umowa"},
        {"klucz": "opiekun", "etykieta": "Opiekun handlowy", "typ": "tekst", "grupa": "Umowa"},
        {"klucz": "adres", "etykieta": "Ulica, kod, miasto", "typ": "tekst", "grupa": "Adres"},
    ],
}


def wzorcowy(kategoria: str) -> Schemat:
    """Świeża kopia wzorca. Nigdy nie współdzielona - firma dostaje swoja."""
    return Schemat(kategoria=kategoria, wersja=1, pola=WZORCE.get(kategoria, []))


# Rodzaje sprzętu, które firma dostaje na start. Klucze muszą zgadzać się
# z TYPY_SPRZETU, bo to one leżą przy istniejącym sprzęcie.
RODZAJE_STARTOWE: list[tuple[str, str]] = [
    ("komputer", "Komputer / serwer"),
    ("siec", "Sprzęt sieciowy"),
    ("drukarka", "Drukarka / skaner"),
    ("monitor", "Monitor"),
    ("telefon", "Telefon / tablet"),
    ("vm", "Maszyna wirtualna"),
    ("host", "Host wirtualizacji"),
    ("klaster", "Klaster"),
    ("magazyn", "Pamięć masowa"),
    ("aplikacja", "Aplikacja"),
    ("inne", "Inne"),
]

# Klucze, na których stoi kod: relacje sprawdzają po nich, czy związek ma sens,
# a wykrywanie sieci klasyfikuje znaleziska. Zmiana albo usunięcie takiego
# rodzaju wyłączyłoby funkcje bez żadnego komunikatu.
KLUCZE_CHRONIONE = frozenset({"komputer", "vm", "host", "klaster", "magazyn", "aplikacja"})

# Zestawy pól właściwych dla rodzaju. Są punktem wyjścia, nie ograniczeniem -
# administrator dokłada i usuwa je tak samo jak w każdym innym schemacie.
POLA_RODZAJU: dict[str, list[dict]] = {
    "monitor": [
        {"klucz": "przekatna_cale", "etykieta": "Przekątna (cale)", "typ": "liczba",
         "min": 5, "max": 120, "grupa": "Parametry"},
        {"klucz": "rozdzielczosc", "etykieta": "Rozdzielczość", "typ": "tekst",
         "grupa": "Parametry", "podpowiedz": "2560x1440"},
        {"klucz": "zlacza", "etykieta": "Złącza", "typ": "tekst",
         "grupa": "Parametry", "podpowiedz": "HDMI, DisplayPort"},
        {"klucz": "matryca", "etykieta": "Matryca", "typ": "wybor",
         "opcje": ["IPS", "VA", "TN", "OLED", "nieznana"], "grupa": "Parametry"},
    ],
    "siec": [
        {"klucz": "liczba_portow", "etykieta": "Liczba portów", "typ": "liczba",
         "min": 1, "max": 1024, "grupa": "Parametry"},
        {"klucz": "poe", "etykieta": "Zasilanie PoE", "typ": "logiczna", "grupa": "Parametry"},
        {"klucz": "predkosc_portow", "etykieta": "Prędkość portów", "typ": "wybor",
         "opcje": ["100 Mb/s", "1 Gb/s", "2,5 Gb/s", "10 Gb/s"], "grupa": "Parametry"},
        {"klucz": "wersja_firmware", "etykieta": "Wersja firmware", "typ": "tekst",
         "grupa": "Utrzymanie"},
    ],
    "drukarka": [
        {"klucz": "licznik_wydrukow", "etykieta": "Licznik wydruków", "typ": "liczba",
         "min": 0, "grupa": "Eksploatacja"},
        {"klucz": "rodzaj_tonera", "etykieta": "Rodzaj tonera", "typ": "tekst",
         "grupa": "Eksploatacja"},
        {"klucz": "kolor", "etykieta": "Druk w kolorze", "typ": "logiczna",
         "grupa": "Parametry"},
        {"klucz": "dupleks", "etykieta": "Druk dwustronny", "typ": "logiczna",
         "grupa": "Parametry"},
    ],
    "telefon": [
        {"klucz": "imei", "etykieta": "IMEI", "typ": "tekst", "grupa": "Tożsamość"},
        {"klucz": "numer", "etykieta": "Numer telefonu", "typ": "tekst",
         "format": "telefon", "grupa": "Abonament"},
        {"klucz": "operator", "etykieta": "Operator", "typ": "tekst", "grupa": "Abonament"},
        {"klucz": "koniec_umowy", "etykieta": "Koniec umowy", "typ": "data",
         "grupa": "Abonament"},
    ],
}


def wzorcowe_pola_rodzaju(klucz: str) -> Schemat:
    """Zestaw pól dla rodzaju sprzętu; pusty, gdy nie mamy dla niego wzorca."""
    return Schemat(kategoria="sprzet", wersja=1, pola=POLA_RODZAJU.get(klucz, []))
