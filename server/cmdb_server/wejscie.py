"""Wejście kontenera: odtworzenie kopii, potem to, co kazano uruchomić.

Ten moduł stoi PRZED uvicornem i tylko dlatego przywracanie bazy w ogóle jest
możliwe. W działającej aplikacji nie jest: uvicorn chodzi w kilku workerach,
każdy trzyma połączenia do bazy, a w tle kręcą się pętla IMAP, harmonogram
i import wydań. ``pg_restore --clean`` musiałby usunąć tabele, które te sesje
trzymają otwarte, i albo by się zablokował, albo urwał w połowie. Tutaj żadnej
z tych rzeczy jeszcze nie ma.

Panel nie odtwarza więc niczego sam - zapisuje znacznik (``kopie.uzbroj``)
i mówi, że trzeba zrestartować kontener. Ta droga jest dłuższa o jedno
polecenie i o całą klasę problemów krótsza.

Błąd odtwarzania NIE zatrzymuje startu serwera. Instalacja, która nie wstaje,
bo kopia była uszkodzona, jest gorsza od instalacji działającej na starych
danych z czytelnym błędem w dzienniku: w tej drugiej można się zalogować
i spróbować jeszcze raz.
"""
from __future__ import annotations

import logging
import os
import sys

log = logging.getLogger("cmdb.wejscie")


def _neutralizuj_dev() -> None:
    """Na instancji testowej wyłącza skrzynkę odtworzona z produkcji.

    To nie może być wybór przy przywracaniu, bo wybór da się przeoczyć raz -
    a jeden raz wystarczy. Dev z kopią produkcji ma te same hasło do skrzynki
    i tę samą pętlę IMAP: pobrałby maila klienta, oznaczył jako przeczytany,
    założył zgłoszenie u siebie, a produkcja tego maila JUŻ BY NIE ZOBACZYŁA.
    Do tego rozsyłałby potwierdzenia i odpowiedzi pod prawdziwe adresy.
    """
    from .db import SessionLocal
    from .models import HelpdeskUstawienia

    with SessionLocal() as db:
        wpis = db.get(HelpdeskUstawienia, "helpdesk")
        if wpis is None:
            return
        wpis.aktywne = False
        wpis.imap_haslo_szyfr = None
        wpis.smtp_haslo_szyfr = None
        db.commit()
    log.warning(
        "instancja dev: skrzynka helpdesku wyłączona, hasła wyczyszczone - "
        "odtworzona kopia nie będzie czytać ani wysyłać poczty"
    )


def _sprawdz_klucz() -> None:
    """Czy tym kluczem da się odczytać hasła zapisane w odtworzonej bazie.

    Hasła skrzynki są szyfrowane kluczem wyprowadzonym z CMDB_SECRET_KEY.
    Po odtworzeniu na serwerze z innym kluczem baza wstaje bez jednego błędu,
    a skrzynka po prostu milczy - i nikt nie wie dlaczego. Lepiej powiedzieć
    to wprost przy starcie.
    """
    from .db import SessionLocal
    from .models import HelpdeskUstawienia
    from .services import sekrety

    with SessionLocal() as db:
        wpis = db.get(HelpdeskUstawienia, "helpdesk")
        zaszyfrowane = wpis.smtp_haslo_szyfr if wpis else None
    if not zaszyfrowane:
        return
    if sekrety.odszyfruj(zaszyfrowane) is None:
        log.warning(
            "UWAGA: klucz tej instancji (CMDB_SECRET_KEY) jest inny niż ten, "
            "którym zaszyfrowano hasła w odtworzonej bazie - hasła skrzynki "
            "trzeba wpisać ponownie w panelu"
        )


def odtworz_jesli_uzbrojone() -> None:
    """Wykonuje przywrócenie odłożone przez panel, o ile jakieś czeka."""
    from .services import kopie

    znacznik = kopie.uzbrojone()
    if znacznik is None:
        return

    archiwum = kopie.katalog() / znacznik.get("plik", "")
    log.warning(
        "przywracam kopie %s uzbrojona przez %s",
        znacznik.get("zrodlo") or archiwum.name, znacznik.get("uzbroil", "?"),
    )
    try:
        kopie.odtworz(archiwum)
    except kopie.BladKopii as blad:
        # Znacznik ZOSTAJE: nieudane przywrócenie ma się powtórzyć przy
        # kolejnym starcie albo zostać odwołane świadomie z panelu. Ciche
        # skasowanie go wyglądałoby jak sukces.
        log.error("przywracanie nie powiodło się: %s", blad)
        return

    kopie.rozbroj()
    log.warning("przywracanie zakończone")

    from .config import get_settings

    try:
        if get_settings().env == "dev":
            _neutralizuj_dev()
        _sprawdz_klucz()
    except Exception as blad:  # noqa: BLE001 - start serwera jest wazniejszy
        log.error("krok po przywracaniu nie powiódł się: %s", blad)


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(
        level=os.environ.get("CMDB_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    argumenty = list(argv if argv is not None else sys.argv[1:])
    if not argumenty:
        raise SystemExit("wejście: podaj polecenie do uruchomienia")

    try:
        odtworz_jesli_uzbrojone()
    except Exception as blad:  # noqa: BLE001
        # Serwer ma wstać także wtedy, gdy przywracanie się nie powiodło.
        log.error("przywracanie przerwane błędem: %s", blad)

    # exec zamiast podprocesu: uvicorn przejmuje PID 1 i sygnały z dockera
    # (docker stop) docierają do niego wprost, a nie do pośrednika.
    os.execvp(argumenty[0], argumenty)


if __name__ == "__main__":
    main()
