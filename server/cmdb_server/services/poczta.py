"""Wysyłka raportów poczta, z poświadczeniami każdej firmy osobno.

Każda firma podaje własny serwer SMTP. Wspólna skrzynka operatora oznaczałaby,
że wiadomości o jednej organizacji idą infrastruktura, do której ma dostęp
inna - a cały system jest zbudowany wokół tego, że firmy się nie widzą.
"""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr

from sqlalchemy.orm import Session

from ..models import UstawieniaPoczty
from . import sekrety

log = logging.getLogger(__name__)

# Serwer poczty bywa wolny, a wysyłka idzie w tle - ale nie może wisieć
# w nieskończoność, bo zablokowałaby kolejne raporty.
LIMIT_SEKUND = 30


class BladPoczty(RuntimeError):
    """Nie udało się wysłać wiadomości."""


def ustawienia(db: Session, tenant_id: str) -> UstawieniaPoczty | None:
    wpis = db.get(UstawieniaPoczty, tenant_id)
    return wpis if wpis is not None and wpis.aktywne else None


def _polaczenie(konfiguracja: UstawieniaPoczty):
    kontekst = ssl.create_default_context()
    if konfiguracja.szyfrowanie == "ssl":
        return smtplib.SMTP_SSL(konfiguracja.host, konfiguracja.port,
                                timeout=LIMIT_SEKUND, context=kontekst)

    polaczenie = smtplib.SMTP(konfiguracja.host, konfiguracja.port, timeout=LIMIT_SEKUND)
    if konfiguracja.szyfrowanie == "starttls":
        polaczenie.starttls(context=kontekst)
    return polaczenie


def wyslij(db: Session, tenant_id: str, adresaci: list[str], temat: str,
           tresc_html: str, tresc_tekst: str) -> None:
    """Wysyła wiadomość przez serwer wskazany przez firmę."""
    konfiguracja = ustawienia(db, tenant_id)
    if konfiguracja is None:
        raise BladPoczty("firma nie ma skonfigurowanej poczty")
    if not adresaci:
        raise BladPoczty("nie wskazano adresatów")

    wiadomosc = EmailMessage()
    wiadomosc["Subject"] = temat
    wiadomosc["From"] = formataddr((konfiguracja.nazwa_nadawcy or "Nexassert", konfiguracja.nadawca))
    wiadomosc["To"] = ", ".join(adresaci)
    # Wersja tekstowa nie jest ozdoba: część klientów i filtrów ocenia
    # wiadomość bez alternatywy tekstowej jako podejrzana.
    wiadomosc.set_content(tresc_tekst)
    wiadomosc.add_alternative(tresc_html, subtype="html")

    haslo = sekrety.odszyfruj(konfiguracja.haslo_szyfr)
    # Sprawdzamy PRZED nawiązaniem połączenia. Inaczej niedostępny serwer
    # przykrywa prawdziwą przyczynę błędem o odmowie połączenia, a
    # administrator szuka problemu w sieci zamiast wpisać hasło ponownie.
    # Nieczytelne hasło znaczy zwykle, że zmienił się CMDB_SECRET_KEY.
    if konfiguracja.uzytkownik and konfiguracja.haslo_szyfr and not haslo:
        raise BladPoczty("nie mogę odczytać zapisanego hasła SMTP - wpisz je ponownie")

    try:
        with _polaczenie(konfiguracja) as polaczenie:
            if konfiguracja.uzytkownik and haslo:
                polaczenie.login(konfiguracja.uzytkownik, haslo)
            polaczenie.send_message(wiadomosc)
    except BladPoczty:
        raise
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        raise BladPoczty(f"{type(exc).__name__}: {exc}") from exc

    log.info("wysłano raport do %d adresatów przez %s", len(adresaci), konfiguracja.host)


def sprawdz(db: Session, tenant_id: str, adres: str) -> None:
    """Wysyła wiadomość próbna - jedyny pewny sposób sprawdzenia ustawień."""
    wyslij(
        db, tenant_id, [adres],
        "Nexassert: wiadomość próbna",
        "<p>Ustawienia poczty działają. Ta wiadomość została wysłana z portalu Nexassert.</p>",
        "Ustawienia poczty działają. Ta wiadomość została wysłana z portalu Nexassert.",
    )
