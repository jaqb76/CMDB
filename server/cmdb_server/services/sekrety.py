"""Szyfrowanie sekretów, które trzeba odzyskać w postaci jawnej.

Tokeny i hasła użytkowników trzymamy jako skróty - nigdy ich nie odczytujemy,
tylko porównujemy. Hasło SMTP jest inne: serwer musi podać je przy każdym
połączeniu, więc skrót nie wystarcza i potrzebne jest szyfrowanie odwracalne.

Klucz wyprowadzamy z CMDB_SECRET_KEY, który i tak musi być ustawiony
i chroniony - dodatkowy sekret oznaczałby drugie miejsce do zgubienia.
Konsekwencja: zmiana CMDB_SECRET_KEY unieważnia zapisane hasła SMTP i trzeba
je wpisać ponownie. To ten sam kompromis co przy ciasteczkach sesji.
"""
from __future__ import annotations

import base64
import hashlib
import logging

from cryptography.fernet import Fernet, InvalidToken

from ..config import get_settings

log = logging.getLogger(__name__)

# Etykieta oddziela klucz do haseł SMTP od innych zastosowań tego samego
# sekretu - ten sam material wejściowy nie powinien dawać tego samego klucza
# w dwóch różnych miejscach.
ETYKIETA = b"cmdb-smtp-v1"


def _klucz() -> bytes:
    surowy = hashlib.pbkdf2_hmac(
        "sha256", get_settings().secret_key.encode("utf-8"), ETYKIETA, 200_000, dklen=32
    )
    return base64.urlsafe_b64encode(surowy)


def zaszyfruj(jawne: str) -> str:
    return Fernet(_klucz()).encrypt(jawne.encode("utf-8")).decode("ascii")


def odszyfruj(zaszyfrowane: str | None) -> str | None:
    """Hasło w postaci jawnej albo None, gdy nie da się go odczytać.

    Nieudane odszyfrowanie znaczy zwykle, że zmienił się CMDB_SECRET_KEY.
    Zwracamy None zamiast rzucać wyjątkiem, bo to nie jest awaria serwera -
    to sytuacja, w której administrator musi wpisać hasło ponownie.
    """
    if not zaszyfrowane:
        return None
    try:
        return Fernet(_klucz()).decrypt(zaszyfrowane.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        log.warning("nie mogę odszyfrować zapisanego hasła SMTP: %s", type(exc).__name__)
        return None
