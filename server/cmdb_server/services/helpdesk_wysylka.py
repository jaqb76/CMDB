"""Wysyłka helpdesku: odpowiedzi do klienta i potwierdzenia przyjęcia.

Wychodzi wszystko z jednej skrzynki - tej samej, która odbiera - więc
odpowiedź klienta wraca tam, skąd wyszła, i trafia do swojego zgłoszenia.
Za wątkowanie odpowiadają nagłówki: zapisujemy Message-ID każdej wysłanej
wiadomości, bo klient przyśle go z powrotem w In-Reply-To.

Moduł różni się od services/poczta.py adresatem i właścicielem skrzynki:
tamten wysyła raporty firmy jej własnym serwerem, ten pisze do klientów
z adresu helpdesku. Wspólne jest tylko szyfrowanie hasła (services/sekrety).
"""
from __future__ import annotations

import logging
import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import (
    WPIS_DO_KLIENTA,
    WPIS_OD_KLIENTA,
    HelpdeskUstawienia,
    PortalUser,
    Tenant,
    WpisZgloszenia,
    ZalacznikWpisu,
    Zgloszenie,
    utcnow,
)
from . import helpdesk, helpdesk_przeniesienia, sekrety

log = logging.getLogger(__name__)

LIMIT_SEKUND = 30

# Te teksty czyta klient, więc z ogonkami. Operator może je nadpisać w ustawieniach.
DOMYSLNE_POTWIERDZENIE = (
    "Dzień dobry,\n\n"
    "przyjęliśmy zgłoszenie {numer} - „{temat}”.\n"
    "Odpowiadając na tego maila, dopisze Pan/Pani wiadomość do tego samego zgłoszenia.\n"
)

DOMYSLNE_ZAMKNIECIE = (
    "Dzień dobry,\n\n"
    "zgłoszenie {numer} - „{temat}” zostało zakończone.\n"
    "Jeśli sprawa nie jest dla Pana/Pani załatwiona, wystarczy odpowiedzieć "
    "na tego maila - zgłoszenie wróci do realizacji pod tym samym numerem.\n"
)


DOMYSLNE_PRZENIESIENIE = (
    "Dzień dobry,\n\n"
    "zgłoszenie {numer_poprzedni} - „{temat}” zostało przekierowane do obsługi przez {firma}.\n"
    "Sprawa ma teraz numer {numer}. Dalszą korespondencję w tej sprawie prowadzi {firma}.\n"
)

# Początek historii doklejonej przez program pocztowy klienta. Od tego miejsca
# treść jest kopia wcześniejszych wiadomości, które i tak są w wątku.
_POCZATEK_HISTORII = (
    re.compile(r"^\s*>"),
    re.compile(r"^\s*(W dniu|Dnia|On)\b.*(napisał|napisała|wrote)", re.IGNORECASE),
    re.compile(r"^\s*-{2,}\s*(Original Message|Wiadomość oryginalna|Oryginalna wiadomość)", re.IGNORECASE),
    re.compile(r"^\s*_{10,}\s*$"),
)
_NAGLOWEK_OD = re.compile(r"^\s*(From|Od):\s", re.IGNORECASE)
_NAGLOWEK_DATY = re.compile(r"^\s*(Sent|Wysłano|Date|Data):\s", re.IGNORECASE)


class BladWysylki(RuntimeError):
    """Nie udało się wysłać wiadomości."""


def ustawienia(db: Session) -> HelpdeskUstawienia | None:
    wpis = db.get(HelpdeskUstawienia, "helpdesk")
    return wpis if wpis is not None and wpis.aktywne else None


def _polaczenie(konfiguracja: HelpdeskUstawienia):
    kontekst = ssl.create_default_context()
    if konfiguracja.smtp_szyfrowanie == "ssl":
        return smtplib.SMTP_SSL(
            konfiguracja.smtp_host, konfiguracja.smtp_port,
            timeout=LIMIT_SEKUND, context=kontekst,
        )
    polaczenie = smtplib.SMTP(
        konfiguracja.smtp_host, konfiguracja.smtp_port, timeout=LIMIT_SEKUND
    )
    if konfiguracja.smtp_szyfrowanie == "starttls":
        polaczenie.starttls(context=kontekst)
    return polaczenie


def temat_odpowiedzi(zgloszenie: Zgloszenie) -> str:
    """Temat z numerem zgłoszenia - to po nim wraca odpowiedź bez nagłówków.

    Znacznika nie dublujemy: temat, w którym numer już jest, przechodzi bez
    zmian, inaczej po kilku turach wyglądałby jak "Re: [BON-1] Re: [BON-1] ...".
    """
    if helpdesk.rozpoznaj_numer(zgloszenie.temat) == zgloszenie.numer_pelny:
        podstawa = zgloszenie.temat
    else:
        podstawa = f"[{zgloszenie.numer_pelny}] {zgloszenie.temat}"
    return podstawa if podstawa.lower().startswith("re:") else f"Re: {podstawa}"


def adresaci(db: Session, zgloszenie: Zgloszenie, konfiguracja: HelpdeskUstawienia):
    """Do kogo idzie odpowiedź: zgłaszający plus kopia z jego ostatniego maila.

    Klient często pisze z przełożonym w DW i odpowiedź ma trafić do tych samych
    osób - połowa rozmowy prowadzona bez nich kończy się pytaniem "a co z tym
    zgłoszeniem". Bierzemy kopie z OSTATNIEJ wiadomości klienta, bo lista
    zmienia się w trakcie sprawy.

    Z kopii wypada adres helpdesku (wróci do nas własna wiadomość) i sam
    zgłaszający (dostałby ją dwa razy).
    """
    if not zgloszenie.zglaszajacy_email:
        raise BladWysylki("Wskaż kontakt w nowej firmie przed wysłaniem odpowiedzi.")
    transfer = helpdesk_przeniesienia.ostatnie(db, zgloszenie.id)
    if transfer and not helpdesk_przeniesienia.dozwolony_nadawca(db, zgloszenie, zgloszenie.zglaszajacy_email):
        raise BladWysylki("Kontakt nie należy do firmy zgłoszenia. Popraw kontakt przed wysyłką.")
    do = [zgloszenie.zglaszajacy_email]
    ostatnia = helpdesk_przeniesienia.ostatnia_do_odpowiedzi(db, zgloszenie)
    kopia = list(ostatnia.dw or []) if ostatnia is not None else []

    wykluczone = {zgloszenie.zglaszajacy_email.lower()}
    if konfiguracja.nadawca:
        wykluczone.add(konfiguracja.nadawca.lower())
    dw = [adres for adres in dict.fromkeys(kopia) if adres.lower() not in wykluczone]
    if transfer:
        dw = [adres for adres in dw if helpdesk_przeniesienia.dozwolony_nadawca(db, zgloszenie, adres)]
    return do, dw


def bez_historii(tresc: str) -> str:
    """Sama nowa część wiadomości, bez cytowanej przez klienta historii."""
    linie = (tresc or "").splitlines()
    for i, linia in enumerate(linie):
        if any(wzor.match(linia) for wzor in _POCZATEK_HISTORII):
            return "\n".join(linie[:i]).rstrip()
        # Outlook zaczyna historie blokiem "Od: / Wysłano:" bez znaczników.
        if _NAGLOWEK_OD.match(linia) and any(_NAGLOWEK_DATY.match(l) for l in linie[i + 1:i + 4]):
            return "\n".join(linie[:i]).rstrip()
    return "\n".join(linie).rstrip()


def cytat(wpis: WpisZgloszenia | None) -> str:
    """Wiadomość, na którą odpowiadamy, w postaci cytatu pod odpowiedzią.

    Tylko ta jedna: pełna historia jest w zgłoszeniu, a w mailu robiłaby
    z każdej odpowiedzi coraz dłuższy stos kopii.
    """
    if wpis is None:
        return ""
    tresc = bez_historii(wpis.tresc)
    if not tresc:
        return ""
    kto = wpis.autor_nazwa or wpis.autor_email or "Klient"
    if wpis.autor_nazwa and wpis.autor_email:
        kto = f"{wpis.autor_nazwa} <{wpis.autor_email}>"
    naglowek = f"W dniu {wpis.utworzono.strftime('%Y-%m-%d %H:%M')} UTC {kto} napisał(a):"
    return naglowek + "\n" + "\n".join(f"> {linia}" if linia else ">" for linia in tresc.splitlines())


def _z_cytatem(tresc: str, ostatnia: WpisZgloszenia | None) -> str:
    fragment = cytat(ostatnia)
    return f"{tresc.rstrip()}\n\n{fragment}\n" if fragment else tresc


def _stopka(konfiguracja: HelpdeskUstawienia, tresc: str) -> str:
    if not konfiguracja.stopka:
        return tresc
    return f"{tresc.rstrip()}\n\n--\n{konfiguracja.stopka}\n"


def _wyslij(konfiguracja: HelpdeskUstawienia, wiadomosc: EmailMessage) -> None:
    haslo = sekrety.odszyfruj(konfiguracja.smtp_haslo_szyfr)
    # Sprawdzamy PRZED połączeniem: niedostępny serwer przykryłby prawdziwa
    # przyczynę błędem sieci, a nieczytelne hasło znaczy zwykle, że zmienił
    # się CMDB_SECRET_KEY.
    if konfiguracja.smtp_uzytkownik and konfiguracja.smtp_haslo_szyfr and not haslo:
        raise BladWysylki("nie mogę odczytać zapisanego hasła SMTP - wpisz je ponownie")

    try:
        with _polaczenie(konfiguracja) as polaczenie:
            if konfiguracja.smtp_uzytkownik and haslo:
                polaczenie.login(konfiguracja.smtp_uzytkownik, haslo)
            polaczenie.send_message(wiadomosc)
    except (smtplib.SMTPException, OSError, ssl.SSLError) as blad:
        raise BladWysylki(f"{type(blad).__name__}: {blad}") from blad


def _dolacz_pliki(db: Session, wpis: WpisZgloszenia, wiadomosc: EmailMessage) -> None:
    """Dokleja do maila pliki zapisane przy tym wpisie.

    Załącznik odpowiedzi ma wyjść razem z nią - inaczej technik wysyłałby
    "w załączeniu instrukcja" bez instrukcji, a w wątku wyglądałoby to na
    wysłane. Błędu odczytu nie przemilczamy: przerywamy PRZED połączeniem,
    więc wpis zostaje w wątku z opisem błędu i da się go powtórzyć.

    Import modułu poczty jest tutaj, a nie na górze pliku, bo tamten moduł
    importuje ten - a katalog załączników potrzebny jest tylko w tym miejscu.
    """
    from . import helpdesk_poczta as poczta

    zalaczniki = list(db.execute(
        select(ZalacznikWpisu)
        .where(ZalacznikWpisu.wpis_id == wpis.id)
        .order_by(ZalacznikWpisu.utworzono)
    ).scalars())
    for zalacznik in zalaczniki:
        sciezka = poczta.katalog_zalacznikow() / zalacznik.sciezka
        try:
            dane = sciezka.read_bytes()
        except OSError as blad:
            raise BladWysylki(
                f"nie mogę odczytać załącznika {zalacznik.nazwa}: {blad}"
            ) from blad
        # Typ deklaruje nadawca pliku, więc może być byle jaki. Do nagłówka
        # wpuszczamy go tylko w postaci "cos/cos"; reszta idzie jako zwykle
        # bajty do zapisania.
        typ = (zalacznik.typ_mime or "").split(";")[0].strip().lower()
        glowny, ukosnik, podtyp = typ.partition("/")
        if not (ukosnik and glowny and podtyp):
            glowny, podtyp = "application", "octet-stream"
        wiadomosc.add_attachment(
            dane, maintype=glowny, subtype=podtyp, filename=zalacznik.nazwa,
        )


def wyslij_wpis(db: Session, zgloszenie: Zgloszenie, wpis: WpisZgloszenia) -> None:
    """Wysyła wpis rodzaju "do klienta" i odnotowuje wynik przy nim.

    Komentarz wewnętrzny nie ma prawa tu trafić - i nie polegamy na tym, że
    każdy widok o tym pamięta: rodzaj wpisu sprawdzamy tutaj, w jedynym
    miejscu, przez które treść wychodzi na zewnątrz.
    """
    if wpis.rodzaj != WPIS_DO_KLIENTA:
        raise BladWysylki(f"wpis rodzaju '{wpis.rodzaj}' nie wychodzi do klienta")

    transfer = helpdesk_przeniesienia.ostatnie(db, zgloszenie.id)
    if transfer and wpis.utworzono <= transfer.utworzono:
        raise BladWysylki("Wiadomość powstała przed zmianą firmy. Utwórz nową odpowiedź.")

    konfiguracja = ustawienia(db)
    if konfiguracja is None or not konfiguracja.smtp_host or not konfiguracja.nadawca:
        raise BladWysylki("skrzynka helpdesku nie jest skonfigurowana")

    do, dw = adresaci(db, zgloszenie, konfiguracja)
    ostatnia = helpdesk_przeniesienia.ostatnia_do_odpowiedzi(db, zgloszenie)

    wiadomosc = EmailMessage()
    wiadomosc["Subject"] = temat_odpowiedzi(zgloszenie)
    wiadomosc["From"] = formataddr((konfiguracja.nazwa_nadawcy or "Helpdesk", konfiguracja.nadawca))
    wiadomosc["To"] = ", ".join(do)
    if dw:
        wiadomosc["Cc"] = ", ".join(dw)
    # Własny Message-ID zapisujemy przy wpisie: klient odpowie na te wiadomość
    # i przyśle go z powrotem w In-Reply-To - to jest najpewniejsza droga
    # powrotu do tego zgłoszenia.
    wiadomosc["Message-ID"] = make_msgid(domain=helpdesk.domena_adresu(konfiguracja.nadawca) or None)
    if ostatnia is not None and ostatnia.message_id:
        wiadomosc["In-Reply-To"] = ostatnia.message_id
        wiadomosc["References"] = ostatnia.message_id
    wiadomosc.set_content(_z_cytatem(_stopka(konfiguracja, wpis.tresc), ostatnia))
    try:
        _dolacz_pliki(db, wpis, wiadomosc)
    except BladWysylki as blad:
        # Nieczytelny plik nie jest awaria skrzynki, więc nie dotykamy jej
        # stanu - błąd zostaje przy wpisie, który z tego powodu nie wyszedł.
        wpis.blad_wysylki = str(blad)
        raise

    try:
        _wyslij(konfiguracja, wiadomosc)
    except BladWysylki as blad:
        # Błąd zostaje przy wpisie, a nie tylko w dzienniku: technik ma
        # zobaczyć w wątku, że jego odpowiedź nie wyszła.
        wpis.blad_wysylki = str(blad)
        konfiguracja.ostatni_blad = str(blad)
        raise

    wpis.message_id = str(wiadomosc["Message-ID"])
    wpis.dw = dw or None
    wpis.wyslano_o = utcnow()
    wpis.blad_wysylki = None
    konfiguracja.ostatni_blad = None
    log.info("helpdesk: odpowiedź w %s poszła do %d adresatów", zgloszenie.numer_pelny, len(do) + len(dw))


def odpowiedz_klientowi(
    db: Session, zgloszenie: Zgloszenie, tresc: str, autor: PortalUser
) -> WpisZgloszenia:
    """Zapisuje odpowiedź w wątku i wysyła ją. Zapis jest pierwszy.

    Gdyby najpierw szla wysyłka, awaria SMTP kasowałaby napisana odpowiedź -
    a treść, która technik właśnie sformułował, jest cenniejsza od jednej
    próby połączenia. Nieudana wysyłka zostaje w wątku z błędem i da się ją
    powtórzyć.
    """
    wpis = helpdesk.dopisz_wiadomosc(
        db, zgloszenie, rodzaj=WPIS_DO_KLIENTA, tresc=tresc, autor=autor,
    )
    wyslij_wpis(db, zgloszenie, wpis)
    return wpis


def potwierdzenie_nalezne(
    db: Session, zgloszenie: Zgloszenie, *, automat: bool, tresc_maila: str
) -> bool:
    """Czy nowemu zgłoszeniu należy się automatyczne potwierdzenie.

    Warunki są te uzgodnione przy projekcie: włączone w ustawieniach, nowe
    zgłoszenie z dozwolonej domeny (skoro zgłoszenie powstało, domena była
    znana) i wiadomość, która jest zgłoszeniem - czyli ma treść. Autoodpowiedz
    nie dostaje potwierdzenia, bo dwa automaty piszą wtedy do siebie w kółko.
    """
    konfiguracja = ustawienia(db)
    if konfiguracja is None or not konfiguracja.potwierdzenie_wlaczone:
        return False
    if automat:
        return False
    return bool((tresc_maila or "").strip())


def _z_szablonu(zgloszenie: Zgloszenie, szablon: str, dopisek: str = "") -> str:
    """Szablon z podstawionym numerem i tematem, opcjonalnie z dopiskiem technika."""
    tresc = szablon.replace("{numer}", zgloszenie.numer_pelny).replace("{temat}", zgloszenie.temat)
    if dopisek.strip():
        tresc = f"{tresc.rstrip()}\n\n{dopisek.strip()}\n"
    return tresc


def _wiadomosc_automatyczna(
    db: Session, zgloszenie: Zgloszenie, tresc: str, autor_nazwa: str, co: str
) -> WpisZgloszenia:
    """Wiadomość wychodząca sama, zapisana w wątku jak każda inna.

    Klient ma zobaczyć numer, a technik - co dokładnie klient dostał. Wpis
    systemowy nie wystarczy: to jest wiadomość, która wyszła na zewnątrz.

    Błąd wysyłki zostaje przy wpisie (robi to wyslij_wpis) i w dzienniku, ale
    nie leci wyżej: te maile towarzysza czynności, która właśnie się udała -
    zgłoszenie zostało założone albo zamknięte - i nie mogą jej przewrócić.
    """
    wpis = helpdesk.dopisz_wiadomosc(
        db, zgloszenie, rodzaj=WPIS_DO_KLIENTA, tresc=tresc, autor_nazwa=autor_nazwa,
    )
    try:
        wyslij_wpis(db, zgloszenie, wpis)
    except BladWysylki as blad:
        log.warning("helpdesk: %s %s nie poszło: %s", co, zgloszenie.numer_pelny, blad)
    return wpis


def wyslij_potwierdzenie(db: Session, zgloszenie: Zgloszenie) -> WpisZgloszenia | None:
    """Potwierdzenie przyjęcia zgłoszenia."""
    konfiguracja = ustawienia(db)
    if konfiguracja is None:
        return None

    return _wiadomosc_automatyczna(
        db, zgloszenie,
        _z_szablonu(zgloszenie, konfiguracja.potwierdzenie_tresc or DOMYSLNE_POTWIERDZENIE),
        autor_nazwa="Helpdesk (potwierdzenie automatyczne)",
        co="potwierdzenie",
    )


def zamkniecie_nalezne(db: Session) -> bool:
    """Czy zamknięcie sprawy ma pójść mailem do klienta."""
    konfiguracja = ustawienia(db)
    return konfiguracja is not None and konfiguracja.zamkniecie_wlaczone


def wyslij_zamkniecie(
    db: Session, zgloszenie: Zgloszenie, podsumowanie: str = ""
) -> WpisZgloszenia | None:
    """Wiadomość o zakończeniu sprawy, z opcjonalnym podsumowaniem technika.

    Zamknięte zgłoszenie znika z tablicy, więc bez tego maila klient dowiaduje
    się o końcu sprawy dopiero wtedy, gdy sam zapyta. Podsumowanie jest
    dopisywane pod szablonem: szablon załatwia formę, technik - treść.
    """
    konfiguracja = ustawienia(db)
    if konfiguracja is None or not konfiguracja.zamkniecie_wlaczone:
        return None

    return _wiadomosc_automatyczna(
        db, zgloszenie,
        _z_szablonu(
            zgloszenie, konfiguracja.zamkniecie_tresc or DOMYSLNE_ZAMKNIECIE, podsumowanie
        ),
        autor_nazwa="Helpdesk (zakończenie zgłoszenia)",
        co="zamkniecie",
    )


def sprawdz(db: Session, adres: str) -> None:
    """Wiadomość próbna - jedyny pewny sposób sprawdzenia ustawień SMTP."""
    konfiguracja = ustawienia(db)
    if konfiguracja is None or not konfiguracja.smtp_host or not konfiguracja.nadawca:
        raise BladWysylki("skrzynka helpdesku nie jest skonfigurowana")

    wiadomosc = EmailMessage()
    wiadomosc["Subject"] = "Helpdesk: wiadomość próbna"
    wiadomosc["From"] = formataddr((konfiguracja.nazwa_nadawcy or "Helpdesk", konfiguracja.nadawca))
    wiadomosc["To"] = adres
    wiadomosc["Message-ID"] = make_msgid(domain=helpdesk.domena_adresu(konfiguracja.nadawca) or None)
    wiadomosc.set_content(
        "Ustawienia wysyłki helpdesku działają. Ta wiadomość została wysłana z portalu Nexassert."
    )
    _wyslij(konfiguracja, wiadomosc)


def niewyslane(db: Session, zgloszenie_id: str) -> list[WpisZgloszenia]:
    """Wpisy do klienta, które nie wyszły - do powtórzenia próby."""
    return list(db.execute(
        select(WpisZgloszenia).where(
            WpisZgloszenia.zgloszenie_id == zgloszenie_id,
            WpisZgloszenia.rodzaj == WPIS_DO_KLIENTA,
            WpisZgloszenia.wyslano_o.is_(None),
        ).order_by(WpisZgloszenia.utworzono)
    ).scalars())


def wyslij_powiadomienie_o_przeniesieniu(db: Session, zgloszenie: Zgloszenie) -> bool:
    """Informuje dotychczasowego zgłaszającego, że sprawa trafiła do innej firmy.

    Wołane po zatwierdzeniu przeniesienia: wycofany transfer nie może wysłać
    maila, a awaria SMTP nie może wycofać transferu. Adres i zgoda technika
    pochodzą z rejestru przeniesienia, bo kontakt zgłoszenia to już nowa firma.
    Wynik zostaje w historii zgłoszenia jako zdarzenie, z Message-ID - odpowiedź
    na to powiadomienie wróci więc do tej sprawy (i do weryfikacji, jeśli
    pisze ją ktoś spoza obecnej firmy). Takiego wpisu nie da się ponowić
    zwykła wysyłka do obecnego kontaktu.
    """
    transfer = helpdesk_przeniesienia.ostatnie(db, zgloszenie.id)
    if transfer is None:
        return False
    szczegoly = transfer.szczegoly or {}
    ustawione = szczegoly.get("powiadomienie") or {}
    adres = ustawione.get("adres")
    if not ustawione.get("wlaczone") or not adres:
        return False
    stary = szczegoly.get("numer_pelny") or zgloszenie.numer_pelny
    firma = db.get(Tenant, zgloszenie.tenant_id)
    tresc = (DOMYSLNE_PRZENIESIENIE
             .replace("{numer_poprzedni}", stary).replace("{numer}", zgloszenie.numer_pelny)
             .replace("{temat}", zgloszenie.temat)
             .replace("{firma}", firma.name if firma else szczegoly.get("firma_do_nazwa", "")))
    autor = "Helpdesk (powiadomienie o przekierowaniu)"

    konfiguracja = ustawienia(db)
    if konfiguracja is None or not konfiguracja.smtp_host or not konfiguracja.nadawca:
        helpdesk.zdarzenie(db, zgloszenie,
            f"nie wysłano powiadomienia o przekierowaniu do {adres}: skrzynka helpdesku nie jest skonfigurowana",
            autor=autor)
        return False

    wiadomosc = EmailMessage()
    temat = zgloszenie.temat if helpdesk.rozpoznaj_numer(zgloszenie.temat) == stary else f"[{stary}] {zgloszenie.temat}"
    wiadomosc["Subject"] = temat if temat.lower().startswith("re:") else f"Re: {temat}"
    wiadomosc["From"] = formataddr((konfiguracja.nazwa_nadawcy or "Helpdesk", konfiguracja.nadawca))
    wiadomosc["To"] = adres
    wiadomosc["Message-ID"] = make_msgid(domain=helpdesk.domena_adresu(konfiguracja.nadawca) or None)
    poprzednia = db.execute(
        select(WpisZgloszenia).where(
            WpisZgloszenia.zgloszenie_id == zgloszenie.id,
            WpisZgloszenia.rodzaj == WPIS_OD_KLIENTA,
            WpisZgloszenia.utworzono <= transfer.utworzono,
            WpisZgloszenia.message_id.is_not(None),
        ).order_by(WpisZgloszenia.utworzono.desc()).limit(1)
    ).scalar_one_or_none()
    if poprzednia is not None:
        wiadomosc["In-Reply-To"] = poprzednia.message_id
        wiadomosc["References"] = poprzednia.message_id
    wiadomosc.set_content(_stopka(konfiguracja, tresc))
    try:
        _wyslij(konfiguracja, wiadomosc)
    except BladWysylki as blad:
        konfiguracja.ostatni_blad = str(blad)
        log.warning("helpdesk: powiadomienie o przekierowaniu %s nie poszło: %s", zgloszenie.numer_pelny, blad)
        helpdesk.zdarzenie(db, zgloszenie,
            f"nie wysłano powiadomienia o przekierowaniu do {adres}: {blad}", autor=autor)
        return False
    wpis = helpdesk.zdarzenie(db, zgloszenie,
        f"wysłano powiadomienie o przekierowaniu do {adres}:\n\n{tresc}", autor=autor)
    wpis.message_id = str(wiadomosc["Message-ID"])
    wpis.wyslano_o = utcnow()
    konfiguracja.ostatni_blad = None
    return True
