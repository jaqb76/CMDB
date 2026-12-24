"""Wysylka helpdesku: odpowiedzi do klienta i potwierdzenia przyjecia.

Wychodzi wszystko z jednej skrzynki - tej samej, ktora odbiera - wiec
odpowiedz klienta wraca tam, skad wyszla, i trafia do swojego zgloszenia.
Za watkowanie odpowiadaja naglowki: zapisujemy Message-ID kazdej wyslanej
wiadomosci, bo klient przysle go z powrotem w In-Reply-To.

Modul rozni sie od services/poczta.py adresatem i wlascicielem skrzynki:
tamten wysyla raporty firmy jej wlasnym serwerem, ten pisze do klientow
z adresu helpdesku. Wspolne jest tylko szyfrowanie hasla (services/sekrety).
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

from ..db import SessionLocal
from ..models import (
    STATUS_NOWE,
    STATUS_OCZEKUJE,
    STATUS_W_TRAKCIE,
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

# Te teksty czyta klient, wiec z ogonkami. Operator moze je nadpisac w ustawieniach.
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

# Poczatek historii doklejonej przez program pocztowy klienta. Od tego miejsca
# tresc jest kopia wczesniejszych wiadomosci, ktore i tak sa w watku.
_POCZATEK_HISTORII = (
    re.compile(r"^\s*>"),
    re.compile(r"^\s*(W dniu|Dnia|On)\b.*(napisał|napisała|wrote)", re.IGNORECASE),
    re.compile(r"^\s*-{2,}\s*(Original Message|Wiadomość oryginalna|Oryginalna wiadomość)", re.IGNORECASE),
    re.compile(r"^\s*_{10,}\s*$"),
)
_NAGLOWEK_OD = re.compile(r"^\s*(From|Od):\s", re.IGNORECASE)
_NAGLOWEK_DATY = re.compile(r"^\s*(Sent|Wysłano|Date|Data):\s", re.IGNORECASE)


class BladWysylki(RuntimeError):
    """Nie udalo sie wyslac wiadomosci."""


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
    """Temat z numerem zgloszenia - to po nim wraca odpowiedz bez naglowkow.

    Znacznika nie dublujemy: temat, w ktorym numer juz jest, przechodzi bez
    zmian, inaczej po kilku turach wygladalby jak "Re: [BON-1] Re: [BON-1] ...".
    """
    if helpdesk.rozpoznaj_numer(zgloszenie.temat) == zgloszenie.numer_pelny:
        podstawa = zgloszenie.temat
    else:
        podstawa = f"[{zgloszenie.numer_pelny}] {zgloszenie.temat}"
    return podstawa if podstawa.lower().startswith("re:") else f"Re: {podstawa}"


def adresaci(db: Session, zgloszenie: Zgloszenie, konfiguracja: HelpdeskUstawienia):
    """Do kogo idzie odpowiedz: zglaszajacy plus kopia z jego ostatniego maila.

    Klient czesto pisze z przelozonym w DW i odpowiedz ma trafic do tych samych
    osob - polowa rozmowy prowadzona bez nich konczy sie pytaniem "a co z tym
    zgloszeniem". Bierzemy kopie z OSTATNIEJ wiadomosci klienta, bo lista
    zmienia sie w trakcie sprawy.

    Z kopii wypada adres helpdesku (wroci do nas wlasna wiadomosc) i sam
    zglaszajacy (dostalby ja dwa razy).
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
    """Sama nowa czesc wiadomosci, bez cytowanej przez klienta historii."""
    linie = (tresc or "").splitlines()
    for i, linia in enumerate(linie):
        if any(wzor.match(linia) for wzor in _POCZATEK_HISTORII):
            return "\n".join(linie[:i]).rstrip()
        # Outlook zaczyna historie blokiem "Od: / Wysłano:" bez znacznikow.
        if _NAGLOWEK_OD.match(linia) and any(_NAGLOWEK_DATY.match(l) for l in linie[i + 1:i + 4]):
            return "\n".join(linie[:i]).rstrip()
    return "\n".join(linie).rstrip()


def cytat(wpis: WpisZgloszenia | None) -> str:
    """Wiadomosc, na ktora odpowiadamy, w postaci cytatu pod odpowiedzia.

    Tylko ta jedna: pelna historia jest w zgloszeniu, a w mailu robilaby
    z kazdej odpowiedzi coraz dluzszy stos kopii.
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
    # Sprawdzamy PRZED polaczeniem: niedostepny serwer przykrylby prawdziwa
    # przyczyne bledem sieci, a nieczytelne haslo znaczy zwykle, ze zmienil
    # sie CMDB_SECRET_KEY.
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

    Zalacznik odpowiedzi ma wyjsc razem z nia - inaczej technik wysylalby
    "w zalaczeniu instrukcja" bez instrukcji, a w watku wygladaloby to na
    wyslane. Bledu odczytu nie przemilczamy: przerywamy PRZED polaczeniem,
    wiec wpis zostaje w watku z opisem bledu i da sie go powtorzyc.

    Import modulu poczty jest tutaj, a nie na gorze pliku, bo tamten modul
    importuje ten - a katalog zalacznikow potrzebny jest tylko w tym miejscu.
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
        # Typ deklaruje nadawca pliku, wiec moze byc bylejaki. Do naglowka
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
    """Wysyla wpis rodzaju "do klienta" i odnotowuje wynik przy nim.

    Komentarz wewnetrzny nie ma prawa tu trafic - i nie polegamy na tym, ze
    kazdy widok o tym pamieta: rodzaj wpisu sprawdzamy tutaj, w jedynym
    miejscu, przez ktore tresc wychodzi na zewnatrz.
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
    # Wlasny Message-ID zapisujemy przy wpisie: klient odpowie na te wiadomosc
    # i przysle go z powrotem w In-Reply-To - to jest najpewniejsza droga
    # powrotu do tego zgloszenia.
    wiadomosc["Message-ID"] = make_msgid(domain=helpdesk.domena_adresu(konfiguracja.nadawca) or None)
    if ostatnia is not None and ostatnia.message_id:
        wiadomosc["In-Reply-To"] = ostatnia.message_id
        wiadomosc["References"] = ostatnia.message_id
    wiadomosc.set_content(_z_cytatem(_stopka(konfiguracja, wpis.tresc), ostatnia))
    try:
        _dolacz_pliki(db, wpis, wiadomosc)
    except BladWysylki as blad:
        # Nieczytelny plik nie jest awaria skrzynki, wiec nie dotykamy jej
        # stanu - blad zostaje przy wpisie, ktory z tego powodu nie wyszedl.
        wpis.blad_wysylki = str(blad)
        raise

    try:
        _wyslij(konfiguracja, wiadomosc)
    except BladWysylki as blad:
        # Blad zostaje przy wpisie, a nie tylko w dzienniku: technik ma
        # zobaczyc w watku, ze jego odpowiedz nie wyszla.
        wpis.blad_wysylki = str(blad)
        konfiguracja.ostatni_blad = str(blad)
        raise

    wpis.message_id = str(wiadomosc["Message-ID"])
    wpis.dw = dw or None
    wpis.wyslano_o = utcnow()
    wpis.blad_wysylki = None
    konfiguracja.ostatni_blad = None
    log.info("helpdesk: odpowiedz w %s poszla do %d adresatow", zgloszenie.numer_pelny, len(do) + len(dw))


def odpowiedz_klientowi(
    db: Session, zgloszenie: Zgloszenie, tresc: str, autor: PortalUser,
    zalaczniki: tuple = (),
) -> WpisZgloszenia:
    """Zapisuje odpowiedz w watku i wysyla ja. Zapis jest pierwszy.

    Gdyby najpierw szla wysylka, awaria SMTP kasowalaby napisana odpowiedz -
    a tresc, ktora technik wlasnie sformulowal, jest cenniejsza od jednej
    proby polaczenia. Nieudana wysylka zostaje w watku z bledem i da sie ja
    powtorzyc.
    """
    wpis = helpdesk.dopisz_wiadomosc(
        db, zgloszenie, rodzaj=WPIS_DO_KLIENTA, tresc=tresc, autor=autor,
    )
    if zalaczniki:
        # Pliki zapisujemy PRZED wysylka - _dolacz_pliki bierze je z dysku.
        from . import helpdesk_poczta as poczta
        poczta.zapisz_zalaczniki_technika(db, wpis, zalaczniki)
    wyslij_wpis(db, zgloszenie, wpis)
    return wpis


def potwierdzenie_nalezne(
    db: Session, zgloszenie: Zgloszenie, *, automat: bool, tresc_maila: str
) -> bool:
    """Czy nowemu zgloszeniu nalezy sie automatyczne potwierdzenie.

    Warunki sa te uzgodnione przy projekcie: wlaczone w ustawieniach, nowe
    zgloszenie z dozwolonej domeny (skoro zgloszenie powstalo, domena byla
    znana) i wiadomosc, ktora jest zgloszeniem - czyli ma tresc. Autoodpowiedz
    nie dostaje potwierdzenia, bo dwa automaty pisza wtedy do siebie w kolko.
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
    """Wiadomosc wychodzaca sama, zapisana w watku jak kazda inna.

    Klient ma zobaczyc numer, a technik - co dokladnie klient dostal. Wpis
    systemowy nie wystarczy: to jest wiadomosc, ktora wyszla na zewnatrz.

    Blad wysylki zostaje przy wpisie (robi to wyslij_wpis) i w dzienniku, ale
    nie leci wyzej: te maile towarzysza czynnosci, ktora wlasnie sie udala -
    zgloszenie zostalo zalozone albo zamkniete - i nie moga jej przewrocic.
    """
    wpis = helpdesk.dopisz_wiadomosc(
        db, zgloszenie, rodzaj=WPIS_DO_KLIENTA, tresc=tresc, autor_nazwa=autor_nazwa,
    )
    try:
        wyslij_wpis(db, zgloszenie, wpis)
    except BladWysylki as blad:
        log.warning("helpdesk: %s %s nie poszlo: %s", co, zgloszenie.numer_pelny, blad)
    return wpis


def wyslij_potwierdzenie(db: Session, zgloszenie: Zgloszenie) -> WpisZgloszenia | None:
    """Potwierdzenie przyjecia zgloszenia."""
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
    """Czy zamkniecie sprawy ma pojsc mailem do klienta."""
    konfiguracja = ustawienia(db)
    return konfiguracja is not None and konfiguracja.zamkniecie_wlaczone


def wyslij_zamkniecie(
    db: Session, zgloszenie: Zgloszenie, podsumowanie: str = ""
) -> WpisZgloszenia | None:
    """Wiadomosc o zakonczeniu sprawy, z opcjonalnym podsumowaniem technika.

    Zamkniete zgloszenie znika z tablicy, wiec bez tego maila klient dowiaduje
    sie o koncu sprawy dopiero wtedy, gdy sam zapyta. Podsumowanie jest
    dopisywane pod szablonem: szablon zalatwia forme, technik - tresc.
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
    """Wiadomosc probna - jedyny pewny sposob sprawdzenia ustawien SMTP."""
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


def czy_w_kolejce(db: Session, zgloszenie: Zgloszenie, wpis: WpisZgloszenia) -> bool:
    """Czy niewyslana odpowiedz czeka na ponowienie.

    Nie czeka tylko ta sprzed zmiany firmy - jej adresat to juz nie jest
    kontakt tej sprawy (wyslij_wpis i tak by jej nie wypuscil).
    """
    if wpis.rodzaj != WPIS_DO_KLIENTA or wpis.wyslano_o is not None:
        return False
    transfer = helpdesk_przeniesienia.ostatnie(db, zgloszenie.id)
    return not (transfer and wpis.utworzono <= transfer.utworzono)


def zajmij_wpis(db: Session, wpis_id: str, *, czekaj: bool = True) -> WpisZgloszenia | None:
    """Blokuje wpis na czas wysylki i czyta jego biezacy stan.

    Te sama odpowiedz moga chciec wyslac naraz zadanie w tle i kolejka.
    Blokada wiersza trwa do commit, wiec drugi nadawca zobaczy ``wyslano_o``
    pierwszego, a klient nie dostanie maila dwa razy. Z ``czekaj=False``
    zajety wpis daje None.
    """
    return db.execute(
        select(WpisZgloszenia).where(WpisZgloszenia.id == wpis_id)
        .with_for_update(skip_locked=not czekaj)
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()


def wyslij_w_tle(
    zgloszenie_id: str, wpis_id: str, *,
    status_przed: str, zostaw_w_trakcie: bool, autor: str,
) -> None:
    """Wysyla zapisana odpowiedz, gdy technik dostal juz odpowiedz serwera.

    Nikt nie czeka na wynik, wiec blad zostaje przy wpisie - tam zobaczy go
    technik - a ponowienie nalezy do kolejki.
    """
    with SessionLocal() as db:
        wpis = zajmij_wpis(db, wpis_id)
        zgloszenie = db.get(Zgloszenie, zgloszenie_id)
        if wpis is None or zgloszenie is None:
            return
        # Kolejka mogla byc szybsza. Klient ma wtedy odpowiedz, wiec nie
        # wysylamy jej drugi raz, ale status nadal trzeba zmienic.
        if wpis.wyslano_o is None:
            try:
                wyslij_wpis(db, zgloszenie, wpis)
            except BladWysylki as blad:
                # Statusu nie ruszamy: klient jeszcze niczego nie dostal.
                wpis.blad_wysylki = str(blad)
                db.commit()
                log.warning("helpdesk: odpowiedz w %s czeka w kolejce: %s",
                            zgloszenie.numer_pelny, blad)
                return
        db.commit()

        # Osobna transakcja: mail juz wyszedl i nic nie moze cofnac tego zapisu.
        zgloszenie = db.execute(
            select(Zgloszenie).where(Zgloszenie.id == zgloszenie_id)
            .with_for_update().execution_options(populate_existing=True)
        ).scalar_one_or_none()
        # Ktos zmienil status w trakcie wysylki - jego decyzja jest nowsza.
        if zgloszenie is None or zgloszenie.status != status_przed:
            return
        if not zostaw_w_trakcie:
            helpdesk.zmien_status(db, zgloszenie, STATUS_OCZEKUJE, autor=autor)
        elif zgloszenie.status == STATUS_NOWE:
            helpdesk.zmien_status(db, zgloszenie, STATUS_W_TRAKCIE, autor=autor)
        db.commit()


def wyslij_kolejke(db: Session, limit: int = 50) -> dict:
    """Ponawia odpowiedzi, ktore nie wyszly - od najstarszej.

    Odpowiedz zapisuje sie zawsze przed wysylka, wiec przy awarii poczty
    technik widzi ja w watku, a ta funkcja wypuszcza ja, gdy serwer SMTP
    znow odpowiada. Pierwszy blad polaczenia konczy obieg: kolejne proby
    w tej samej minucie tylko mnozylyby czekanie na limit czasu. Blad jednego
    wpisu (np. brak kontaktu albo pliku) nie blokuje pozostalych.
    """
    konfiguracja = ustawienia(db)
    if konfiguracja is None or not konfiguracja.smtp_host or not konfiguracja.nadawca:
        return {}
    wpisy = list(db.execute(
        select(WpisZgloszenia).where(
            WpisZgloszenia.rodzaj == WPIS_DO_KLIENTA,
            WpisZgloszenia.wyslano_o.is_(None),
        ).order_by(WpisZgloszenia.utworzono).limit(limit)
    ).scalars())
    wynik = {"wyslane": 0, "bledy": 0}
    for wpis in wpisy:
        zgloszenie = db.get(Zgloszenie, wpis.zgloszenie_id)
        if zgloszenie is None or not czy_w_kolejce(db, zgloszenie, wpis):
            continue
        if zajmij_wpis(db, wpis.id, czekaj=False) is None or wpis.wyslano_o is not None:
            # Wysyla go wlasnie zadanie w tle albo juz to zrobilo.
            db.commit()
            continue
        try:
            wyslij_wpis(db, zgloszenie, wpis)
        except BladWysylki:
            db.commit()
            wynik["bledy"] += 1
            if konfiguracja.ostatni_blad and konfiguracja.ostatni_blad == wpis.blad_wysylki:
                break
            continue
        helpdesk.zdarzenie(db, zgloszenie, "odpowiedź z kolejki wysłana do klienta", autor="system")
        db.commit()
        wynik["wyslane"] += 1
    if wynik["wyslane"]:
        log.info("helpdesk: z kolejki wyszlo %d odpowiedzi", wynik["wyslane"])
    return wynik if wpisy else {}


def niewyslane(db: Session, zgloszenie_id: str) -> list[WpisZgloszenia]:
    """Wpisy do klienta, ktore nie wyszly - do powtorzenia proby."""
    return list(db.execute(
        select(WpisZgloszenia).where(
            WpisZgloszenia.zgloszenie_id == zgloszenie_id,
            WpisZgloszenia.rodzaj == WPIS_DO_KLIENTA,
            WpisZgloszenia.wyslano_o.is_(None),
        ).order_by(WpisZgloszenia.utworzono)
    ).scalars())


def wyslij_powiadomienie_o_przeniesieniu(db: Session, zgloszenie: Zgloszenie) -> bool:
    """Informuje dotychczasowego zglaszajacego, ze sprawa trafila do innej firmy.

    Wolane po zatwierdzeniu przeniesienia: wycofany transfer nie moze wyslac
    maila, a awaria SMTP nie moze wycofac transferu. Adres i zgoda technika
    pochodza z rejestru przeniesienia, bo kontakt zgloszenia to juz nowa firma.
    Wynik zostaje w historii zgloszenia jako zdarzenie, z Message-ID - odpowiedz
    na to powiadomienie wroci wiec do tej sprawy (i do weryfikacji, jesli
    pisze ja ktos spoza obecnej firmy). Takiego wpisu nie da sie ponowic
    zwykla wysylka do obecnego kontaktu.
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
        log.warning("helpdesk: powiadomienie o przekierowaniu %s nie poszlo: %s", zgloszenie.numer_pelny, blad)
        helpdesk.zdarzenie(db, zgloszenie,
            f"nie wysłano powiadomienia o przekierowaniu do {adres}: {blad}", autor=autor)
        return False
    wpis = helpdesk.zdarzenie(db, zgloszenie,
        f"wysłano powiadomienie o przekierowaniu do {adres}:\n\n{tresc}", autor=autor)
    wpis.message_id = str(wiadomosc["Message-ID"])
    wpis.wyslano_o = utcnow()
    konfiguracja.ostatni_blad = None
    return True
