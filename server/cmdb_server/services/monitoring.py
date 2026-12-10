"""Monitorowanie ciągłości usług i ważności certyfikatów SSL - strona serwera.

**Sonduje agent, nie serwer.** To jest sedno tego modułu i powód, dla którego
nie ma tu ani jednego gniazda sieciowego. Usługa żyje w sieci klienta, za
NAT-em i firewallem; serwer CMDB tej sieci zwykle nie widzi, a gdyby widział
sieci wszystkich firm naraz, byłby jednym miejscem, z którego da się zajrzeć
do każdej z nich. Agent już tam stoi - to on nawiązuje połączenie i to on
mierzy to, co zobaczy użytkownik usługi.

Podział pracy wychodzi z tego sam:

* **agent** - politykę pobiera, sondy wykonuje, przerwy składa, raportuje;
* **serwer** - politykę wydaje, wyniki przyjmuje, certyfikat rozbiera, stan
  ocenia i powiadamia.

Certyfikat rozbiera serwer, bo agent chodzi na samej bibliotece standardowej,
w której nie ma parsera X.509. Agent liczy odcisk SHA-256 (hashlib wystarczy)
i przysyła CAŁY certyfikat tylko wtedy, gdy odcisk się zmienił - certyfikat
ważny rok nie ma po co jechać przez sieć co dobę.

**Dostępność i certyfikat oceniamy osobno.** To dwie niezależne awarie:
usługa potrafi odpowiadać z certyfikatem wygasającym jutro i potrafi milczeć
z certyfikatem ważnym rok. Widoczny stan celu to gorszy z dwóch składowych.

Czego to NIE jest: systemu monitorowania z prawdziwego zdarzenia. Nie ma tu
zależności między celami, okien serwisowych ani eskalacji. Odpowiadamy na dwa
pytania - "czy odpowiada" i "do kiedy ważny certyfikat" - i powiadamiamy, gdy
odpowiedź się zmieni.
"""
from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (
    PROTOKOLY_MONITORA,
    PROTOKOLY_Z_HTTP,
    PROTOKOLY_Z_TLS,
    STAN_AWARIA,
    STAN_NIE_DOTYCZY,
    STAN_NIEZNANY,
    STAN_OK,
    STAN_OSTRZEZENIE,
    WAGA_STANU,
    Asset,
    MonitorUslugi,
    OknoMonitorowania,
    PrzerwaDostepnosci,
    as_utc,
    utcnow,
)

log = logging.getLogger(__name__)

# Granice ustawień celu. Nie są ozdoba: odstęp krótszy niż minuta zamienia
# monitorowanie w generator ruchu, a limit czasu dłuższy niż odstęp sprawia,
# że sonda nie zdąży się skończyć przed następną.
MIN_INTERWAL = 60
MAKS_INTERWAL = 86400
MIN_INTERWAL_CERT = 3600
MAKS_INTERWAL_CERT = 604800
MIN_LIMIT = 1
MAKS_LIMIT = 60
MIN_PROB = 1
MAKS_PROB = 10
MAKS_PROG_DNI = 365

# Jak często agent ma przysyłać podsumowanie. Awarie idą osobno i natychmiast,
# więc ten odstęp dotyczy wyłącznie potwierdzeń, że wszystko działa.
MIN_INTERWAL_RAPORTU = 60
MAKS_INTERWAL_RAPORTU = 3600

# Po ilu odstępach raportowania milczenie agenta znaczy "nie wiem".
# Dwa, a nie jeden: pojedynczy zgubiony raport zdarza się przy restarcie
# maszyny i nie jest jeszcze utrata monitorowania.
TOLERANCJA_RAPORTU = 2


# --- adresy -----------------------------------------------------------------

def powod_odmowy(adres: str) -> str | None:
    """Dlaczego nie wolno monitorować tego adresu. None znaczy "wolno".

    Sonduje agent, więc pętla zwrotna nie jest już problemem serwera - ale
    nadal jest problemem: 127.0.0.1 wpisany w panelu znaczy "maszyna agenta",
    a nie to, co miał na myśli wpisujący, i cel byłby niesprawdzalny z zewnątrz.
    Adres link-local zostaje zabroniony u źródła: pod 169.254.169.254 odpowiada
    usługa metadanych chmury, a agent bywa maszyna wirtualna u dostawcy.
    """
    try:
        ip = ipaddress.ip_address(adres)
    except ValueError:
        return "nieczytelny adres"
    # Adres IPv4 zapisany jako IPv6 (::ffff:169.254.169.254) to ten sam adres -
    # sprawdzanie samej postaci zapisu przepuściłoby go bez pytania.
    zmapowany = getattr(ip, "ipv4_mapped", None)
    if zmapowany is not None:
        ip = zmapowany
    if ip.is_unspecified:
        return "adres nieokreślony"
    if ip.is_multicast:
        return "adres rozgłoszeniowy"
    if ip.is_link_local:
        return "adres link-local - pod nim odpowiada usługa metadanych chmury"
    if ip.is_loopback and not get_settings().monitoring_allow_loopback:
        return "adres pętli zwrotnej wskazuje na samą maszynę agenta"
    if ip.is_reserved:
        return "adres zarezerwowany"
    return None


# --- certyfikat -------------------------------------------------------------

def _nazwa_z_x509(nazwa) -> str:
    """Czytelny opis podmiotu: CN, a gdy go nie ma - cała nazwa wyróżniona."""
    from cryptography.x509.oid import NameOID

    wspolne = nazwa.get_attributes_for_oid(NameOID.COMMON_NAME)
    if wspolne:
        return str(wspolne[0].value)
    organizacja = nazwa.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    if organizacja:
        return str(organizacja[0].value)
    return nazwa.rfc4514_string()


def _chwila(certyfikat, nowa: str, stara: str) -> datetime | None:
    """Data z certyfikatu jako chwila w UTC.

    cryptography od wersji 42 podaje daty z oznaczoną strefą (``*_utc``)
    i ostrzega przy starych polach. Starsze wydania mają tylko pola bez
    strefy - czytamy więc nowe, a gdy ich nie ma, dokładamy UTC ręcznie.
    """
    wartosc = getattr(certyfikat, nowa, None)
    if wartosc is None:
        wartosc = getattr(certyfikat, stara, None)
    if wartosc is None:
        return None
    return wartosc if wartosc.tzinfo else wartosc.replace(tzinfo=timezone.utc)


def opisz_certyfikat(pem: str) -> dict:
    """Rozbiera certyfikat przysłany przez agenta.

    Robi to serwer, bo agent chodzi na samej bibliotece standardowej, w której
    nie ma parsera X.509. Agent umie policzyć odcisk (hashlib) i tyle mu
    potrzeba, żeby wiedzieć, czy jest sens cokolwiek wysyłać.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    certyfikat = x509.load_pem_x509_certificate(pem.encode("ascii"))
    nazwy: list[str] = []
    try:
        rozszerzenie = certyfikat.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        nazwy = [str(n) for n in rozszerzenie.value.get_values_for_type(x509.DNSName)]
        nazwy += [str(n) for n in rozszerzenie.value.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    return {
        "podmiot": _nazwa_z_x509(certyfikat.subject)[:500],
        "wystawca": _nazwa_z_x509(certyfikat.issuer)[:500],
        "wazny_od": _chwila(certyfikat, "not_valid_before_utc", "not_valid_before"),
        "wazny_do": _chwila(certyfikat, "not_valid_after_utc", "not_valid_after"),
        "odcisk": certyfikat.fingerprint(hashes.SHA256()).hex(),
        "nazwy": nazwy[:50],
    }


# --- ocena stanu ------------------------------------------------------------

def dni_do_konca(monitor: MonitorUslugi, teraz: datetime | None = None) -> int | None:
    """Ile pełnych dni zostało ważności certyfikatu. None - nie wiemy."""
    if monitor.cert_do is None:
        return None
    pozostalo = as_utc(monitor.cert_do) - (teraz or utcnow())
    # Dzielimy na dolne pełne dni: certyfikat ważny jeszcze przez 30 godzin
    # ma "1 dzień", a nie "2 dni" - zaokrąglanie w gore odbiera dzień reakcji.
    return int(pozostalo.total_seconds() // 86400)


def stan_certyfikatu(monitor: MonitorUslugi, teraz: datetime | None = None) -> str:
    """Ocena samego certyfikatu, niezależna od tego, czy usługa odpowiada."""
    if monitor.protokol not in PROTOKOLY_Z_TLS:
        # Nie "nie wiem", tylko "nie ma czego oceniać". Rozróżnienie jest
        # istotne: gdy oba znaczyły to samo, sprawny cel TCP pokazywał stan
        # "nieznany" obok dostępności "dziala" i nie dało się tego wytłumaczyć.
        return STAN_NIE_DOTYCZY
    if monitor.weryfikuj_lancuch and monitor.cert_zaufany is False:
        return STAN_AWARIA
    dni = dni_do_konca(monitor, teraz)
    if dni is None:
        return STAN_NIEZNANY
    if dni < 0 or dni <= monitor.prog_alarmu_dni:
        return STAN_AWARIA
    if dni <= monitor.prog_ostrzezenia_dni:
        return STAN_OSTRZEZENIE
    return STAN_OK


def stan_celu(dostepnosc: str, certyfikat: str) -> str:
    """Widoczny stan celu: gorszy ze składowych.

    Usługa, która odpowiada z certyfikatem wygasającym jutro, nie może świecić
    na zielono - a certyfikat ważny rok nie może przykryć tego, że nikt pod
    tym adresem nie odbiera.
    """
    return max((dostepnosc, certyfikat), key=lambda stan: WAGA_STANU.get(stan, 0))


def milczy(monitor: MonitorUslugi, teraz: datetime | None = None) -> bool:
    """Czy agent przestał raportować o tym celu.

    Cisza agenta to nie jest sprawna usługa ani awaria usługi - to brak
    wiedzy. Pokazanie w takiej sytuacji ostatniego znanego stanu byłoby
    twierdzeniem o czymś, czego nikt od godziny nie mierzył.
    """
    if not monitor.aktywny or monitor.ostatni_raport is None:
        return False
    prog = timedelta(seconds=get_settings().monitoring_report_seconds * TOLERANCJA_RAPORTU)
    return (teraz or utcnow()) - as_utc(monitor.ostatni_raport) > prog


def bez_wykonawcy(monitor: MonitorUslugi) -> str | None:
    """Dlaczego tego celu nikt nie sprawdza. None znaczy "jest kto".

    Agent jest jedynym wykonawca - serwer nie ma czym sondować. Cel bez
    czynnego agenta nie jest więc sprawdzany W OGÓLE, i to musi być widać
    od razu, a nie dopiero po dwóch pominiętych raportach: "brak raportów"
    mówi, że coś się zepsuło, a tu nic się nie psuło - po prostu nikomu
    tego nie zlecono.
    """
    if not monitor.aktywny:
        return None  # cel wyłączony świadomie; to inna sprawa
    if monitor.wykonawca_id is None or monitor.wykonawca is None:
        return "nie wskazano maszyny, która ma sprawdzać"
    if not monitor.wykonawca.is_active or monitor.wykonawca.lifecycle != "aktywny":
        return f"maszyna {monitor.wykonawca.hostname} jest wycofana albo nieaktywna"
    return None


def _prog_certyfikatu(monitor: MonitorUslugi, dni: int | None) -> int | None:
    """Najniższy przekroczony próg powiadomienia albo None."""
    if dni is None:
        return None
    if dni < 0:
        return 0
    if dni <= monitor.prog_alarmu_dni:
        return monitor.prog_alarmu_dni
    if dni <= monitor.prog_ostrzezenia_dni:
        return monitor.prog_ostrzezenia_dni
    return None


# --- przyjmowanie raportu agenta --------------------------------------------

def przyjmij_raport(db: Session, monitor: MonitorUslugi, wpis: dict, teraz: datetime) -> dict:
    """Przenosi jeden cel z raportu agenta na stan, historie i powiadomienia.

    ``wpis`` jest już sprawdzony przez schemat API - tu zajmujemy się
    znaczeniem, nie kształtem.
    """
    poprzedni_stan = monitor.stan
    monitor.ostatni_raport = teraz

    okno = wpis.get("okno")
    if okno is not None:
        _zapisz_okno(db, monitor, okno)
    for przerwa in wpis.get("przerwy") or []:
        _zapisz_przerwe(db, monitor, przerwa)

    ostatnia = wpis.get("ostatnia_sonda")
    if ostatnia is not None:
        monitor.ostatnie_sprawdzenie = as_utc(_czas(ostatnia["kiedy"]))
        monitor.czas_odpowiedzi_ms = ostatnia.get("czas_ms")
        monitor.ostatni_kod = ostatnia.get("kod")
        monitor.ostatni_adres = (ostatnia.get("adres") or None)
        monitor.ostatni_blad = (ostatnia.get("blad") or None)
        # Stan dostępności bierzemy z agenta: to on zna licznik kolejnych
        # nieudanych prób i to on wie, czy przerwa jest już potwierdzona.
        monitor.stan_dostepnosci = (
            STAN_OK if ostatnia.get("dostepna") else
            STAN_AWARIA if ostatnia.get("potwierdzona_awaria") else STAN_OSTRZEZENIE
        )

    _zapisz_certyfikat(db, monitor, wpis)

    monitor.stan_certyfikatu = stan_certyfikatu(monitor, teraz)
    monitor.stan = stan_celu(monitor.stan_dostepnosci, monitor.stan_certyfikatu)
    if monitor.stan != poprzedni_stan:
        monitor.ostatnia_zmiana_stanu = teraz

    return {"stan": monitor.stan, "zmiana": monitor.stan != poprzedni_stan,
            "powiadomienia": powiadom(db, monitor)}


def _czas(wartosc: str) -> datetime:
    return datetime.fromisoformat(wartosc.replace("Z", "+00:00"))


def _zapisz_okno(db: Session, monitor: MonitorUslugi, okno: dict) -> None:
    """Zapisuje podsumowanie okresu. Powtórzony raport nie dubluje wiersza.

    Agent może wysłać to samo okno ponownie po nieudanej próbie wysyłki -
    początek okna jest jego tożsamością, więc drugi raz tylko poprawia liczby.
    """
    poczatek = as_utc(_czas(okno["od"]))
    istniejace = db.execute(
        select(OknoMonitorowania).where(
            OknoMonitorowania.monitor_id == monitor.id,
            OknoMonitorowania.poczatek == poczatek,
        )
    ).scalar_one_or_none()
    if istniejace is None:
        istniejace = OknoMonitorowania(
            tenant_id=monitor.tenant_id, monitor_id=monitor.id, poczatek=poczatek)
        db.add(istniejace)
    istniejace.koniec = as_utc(_czas(okno["do"]))
    istniejace.sond = int(okno["sond"])
    istniejace.udanych = int(okno["udanych"])
    istniejace.przyjeto = utcnow()


def _zapisz_przerwe(db: Session, monitor: MonitorUslugi, przerwa: dict) -> None:
    """Zapisuje albo domyka przerwę.

    Przerwa trwająca przy poprzednim raporcie przychodzi ponownie - tym razem
    z końcem. Rozpoznajemy ją po początku, bo początek przerwy jest jej
    tożsamością; wstawienie drugiego wiersza rozbiłoby jedną awarię na dwie.
    """
    poczatek = as_utc(_czas(przerwa["od"]))
    istniejaca = db.execute(
        select(PrzerwaDostepnosci).where(
            PrzerwaDostepnosci.monitor_id == monitor.id,
            PrzerwaDostepnosci.poczatek == poczatek,
        )
    ).scalar_one_or_none()
    if istniejaca is None:
        istniejaca = PrzerwaDostepnosci(
            tenant_id=monitor.tenant_id, monitor_id=monitor.id, poczatek=poczatek)
        db.add(istniejaca)
    koniec = przerwa.get("do")
    istniejaca.koniec = as_utc(_czas(koniec)) if koniec else None
    istniejaca.blad = (przerwa.get("blad") or None)
    istniejaca.sond = int(przerwa.get("sond") or 0)


def _zapisz_certyfikat(db: Session, monitor: MonitorUslugi, wpis: dict) -> None:
    """Zapisuje certyfikat, gdy agent przysłał nowy.

    Agent wysyła cały certyfikat wyłącznie przy zmianie odcisku. Brak
    certyfikatu w raporcie znaczy więc "bez zmian", a nie "nie ma" - i nie
    wolno tego pomylić, bo skasowanie zapisanej daty ważności przy każdym
    raporcie zgasiłoby monitorowanie certyfikatów zupełnie.
    """
    if monitor.protokol not in PROTOKOLY_Z_TLS:
        monitor.cert_zaufany = monitor.cert_blad = None
        return

    stan_tls = wpis.get("tls")
    if stan_tls is None:
        # Do TLS w ogóle nie doszło (usługa nie odpowiada). Ocena łańcucha
        # zostaje sprzed awarii: wyzerowanie jej znaczyłoby "łańcuch już
        # w porządku" i wysłałoby wiadomość o naprawie, której nie było.
        return

    monitor.cert_zaufany = stan_tls.get("zaufany")
    monitor.cert_blad = (stan_tls.get("blad") or None)

    pem = stan_tls.get("pem")
    if not pem:
        return
    try:
        opis = opisz_certyfikat(pem)
    except Exception as exc:
        log.warning("cel %s: nie mogę rozebrać certyfikatu: %s", monitor.nazwa, exc)
        monitor.cert_blad = f"nie mogę odczytać certyfikatu: {exc}"[:1000]
        return
    # Odnowiony certyfikat to nowy certyfikat: progi powiadomień liczą się
    # od początku, inaczej po odnowieniu nikt nie dostałby już ostrzeżenia.
    if opis["odcisk"] != monitor.cert_odcisk:
        monitor.powiadomiony_prog = None
    monitor.cert_podmiot = opis["podmiot"]
    monitor.cert_wystawca = opis["wystawca"]
    monitor.cert_od = opis["wazny_od"]
    monitor.cert_do = opis["wazny_do"]
    monitor.cert_odcisk = opis["odcisk"]
    monitor.cert_nazwy = opis["nazwy"]


# --- powiadomienia ----------------------------------------------------------

def adresy(monitor: MonitorUslugi) -> list[str]:
    """Adresaci powiadomień rozebrani z pola tekstowego."""
    surowe = (monitor.adresaci or "").replace(";", ",").replace("\n", ",")
    return [a.strip() for a in surowe.split(",") if a.strip() and "@" in a]


def _tresc(monitor: MonitorUslugi, powod: str, naglowek: str) -> tuple[str, str, str]:
    """Zwraca (temat, HTML, tekst) jednej wiadomości.

    Wiadomość ma odpowiadać na pytanie zadawane o trzeciej w nocy: co, gdzie
    i od kiedy. Sam temat musi wystarczyć, bo na telefonie widać tylko jego.
    """
    dni = dni_do_konca(monitor)
    wiersze = [
        ("Cel", f"{monitor.nazwa} ({monitor.host}:{monitor.port}, {monitor.protokol.upper()})"),
        ("Stan", monitor.stan),
        ("Sprawdził", monitor.wykonawca.hostname if monitor.wykonawca else "agent"),
        ("Sprawdzono", as_utc(monitor.ostatnie_sprawdzenie).strftime("%Y-%m-%d %H:%M:%S UTC")
         if monitor.ostatnie_sprawdzenie else "-"),
    ]
    if monitor.ostatni_adres:
        wiersze.append(("Adres", monitor.ostatni_adres))
    if monitor.ostatni_blad:
        wiersze.append(("Błąd", monitor.ostatni_blad))
    if monitor.cert_do is not None:
        wiersze.append((
            "Certyfikat ważny do",
            f"{as_utc(monitor.cert_do).strftime('%Y-%m-%d')}"
            + (f" (za {dni} dni)" if dni is not None and dni >= 0 else " (już wygasł)"),
        ))
    if monitor.cert_wystawca:
        wiersze.append(("Wystawca", monitor.cert_wystawca))
    if monitor.cert_zaufany is False:
        wiersze.append(("Łańcuch", monitor.cert_blad or "niezaufany"))

    temat = f"[CMDB] {naglowek}: {monitor.nazwa}"
    html = (
        f"<p style='font-size:15px'><b>{naglowek}</b></p><p>{powod}</p>"
        "<table cellpadding='4' cellspacing='0' style='font-size:13px; border-collapse:collapse'>"
        + "".join(
            f"<tr><td style='color:#6b7280'>{etykieta}</td><td><b>{wartosc}</b></td></tr>"
            for etykieta, wartosc in wiersze
        )
        + "</table><p style='font-size:12px; color:#6b7280'>"
        "Wiadomość wysłana automatycznie przez monitorowanie CMDB.</p>"
    )
    tekst = "\n".join([naglowek, "", powod, ""]
                      + [f"{etykieta}: {wartosc}" for etykieta, wartosc in wiersze]
                      + ["", "Wiadomość wysłana automatycznie przez monitorowanie CMDB."])
    return temat, html, tekst


def _wyslij(db: Session, monitor: MonitorUslugi, powod: str, naglowek: str) -> bool:
    from . import poczta

    odbiorcy = adresy(monitor)
    if not odbiorcy:
        monitor.blad_powiadomienia = "cel ma włączone powiadomienia, ale nie ma adresatów"
        return False
    temat, html, tekst = _tresc(monitor, powod, naglowek)
    try:
        poczta.wyslij(db, monitor.tenant_id, odbiorcy, temat, html, tekst)
    except Exception as exc:  # błąd wysyłki nie może zatrzymać przyjmowania raportu
        log.error("powiadomienie o celu %s nie zostało wysłane: %s", monitor.nazwa, exc)
        monitor.blad_powiadomienia = str(exc)[:1000]
        return False
    monitor.ostatnie_powiadomienie = utcnow()
    monitor.blad_powiadomienia = None
    return True


def powiadom(db: Session, monitor: MonitorUslugi) -> list[str]:
    """Wysyła to, co się zmieniło od ostatniego zgłoszenia.

    Zapisujemy stan, o KTÓRYM ZGŁOSILIŚMY, a nie sam fakt wysłania. Dzięki
    temu wiadomość idzie przy każdej zmianie i tylko przy zmianie - awaria
    trwająca tydzień nie zamienia się w tysiąc wiadomości, a jej koniec
    zostaje zauważony. Agent przysyła początek i koniec awarii natychmiast,
    więc ta funkcja dostaje je bez czekania na podsumowanie okresu.

    Nieudana wysyłka NIE przesuwa znacznika: powiadomienie, które nie doszło,
    nie jest powiadomieniem, więc próbujemy ponownie przy kolejnym raporcie.
    """
    wyslane: list[str] = []
    if not monitor.powiadamiaj:
        return wyslane

    # 1. Dostępność. Pojedyncza zgubiona odpowiedź (stan "ostrzezenie") nie
    #    jest zdarzeniem - zgłaszamy dopiero potwierdzoną awarię i powrót.
    if monitor.stan_dostepnosci in (STAN_OK, STAN_AWARIA):
        if monitor.stan_dostepnosci != monitor.powiadomiona_dostepnosc:
            pierwsze_zgloszenie = monitor.powiadomiona_dostepnosc is None
            if monitor.stan_dostepnosci == STAN_AWARIA:
                powod = ("Usługa nie odpowiada. Przyczyna ostatniej próby: "
                         f"{monitor.ostatni_blad or 'nieznana'}.")
                naglowek = "Usługa niedostępna"
            elif pierwsze_zgloszenie:
                # Pierwsze udane sprawdzenie nowego celu nie jest powrotem
                # do działania - nie ma o czym pisać, wystarczy zapamiętać.
                monitor.powiadomiona_dostepnosc = STAN_OK
                powod = naglowek = ""
            else:
                powod = "Usługa znowu odpowiada."
                naglowek = "Usługa działa"
            if naglowek and _wyslij(db, monitor, powod, naglowek):
                monitor.powiadomiona_dostepnosc = monitor.stan_dostepnosci
                wyslane.append(naglowek)

    # 2. Certyfikat. Dwa niezależne powody: przekroczony kolejny próg dni
    #    (sam stan by tego nie złapał - w "ostrzezeniu" certyfikat stoi
    #    tygodniami) oraz zmiana stanu, czyli niezaufany łańcuch i powrót
    #    do porządku po odnowieniu.
    # Cel bez TLS nie ma certyfikatu, więc nie ma też o czym powiadamiać.
    if monitor.stan_certyfikatu not in (STAN_NIEZNANY, STAN_NIE_DOTYCZY):
        dni = dni_do_konca(monitor)
        prog = _prog_certyfikatu(monitor, dni)
        nowy_prog = prog is not None and (
            monitor.powiadomiony_odcisk != monitor.cert_odcisk
            or monitor.powiadomiony_prog is None
            or prog < monitor.powiadomiony_prog
        )
        nowy_stan = monitor.stan_certyfikatu != monitor.powiadomiony_stan_cert
        # Certyfikat w porządku widziany po raz pierwszy nie jest zdarzeniem -
        # ale popsuty już tak, i to niezależnie od progu dni: niezaufany
        # łańcuch przy certyfikacie ważnym rok nie przekracza żadnego progu,
        # a jest awaria od chwili, w której go zobaczyliśmy.
        if monitor.powiadomiony_stan_cert is None and monitor.stan_certyfikatu == STAN_OK:
            monitor.powiadomiony_stan_cert = STAN_OK
            monitor.powiadomiony_odcisk = monitor.cert_odcisk
        elif nowy_prog or nowy_stan:
            if monitor.weryfikuj_lancuch and monitor.cert_zaufany is False:
                naglowek = "Certyfikat niezaufany"
                powod = ("Łańcuch certyfikatu nie przechodzi weryfikacji: "
                         f"{monitor.cert_blad or 'nieznana przyczyna'}.")
            elif dni is not None and dni < 0:
                naglowek = "Certyfikat wygasł"
                powod = f"Certyfikat stracił ważność {abs(dni)} dni temu."
            elif dni is not None and prog is not None:
                naglowek = "Certyfikat wygasa"
                powod = f"Certyfikat traci ważność za {dni} dni."
            else:
                naglowek = "Certyfikat w porządku"
                powod = ("Certyfikat został odnowiony albo problem ustąpił - "
                         f"ważność do {as_utc(monitor.cert_do).strftime('%Y-%m-%d')}."
                         if monitor.cert_do else "Problem z certyfikatem ustąpił.")
            if _wyslij(db, monitor, powod, naglowek):
                monitor.powiadomiony_prog = prog
                monitor.powiadomiony_stan_cert = monitor.stan_certyfikatu
                monitor.powiadomiony_odcisk = monitor.cert_odcisk
                wyslane.append(naglowek)
    return wyslane


# --- dostępność i historia --------------------------------------------------

def dostepnosc(db: Session, monitor_id: str, tenant_id: str, godziny: int = 24) -> dict:
    """Procent udanych sond w oknie czasu, liczony z podsumowań agenta.

    Sumujemy okna, a nie pojedyncze sondy: agent przysyła "15 sond, 9 udanych"
    zamiast piętnastu wierszy, a procent wychodzi z tego dokładnie ten sam.
    """
    od = utcnow() - timedelta(hours=godziny)
    sond, udanych = db.execute(
        select(func.coalesce(func.sum(OknoMonitorowania.sond), 0),
               func.coalesce(func.sum(OknoMonitorowania.udanych), 0))
        .where(OknoMonitorowania.monitor_id == monitor_id,
               OknoMonitorowania.tenant_id == tenant_id,
               OknoMonitorowania.koniec >= od)
    ).one()
    przerwy = db.execute(
        select(func.count(PrzerwaDostepnosci.id))
        .where(PrzerwaDostepnosci.monitor_id == monitor_id,
               PrzerwaDostepnosci.tenant_id == tenant_id,
               PrzerwaDostepnosci.poczatek >= od)
    ).scalar_one()
    return {
        "godziny": godziny,
        "sond": sond,
        "udanych": udanych,
        "przerw": przerwy,
        # Brak sond to nie jest 100% - to brak wiedzy. Zerowa liczba sprawdzeń
        # z wynikiem "wszystko działa" byłaby po prostu kłamstwem.
        "procent": round(udanych * 100 / sond, 2) if sond else None,
    }


def przerwy(db: Session, monitor_id: str, tenant_id: str, limit: int = 50) -> list:
    return db.execute(
        select(PrzerwaDostepnosci)
        .where(PrzerwaDostepnosci.monitor_id == monitor_id,
               PrzerwaDostepnosci.tenant_id == tenant_id)
        .order_by(PrzerwaDostepnosci.poczatek.desc())
        .limit(limit)
    ).scalars().all()


def usun_stara_historie(db: Session) -> dict:
    """Kasuje okna i przerwy starsze niż okno retencji."""
    granica = utcnow() - timedelta(days=get_settings().monitoring_history_days)
    okna = db.execute(
        delete(OknoMonitorowania).where(OknoMonitorowania.koniec < granica)).rowcount
    stare = db.execute(
        delete(PrzerwaDostepnosci).where(
            PrzerwaDostepnosci.poczatek < granica,
            PrzerwaDostepnosci.koniec.is_not(None))).rowcount
    db.commit()
    return {"okna": okna or 0, "przerwy": stare or 0}


# --- podsumowanie dla panelu i raportów -------------------------------------

def podsumowanie(db: Session, tenant_id: str) -> dict:
    """Liczby, które trafiają na pulpit i do raportu."""
    wiersze = db.execute(
        select(MonitorUslugi.stan, func.count(MonitorUslugi.id))
        .where(MonitorUslugi.tenant_id == tenant_id, MonitorUslugi.aktywny.is_(True))
        .group_by(MonitorUslugi.stan)
    ).all()
    licznik = {stan: 0 for stan in (STAN_OK, STAN_OSTRZEZENIE, STAN_AWARIA, STAN_NIEZNANY)}
    for stan, ile in wiersze:
        licznik[stan] = ile
    licznik["razem"] = sum(licznik.values())
    licznik["wylaczone"] = db.execute(
        select(func.count(MonitorUslugi.id)).where(
            MonitorUslugi.tenant_id == tenant_id, MonitorUslugi.aktywny.is_(False))
    ).scalar_one()
    # Cele, o których agent przestał raportować. Osobno od stanów, bo to nie
    # jest awaria usługi - to utrata monitorowania, i naprawia się ją gdzie
    # indziej: przy agencie, a nie przy usłudze.
    teraz = utcnow()
    aktywne = cele_firmy(db, tenant_id, tylko_aktywne=True)
    licznik["milczace"] = sum(1 for monitor in aktywne if milczy(monitor, teraz))
    # Cel bez czynnego agenta nie jest sprawdzany w ogóle. Osobno od
    # milczących, bo to inna usterka i naprawia się ją inaczej: tam agent
    # przestał gadać, tu nikomu nie zlecono sprawdzania.
    licznik["bez_wykonawcy"] = sum(1 for monitor in aktywne if bez_wykonawcy(monitor))
    return licznik


def cele_firmy(db: Session, tenant_id: str, tylko_aktywne: bool = False) -> list[MonitorUslugi]:
    zapytanie = select(MonitorUslugi).where(MonitorUslugi.tenant_id == tenant_id)
    if tylko_aktywne:
        zapytanie = zapytanie.where(MonitorUslugi.aktywny.is_(True))
    return db.execute(zapytanie.order_by(MonitorUslugi.nazwa)).scalars().all()


def limit_osiagniety(db: Session, tenant_id: str) -> bool:
    ile = db.execute(
        select(func.count(MonitorUslugi.id)).where(MonitorUslugi.tenant_id == tenant_id)
    ).scalar_one()
    return ile >= get_settings().monitoring_max_targets


# --- polityka wydawana agentowi ---------------------------------------------

def polityka_dla_agenta(db: Session, asset: Asset) -> dict:
    """Cele przypisane tej maszynie, w postaci, która rozumie agent.

    Agent nie dostaje niczego poza tym, co ma sprawdzać - ani nazw celów
    innych maszyn, ani niczego o pozostałych firmach. Zakres wynika z
    wykonawca_id, a nie z tego, o co agent poprosi.
    """
    teraz = utcnow()
    cele = db.execute(
        select(MonitorUslugi).where(
            MonitorUslugi.wykonawca_id == asset.id,
            MonitorUslugi.tenant_id == asset.tenant_id,
            MonitorUslugi.aktywny.is_(True),
        ).order_by(MonitorUslugi.nazwa)
    ).scalars().all()
    return {
        "enabled": bool(cele),
        "interwal_raportu": get_settings().monitoring_report_seconds,
        "cele": [
            {
                "id": cel.id,
                # Nazwa jedzie po to, żeby "cmdb-agent status" na maszynie
                # pokazał, CO jest sprawdzane, a nie sam adres z portem. To
                # nadal wyłącznie cele tej maszyny - zakres wyznacza
                # wykonawca_id, nie to, o co agent poprosi.
                "nazwa": cel.nazwa,
                "host": cel.host,
                "port": cel.port,
                "protokol": cel.protokol,
                "sciezka": cel.sciezka or "/",
                "oczekiwany_kod": cel.oczekiwany_kod or 0,
                "nazwa_tls": cel.nazwa_tls or "",
                "weryfikuj_lancuch": bool(cel.weryfikuj_lancuch),
                "interwal_sekund": cel.interwal_sekund,
                "interwal_certyfikatu": cel.interwal_certyfikatu,
                "limit_sekund": cel.limit_sekund,
                "liczba_prob": cel.liczba_prob,
                # Odcisk, który serwer już zna. Agent przyśle cały certyfikat
                # tylko wtedy, gdy zobaczy inny - to jest cała redukcja ruchu
                # przy certyfikatach.
                "znany_odcisk": cel.cert_odcisk or "",
                # Sprawdzenie poza kolejnością, złożone z panelu. Gasi się
                # samo, gdy przyjdzie wynik nowszy niż żądanie.
                "wymus": bool(
                    cel.wymuszone_o is not None
                    and (cel.ostatnie_sprawdzenie is None
                         or as_utc(cel.ostatnie_sprawdzenie) < as_utc(cel.wymuszone_o))
                ),
            }
            for cel in cele
        ],
        "wydano": teraz.isoformat(),
    }


# --- walidacja ustawień celu ------------------------------------------------

def sprawdz_ustawienia(dane: dict) -> dict:
    """Sprawdza i normalizuje ustawienia celu. Rzuca ValueError z opisem.

    Wspólne dla dodawania i edycji, bo formularz jest ten sam - a ustawienie,
    którego nie da się wpisać przy zakładaniu, nie może wchodzić tylnymi
    drzwiami przy poprawianiu.
    """
    nazwa = (dane.get("nazwa") or "").strip()
    if not nazwa:
        raise ValueError("podaj nazwę celu")

    host = (dane.get("host") or "").strip().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or len(host) > 255 or any(z in host for z in " \t/\\?#@"):
        raise ValueError("podaj adres IP albo nazwę hosta - bez schematu i ścieżki")

    protokol = (dane.get("protokol") or "").strip().lower()
    if protokol not in PROTOKOLY_MONITORA:
        raise ValueError("nieznany sposób sprawdzenia")

    try:
        port = int(dane.get("port") or 0)
    except (TypeError, ValueError):
        raise ValueError("port musi być liczbą") from None
    if not 1 <= port <= 65535:
        raise ValueError("port musi mieścić się w zakresie 1-65535")

    sciezka = (dane.get("sciezka") or "/").strip() or "/"
    if protokol in PROTOKOLY_Z_HTTP:
        if not sciezka.startswith("/"):
            raise ValueError("ścieżka musi zaczynać się od /")
        # Znak nowej linii w ścieżce pozwoliłby dopisać własne nagłówki do
        # żądania - to nie jest teoretyczne, tylko klasyczne wstrzyknięcie.
        if any(znak in sciezka for znak in "\r\n \t") or len(sciezka) > 500:
            raise ValueError("ścieżka nie może zawierać spacji ani znaków nowej linii")

    try:
        kod = int(dane.get("oczekiwany_kod") or 0)
    except (TypeError, ValueError):
        raise ValueError("oczekiwany kod musi być liczbą") from None
    if kod and not 100 <= kod <= 599:
        raise ValueError("oczekiwany kod HTTP musi mieścić się w zakresie 100-599")

    def zakres(klucz: str, etykieta: str, minimum: int, maksimum: int, domyslna: int) -> int:
        try:
            wartosc = int(dane.get(klucz) or domyslna)
        except (TypeError, ValueError):
            raise ValueError(f"{etykieta}: podaj liczbę") from None
        if not minimum <= wartosc <= maksimum:
            raise ValueError(f"{etykieta}: dozwolony zakres to {minimum}-{maksimum}")
        return wartosc

    interwal = zakres("interwal_sekund", "odstęp sprawdzeń", MIN_INTERWAL, MAKS_INTERWAL, 60)
    interwal_cert = zakres("interwal_certyfikatu", "odstęp sprawdzania certyfikatu",
                           MIN_INTERWAL_CERT, MAKS_INTERWAL_CERT, 86400)
    limit = zakres("limit_sekund", "limit czasu", MIN_LIMIT, MAKS_LIMIT, 10)
    proby = zakres("liczba_prob", "liczba prób", MIN_PROB, MAKS_PROB, 2)
    ostrzezenie = zakres("prog_ostrzezenia_dni", "próg ostrzeżenia", 1, MAKS_PROG_DNI, 30)
    alarm = zakres("prog_alarmu_dni", "próg alarmu", 0, MAKS_PROG_DNI, 7)
    if alarm >= ostrzezenie:
        raise ValueError("próg alarmu musi być mniejszy niż próg ostrzeżenia")
    if limit >= interwal:
        raise ValueError("limit czasu musi być krótszy niż odstęp między sprawdzeniami")

    nazwa_tls = (dane.get("nazwa_tls") or "").strip().rstrip(".") or None
    if nazwa_tls and (len(nazwa_tls) > 255 or any(z in nazwa_tls for z in " \t/\\?#@")):
        raise ValueError("nazwa w certyfikacie musi być samą nazwą hosta")

    powiadamiaj = bool(dane.get("powiadamiaj"))
    adresaci = (dane.get("adresaci") or "").strip() or None
    ustawienia = {
        "nazwa": nazwa[:200],
        "host": host,
        "port": port,
        "protokol": protokol,
        "sciezka": sciezka if protokol in PROTOKOLY_Z_HTTP else "/",
        "oczekiwany_kod": kod,
        "nazwa_tls": nazwa_tls if protokol in PROTOKOLY_Z_TLS else None,
        "weryfikuj_lancuch": bool(dane.get("weryfikuj_lancuch")),
        "interwal_sekund": interwal,
        "interwal_certyfikatu": interwal_cert,
        "limit_sekund": limit,
        "liczba_prob": proby,
        "prog_ostrzezenia_dni": ostrzezenie,
        "prog_alarmu_dni": alarm,
        "powiadamiaj": powiadamiaj,
        "adresaci": adresaci,
        "aktywny": bool(dane.get("aktywny")),
    }
    if powiadamiaj:
        surowe = (adresaci or "").replace(";", ",").replace("\n", ",")
        if not [a for a in surowe.split(",") if a.strip() and "@" in a]:
            raise ValueError("powiadomienia wymagają co najmniej jednego adresu e-mail")
    # Adres sprawdzamy dopiero na końcu: komunikat o zabronionym adresie ma
    # sens tylko wtedy, gdy reszta formularza jest już poprawna.
    if not _adres_wpisany_recznie_dozwolony(host):
        raise ValueError(
            "ten adres jest zabroniony: monitorowanie nie chodzi pod adresy pętli "
            "zwrotnej, link-local ani rozgłoszeniowe"
        )
    return ustawienia


def _adres_wpisany_recznie_dozwolony(host: str) -> bool:
    """Odrzuca adres zabroniony już przy zapisie, gdy podano go liczbowo.

    Nazwy nie rozwiązujemy w formularzu: odpowiedź DNS zmienia się w czasie,
    a rozwiązuje ją i tak agent - z własnej sieci, w której ta sama nazwa
    może wskazywać gdzie indziej niż z serwera.
    """
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True
    return powod_odmowy(host) is None
