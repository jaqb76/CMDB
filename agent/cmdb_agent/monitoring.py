"""Monitorowanie ciągłości usług i certyfikatów - strona agenta.

**To agent sonduje, nie serwer.** Usługa żyje w sieci klienta, za NAT-em
i firewallem; serwer CMDB tej sieci zwykle nie widzi, a gdyby widział sieci
wszystkich firm naraz, byłby jednym miejscem, z którego da się zajrzeć do
każdej z nich. Agent już tam stoi - i mierzy dokładnie to, co zobaczy
użytkownik usługi.

Moduł jest samodzielny: chodzi na samej bibliotece standardowej, nie zagląda
do kolektorów ani do raportu inwentaryzacji i rozmawia ze światem przez dwie
rzeczy podane mu z zewnątrz - klienta HTTP i politykę. Dzięki temu da się go
w przyszłości dostarczyć jako osobny moduł rozszerzeń.

Dwa rytmy, które trzeba trzymać osobno:

* **sonda** idzie we własnym odstępie każdego celu - "czy odpowiada" ma sens
  co minutę, "do kiedy ważny certyfikat" raz na dobę;
* **raport** idzie co kwadrans i nie zawiera sond, tylko ich podsumowanie
  ("15 sond, 15 udanych") oraz to, czego brakowało ("12:34:34 - 12:40:22").
  Doba monitorowania co minutę to 96 wierszy zamiast 1440.

Wyjątkiem od kwadransa są **zdarzenia**: początek i koniec potwierdzonej
awarii idą natychmiast, osobnym małym zadaniem. Redukcja ruchu dotyczy
potwierdzeń, że wszystko działa - alarm, który czeka kwadrans, przestaje być
alarmem.

Certyfikatu agent nie rozbiera: w bibliotece standardowej nie ma parsera
X.509. Liczy jego odcisk SHA-256 i wysyła CAŁY certyfikat wyłącznie wtedy,
gdy odcisk różni się od znanego serwerowi. Rozbiera go serwer.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import secrets
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

log = logging.getLogger(__name__)

# Ile znaków odpowiedzi HTTP wolno wczytać. Interesuje nas wyłącznie linia
# statusu - reszta strony nie jest nam do niczego potrzebna i nie ma powodu
# wciągać jej do pamięci maszyny klienta.
LIMIT_ODPOWIEDZI = 4096

# Granice, których nie przyjmiemy nawet z podpisanej polityki. Serwer sprawdza
# je u siebie, ale agent nie może na tym polegać: to on wykonuje połączenia
# i to jego maszynę obciąży odstęp ustawiony na sekundę.
MIN_INTERWAL = 60
MAKS_INTERWAL = 86400
MIN_INTERWAL_CERT = 3600
MAKS_INTERWAL_CERT = 604800
MIN_LIMIT = 1
MAKS_LIMIT = 60
MAKS_CELOW = 500

PROTOKOLY = ("tcp", "tls", "http", "https")
PROTOKOLY_Z_TLS = ("tls", "https")
PROTOKOLY_Z_HTTP = ("http", "https")

# Co ile agent sięga po politykę. Krócej niż odstęp raportu, żeby cel dodany
# w panelu zaczął być sprawdzany w rozsądnym czasie, a cel odebrany przestał.
ODSTEP_POLITYKI = 300

# Pierwszy raport po starcie idzie szybko, a nie po pełnym kwadransie.
# Przez te 15 minut działający monitor był w panelu nie do odróżnienia od
# martwego: zero sond, stan "nieznany" i nic, co pozwoliłoby stwierdzić, że
# maszyna w ogóle zaczęła pracować. Kosztuje to jeden mały raport na restart.
PIERWSZY_RAPORT = 60


class BladCelu(RuntimeError):
    """Celu nie da się sprawdzić - zły adres albo adres zabroniony."""


def _teraz() -> datetime:
    return datetime.now(timezone.utc)


def _iso(chwila: datetime) -> str:
    return chwila.isoformat()


# --- adresy -----------------------------------------------------------------

def powod_odmowy(adres: str) -> str | None:
    """Dlaczego agent nie pójdzie pod ten adres. None znaczy "wolno".

    Cel wpisuje człowiek w panelu, a połączenie nawiązuje agent na maszynie
    klienta. Adres 169.254.169.254 znaczy w chmurze "usługa metadanych
    instancji" i agent bywa maszyna wirtualna u dostawcy - to jedyny adres,
    pod którym cel monitorowania mógłby wyciągnąć coś, czego nie powinien.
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
    if ip.is_reserved:
        return "adres zarezerwowany"
    return None


def rozwiaz(host: str, port: int) -> tuple[int, tuple]:
    """Zwraca (rodzina, sockaddr) pierwszego dozwolonego adresu pod nazwą.

    Łączymy się potem z TYM adresem, a nie ponownie z nazwą: inaczej między
    sprawdzeniem a połączeniem odpowiedź DNS mogłaby się zmienić i agent
    poszedłby pod adres, którego nikt nie sprawdził.
    """
    try:
        wyniki = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BladCelu(f"nie mogę rozwiązać nazwy: {exc.strerror or exc}") from exc
    if not wyniki:
        raise BladCelu("nazwa nie wskazuje na żaden adres")

    odmowy = []
    for rodzina, _typ, _proto, _kanon, sockaddr in wyniki:
        powod = powod_odmowy(sockaddr[0])
        if powod is None:
            return rodzina, sockaddr
        odmowy.append(f"{sockaddr[0]} - {powod}")
    raise BladCelu("adres jest zabroniony: " + "; ".join(dict.fromkeys(odmowy)))


# --- sonda ------------------------------------------------------------------

@dataclass
class Wynik:
    """Wynik jednej sondy. Nie dotyka ani dysku, ani sieci CMDB."""

    dostepna: bool
    czas_ms: int = 0
    kod: int | None = None
    blad: str | None = None
    adres: str | None = None
    # Czy uścisk dłoni TLS doszedł do skutku. Nie wynika z samego certyfikatu:
    # uścisk może się udać, a certyfikat okazać się nie do odczytania.
    tls_zestawione: bool = False
    odcisk: str | None = None
    pem: str | None = None
    cert_zaufany: bool | None = None
    cert_blad: str | None = None


def _kontekst(weryfikuj: bool) -> ssl.SSLContext:
    kontekst = ssl.create_default_context()
    if not weryfikuj:
        # Certyfikat zdejmujemy z bajtów, więc brak weryfikacji nie oznacza
        # tu zaufania - oznacza tylko tyle, że uścisk dłoni ma się udać także
        # z certyfikatem własnego urzędu firmy, którego agent nie zna.
        kontekst.check_hostname = False
        kontekst.verify_mode = ssl.CERT_NONE
    return kontekst


def _linia_statusu(gniazdo, cel: dict) -> int:
    """Wysyła żądanie HTTP i zwraca kod odpowiedzi.

    Piszemy to ręcznie zamiast użyć klienta HTTP z biblioteki standardowej:
    klient poszedłby za przekierowaniem, a przekierowanie prowadzi pod adres,
    którego nikt nie sprawdził. Treści odpowiedzi nie czytamy - pytanie brzmi
    "czy aplikacja odpowiada", a nie "co odpowiada".
    """
    naglowek = cel.get("nazwa_tls") or cel["host"]
    if ":" in naglowek and not naglowek.startswith("["):
        naglowek = f"[{naglowek}]"
    domyslny = 443 if cel["protokol"] == "https" else 80
    if cel["port"] != domyslny:
        naglowek = f"{naglowek}:{cel['port']}"

    zadanie = (
        f"GET {cel['sciezka']} HTTP/1.1\r\n"
        f"Host: {naglowek}\r\n"
        "User-Agent: CMDB-agent/monitor\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    )
    gniazdo.sendall(zadanie.encode("ascii"))

    bufor = b""
    while b"\r\n" not in bufor and len(bufor) < LIMIT_ODPOWIEDZI:
        kawalek = gniazdo.recv(LIMIT_ODPOWIEDZI - len(bufor))
        if not kawalek:
            break
        bufor += kawalek
    linia = bufor.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    czesci = linia.split(" ", 2)
    if len(czesci) < 2 or not czesci[0].upper().startswith("HTTP/") or not czesci[1].isdigit():
        raise BladCelu(f"odpowiedź nie wygląda na HTTP: {linia[:120] or '(pusta)'}")
    return int(czesci[1])


def _po_tls(gniazdo, cel: dict, wynik: Wynik, rodzina: int, sockaddr: tuple, zdejmij_cert: bool):
    """Zestawia TLS i zapisuje w wyniku certyfikat oraz ocenę łańcucha."""
    serwer = cel.get("nazwa_tls") or cel["host"]
    weryfikuj = bool(cel.get("weryfikuj_lancuch"))
    try:
        tunel = _kontekst(weryfikuj).wrap_socket(gniazdo, server_hostname=serwer)
        wynik.cert_zaufany = True if weryfikuj else None
    except ssl.SSLCertVerificationError as exc:
        # Niezaufany łańcuch nie kończy sondy: certyfikat nadal chcemy
        # zobaczyć, bo to on odpowiada na pytanie "do kiedy ważny". Powtórka
        # bez weryfikacji jest jedynym sposobem, żeby go zdjąć - i kosztuje
        # drugie połączenie tylko wtedy, gdy naprawdę coś jest nie tak.
        wynik.cert_zaufany = False
        wynik.cert_blad = str(getattr(exc, "verify_message", None) or exc)[:500]
        gniazdo.close()
        # Ten sam adres co za pierwszym razem, a nie ponowne rozwiązanie nazwy:
        # opisujemy certyfikat serwera, który właśnie odmówił.
        gniazdo = socket.socket(rodzina, socket.SOCK_STREAM)
        gniazdo.settimeout(cel["limit_sekund"])
        gniazdo.connect(sockaddr)
        tunel = _kontekst(False).wrap_socket(gniazdo, server_hostname=serwer)

    wynik.tls_zestawione = True
    der = tunel.getpeercert(binary_form=True)
    if not der:
        wynik.cert_blad = wynik.cert_blad or "serwer nie przedstawił certyfikatu"
        return tunel
    # Odcisk liczymy zawsze - to po nim poznajemy, czy jest sens cokolwiek
    # wysyłać. Sam certyfikat dokładamy wyłącznie przy zmianie.
    wynik.odcisk = hashlib.sha256(der).hexdigest()
    if zdejmij_cert:
        wynik.pem = ssl.DER_cert_to_PEM_cert(der)
    return tunel


def sonduj(cel: dict, zdejmij_cert: bool = False) -> Wynik:
    """Jedno sprawdzenie celu. Bez dysku, bez stanu, bez połączenia z CMDB."""
    wynik = Wynik(dostepna=False)
    start = time.monotonic()
    gniazdo = None
    try:
        rodzina, sockaddr = rozwiaz(cel["host"], cel["port"])
        wynik.adres = sockaddr[0]
        gniazdo = socket.socket(rodzina, socket.SOCK_STREAM)
        gniazdo.settimeout(cel["limit_sekund"])
        gniazdo.connect(sockaddr)
        if cel["protokol"] in PROTOKOLY_Z_TLS:
            gniazdo = _po_tls(gniazdo, cel, wynik, rodzina, sockaddr, zdejmij_cert)
        if cel["protokol"] in PROTOKOLY_Z_HTTP:
            wynik.kod = _linia_statusu(gniazdo, cel)
            oczekiwany = cel.get("oczekiwany_kod") or 0
            if oczekiwany and wynik.kod != oczekiwany:
                raise BladCelu(f"kod odpowiedzi {wynik.kod}, oczekiwano {oczekiwany}")
            if not oczekiwany and wynik.kod >= 400:
                raise BladCelu(f"kod odpowiedzi {wynik.kod}")
        wynik.dostepna = True
    except BladCelu as exc:
        wynik.blad = str(exc)[:500]
    except ssl.SSLError as exc:
        wynik.blad = f"błąd TLS: {exc.reason or exc}"[:500]
    except socket.timeout:
        wynik.blad = f"brak odpowiedzi w {cel['limit_sekund']} s"
    except OSError as exc:
        # Komunikat systemu ("Connection refused") mówi więcej niż nazwa klasy.
        wynik.blad = f"{exc.strerror or exc}"[:500]
    except Exception as exc:  # żaden cel nie może wywrócić całej pętli
        log.exception("sonda celu %s zakończyła się błędem", cel.get("id"))
        wynik.blad = f"{type(exc).__name__}: {exc}"[:500]
    finally:
        if gniazdo is not None:
            try:
                gniazdo.close()
            except OSError:
                pass
    wynik.czas_ms = int((time.monotonic() - start) * 1000)
    return wynik


# --- stan celu między sondami -----------------------------------------------

@dataclass
class StanCelu:
    """Co agent pamięta o jednym celu między sondami.

    Tu powstaje redukcja ruchu: zamiast listy sond trzymamy liczniki i jedna
    otwartą przerwę. Wysyłka zabiera to, co się uzbierało, i zeruje liczniki.
    """

    id: str
    # Kiedy następna sonda i kiedy następne zdjęcie certyfikatu. Osobno, bo
    # to dwa różne pytania o dwóch różnych rytmach.
    nastepna_sonda: float = 0.0
    nastepny_certyfikat: float = 0.0

    okno_od: datetime = field(default_factory=_teraz)
    sond: int = 0
    udanych: int = 0
    kolejne_bledy: int = 0

    # Przerwy zamknięte w tym okresie i ta, która trwa nadal.
    zamkniete: list = field(default_factory=list)
    otwarta: dict | None = None

    ostatnia_sonda: dict | None = None
    tls: dict | None = None
    znany_odcisk: str = ""

    def zapisz(self, wynik: Wynik, liczba_prob: int, teraz: datetime) -> str | None:
        """Wciąga wynik sondy. Zwraca "awaria"/"powrot" przy zmianie, inaczej None.

        Zwrócona zmiana jest powodem, dla którego raport pójdzie natychmiast
        zamiast czekać na koniec okresu.
        """
        self.sond += 1
        self.ostatnia_sonda = {
            "kiedy": _iso(teraz),
            "dostepna": wynik.dostepna,
            "czas_ms": wynik.czas_ms,
            "kod": wynik.kod,
            "adres": wynik.adres,
            "blad": wynik.blad,
            "potwierdzona_awaria": False,
        }
        if wynik.tls_zestawione and wynik.odcisk:
            self.tls = {"odcisk": wynik.odcisk, "zaufany": wynik.cert_zaufany,
                        "blad": wynik.cert_blad}
            # Cały certyfikat tylko przy zmianie - certyfikat ważny rok nie ma
            # po co jechać przez sieć co dobę.
            if wynik.pem and wynik.odcisk != self.znany_odcisk:
                self.tls["pem"] = wynik.pem

        if wynik.dostepna:
            self.udanych += 1
            self.kolejne_bledy = 0
            if self.otwarta is not None:
                # Koniec przerwy to chwila OSTATNIEJ nieudanej sondy, a nie ta
                # udana: między nimi usługi nie było, a po niej już była.
                self.otwarta["do"] = self.otwarta.get("ostatni_blad_o") or _iso(teraz)
                self.otwarta.pop("ostatni_blad_o", None)
                self.zamkniete.append(self.otwarta)
                self.otwarta = None
                return "powrot"
            return None

        self.kolejne_bledy += 1
        potwierdzona = self.kolejne_bledy >= liczba_prob
        self.ostatnia_sonda["potwierdzona_awaria"] = potwierdzona
        if self.otwarta is None:
            # Przerwa zaczyna się przy PIERWSZYM błędzie, nie przy
            # potwierdzeniu - inaczej z sensu przerwy zniknęłaby ta jej część,
            # w której usługa już nie działała, a agent jeszcze nie miał pewności.
            self.otwarta = {"od": _iso(teraz), "blad": wynik.blad, "sond": 0}
        self.otwarta["sond"] += 1
        self.otwarta["blad"] = wynik.blad
        self.otwarta["ostatni_blad_o"] = _iso(teraz)
        # Zdarzeniem jest dopiero potwierdzenie: jedna zgubiona odpowiedź
        # zdarza się w każdej sieci, a powiadomienie o niej uczy ludzi
        # ignorowania powiadomień.
        return "awaria" if self.kolejne_bledy == liczba_prob else None

    def do_wyslania(self, teraz: datetime) -> dict | None:
        """Składa wpis raportu i zeruje liczniki. None, gdy nie ma o czym mówić."""
        if not self.sond and not self.zamkniete and self.otwarta is None:
            return None
        przerwy = list(self.zamkniete)
        if self.otwarta is not None:
            otwarta = {k: v for k, v in self.otwarta.items() if k != "ostatni_blad_o"}
            otwarta["do"] = None
            przerwy.append(otwarta)
        wpis = {
            "id": self.id,
            "okno": {"od": _iso(self.okno_od), "do": _iso(teraz),
                     "sond": self.sond, "udanych": self.udanych},
            "przerwy": przerwy,
            "ostatnia_sonda": self.ostatnia_sonda,
            "tls": self.tls,
        }
        self.okno_od = teraz
        self.sond = self.udanych = 0
        self.zamkniete = []
        self.tls = None
        return wpis

    def potwierdz_wyslanie(self, wpis: dict) -> None:
        """Zapamiętuje odcisk, który serwer już zna - po udanej wysyłce."""
        tls = wpis.get("tls")
        if tls and tls.get("pem"):
            self.znany_odcisk = tls["odcisk"]


# --- polityka ---------------------------------------------------------------

def sprawdz_cel(surowy: dict) -> dict:
    """Sprawdza jeden cel z polityki. Rzuca ValueError.

    Polityka przychodzi z serwera po uwierzytelnionym HTTPS, ale i tak ją
    sprawdzamy: to agent wykonuje połączenia i to jego maszynę obciąży
    odstęp ustawiony na sekundę albo tysiąc celów naraz.
    """
    cel = {
        "id": str(surowy["id"])[:36],
        # Nazwa służy wyłącznie do pokazania na maszynie, co jest sprawdzane.
        # Starszy serwer jej nie przysyła i to nie jest błąd - wtedy w statusie
        # zostaje sam adres.
        "nazwa": str(surowy.get("nazwa") or "").strip()[:200],
        "host": str(surowy["host"]).strip()[:255],
        "port": int(surowy["port"]),
        "protokol": str(surowy["protokol"]),
        "sciezka": str(surowy.get("sciezka") or "/")[:500],
        "oczekiwany_kod": int(surowy.get("oczekiwany_kod") or 0),
        "nazwa_tls": str(surowy.get("nazwa_tls") or "")[:255],
        "weryfikuj_lancuch": bool(surowy.get("weryfikuj_lancuch")),
        "interwal_sekund": int(surowy["interwal_sekund"]),
        "interwal_certyfikatu": int(surowy.get("interwal_certyfikatu") or 86400),
        "limit_sekund": int(surowy["limit_sekund"]),
        "liczba_prob": max(1, min(10, int(surowy.get("liczba_prob") or 2))),
        "znany_odcisk": str(surowy.get("znany_odcisk") or "")[:95],
        "wymus": bool(surowy.get("wymus")),
    }
    if not cel["id"] or not cel["host"]:
        raise ValueError("cel bez identyfikatora albo adresu")
    if cel["protokol"] not in PROTOKOLY:
        raise ValueError(f"nieznany protokół: {cel['protokol']}")
    if not 1 <= cel["port"] <= 65535:
        raise ValueError("port poza zakresem")
    if not MIN_INTERWAL <= cel["interwal_sekund"] <= MAKS_INTERWAL:
        raise ValueError("odstęp sond poza dozwolonym zakresem")
    if not MIN_INTERWAL_CERT <= cel["interwal_certyfikatu"] <= MAKS_INTERWAL_CERT:
        raise ValueError("odstęp sprawdzania certyfikatu poza dozwolonym zakresem")
    if not MIN_LIMIT <= cel["limit_sekund"] <= MAKS_LIMIT:
        raise ValueError("limit czasu poza dozwolonym zakresem")
    if cel["limit_sekund"] >= cel["interwal_sekund"]:
        raise ValueError("limit czasu nie może być dłuższy niż odstęp sond")
    if not cel["sciezka"].startswith("/") or any(z in cel["sciezka"] for z in "\r\n \t"):
        raise ValueError("niepoprawna ścieżka HTTP")
    return cel


def pobierz_polityke(client, state) -> dict:
    """Świeża, związana z jednorazową wartością polityka monitorowania.

    Ta sama zasada co przy skanowaniu sieci: zapisany stan NIGDY nie jest
    upoważnieniem. Bez tego odebranie celu w panelu nie odbierałoby go
    naprawdę - agent chodziłby dalej po ostatniej znanej liście.
    """
    if client is None or not state.is_enrolled:
        raise ValueError("brak uwierzytelnionego połączenia z CMDB")
    nonce = secrets.token_hex(16)
    payload = client.get("/api/v1/agent/monitoring-policy?nonce=" + nonce, state.agent_token)
    if (not isinstance(payload, dict) or payload.get("protocol") != 1 or
            payload.get("nonce") != nonce or payload.get("asset_id") != state.asset_id or
            payload.get("machine_id") != state.machine_id):
        raise ValueError("niezgodna odpowiedź polityki monitorowania")
    wygasa = datetime.fromisoformat(payload["expires_at"].replace("Z", "+00:00"))
    if wygasa.tzinfo is None or not 0 < (wygasa - _teraz()).total_seconds() <= 65:
        raise ValueError("wygasła lub niepoprawna ważność polityki monitorowania")

    polityka = payload["policy"]
    if not isinstance(polityka, dict) or not isinstance(polityka.get("cele"), list):
        raise ValueError("niepoprawny format polityki monitorowania")
    if len(polityka["cele"]) > MAKS_CELOW:
        raise ValueError("polityka zawiera zbyt wiele celów")

    cele = []
    for surowy in polityka["cele"]:
        try:
            cele.append(sprawdz_cel(surowy))
        except (ValueError, KeyError, TypeError) as exc:
            # Jeden błędny cel nie może wyłączyć monitorowania pozostałych.
            log.warning("pomijam cel z polityki: %s", exc)
    odstep = int(polityka.get("interwal_raportu") or 900)
    return {
        "enabled": bool(polityka.get("enabled")) and bool(cele),
        "interwal_raportu": max(60, min(3600, odstep)),
        "cele": cele,
    }


# --- pętla ------------------------------------------------------------------

class Monitor:
    """Ciągle monitorowanie celów przypisanych tej maszynie.

    Jedna instancja na proces. Nie współdzieli niczego z inwentaryzacją:
    ta chodzi raz na kilka godzin i kończy się, a ta pętla musi żyć między
    jej przebiegami, bo inaczej nie ma mowy o sondzie co minutę.
    """

    def __init__(self, client, state, sciezka_stanu=None, sciezka_statusu=None):
        self.client = client
        self.state = state
        self.sciezka_stanu = sciezka_stanu
        # Plik czytany przez "cmdb-agent status" i ikonę w zasobniku. Osobny od
        # status.json, bo monitorowanie to inny proces niż inwentaryzacja -
        # obie strony zapisują cały dokument i pisanie do jednego pliku
        # kończyłoby się kasowaniem swoich wpisów nawzajem.
        self.sciezka_statusu = sciezka_statusu
        self.cele: dict[str, dict] = {}
        self.stany: dict[str, StanCelu] = {}
        self.interwal_raportu = 900
        self.nastepna_polityka = 0.0
        self.nastepny_raport = 0.0
        self.ostatni_blad = ""
        self.polityka_pobrana_o = ""
        self.ostatnia_sonda_o = ""
        self.ostatni_raport_o = ""
        self.ostatni_raport_powod = ""
        # Cele, których wynik ma wrócić do panelu NATYCHMIAST po sondzie.
        # Zlecenie "sprawdź teraz" obiecuje odpowiedź, a nie miejsce w kolejce.
        self.pilne: set[str] = set()
        self.przyjeto = self.pominieto = 0
        self.zatrzymaj = threading.Event()
        # Odczyt Nutanix Prism Central, VMware vCenter, OpenStack, Proxmox i Ceph jedzie
        # na tej samej pętli: ta usługa żyje cały czas, więc zlecony z panelu
        # test wraca w kilka minut, a nie przy następnej inwentaryzacji.
        from .ceph import CzytnikCeph
        from .netapp import CzytnikNetapp
        from .nutanix import CzytnikNutanix
        from .ome import CzytnikOme
        from .openstack import CzytnikOpenstack
        from .proxmox import CzytnikProxmox
        from .vmware import CzytnikVmware
        self.nutanix = CzytnikNutanix(client, state)
        self.vmware = CzytnikVmware(client, state)
        self.openstack = CzytnikOpenstack(client, state)
        self.proxmox = CzytnikProxmox(client, state)
        self.ceph = CzytnikCeph(client, state)
        self.ome = CzytnikOme(client, state)
        self.netapp = CzytnikNetapp(client, state)
        self._wczytaj_stan()

    # --- trwałość między uruchomieniami ---

    def _wczytaj_stan(self) -> None:
        """Wczytuje otwarte przerwy i znane odciski z poprzedniego uruchomienia.

        Bez tego restart maszyny gubiłby trwającą awarię (przerwa zaczęłaby
        się od nowa) i wysyłałby ponownie wszystkie certyfikaty.
        """
        if self.sciezka_stanu is None:
            return
        try:
            zapis = json.loads(self.sciezka_stanu.read_text(encoding="utf-8-sig"))
        except (FileNotFoundError, ValueError, OSError):
            return
        for wpis in zapis.get("cele") or []:
            try:
                stan = StanCelu(id=str(wpis["id"]))
                stan.znany_odcisk = str(wpis.get("znany_odcisk") or "")
                stan.otwarta = wpis.get("otwarta")
                stan.kolejne_bledy = int(wpis.get("kolejne_bledy") or 0)
                self.stany[stan.id] = stan
            except (KeyError, TypeError, ValueError):
                continue

    def _zapisz_stan(self) -> None:
        if self.sciezka_stanu is None:
            return
        zapis = {"cele": [
            {"id": stan.id, "znany_odcisk": stan.znany_odcisk,
             "otwarta": stan.otwarta, "kolejne_bledy": stan.kolejne_bledy}
            for stan in self.stany.values()
        ]}
        try:
            self.sciezka_stanu.parent.mkdir(parents=True, exist_ok=True)
            tymczasowy = self.sciezka_stanu.with_suffix(".tmp")
            tymczasowy.write_text(json.dumps(zapis, ensure_ascii=False), encoding="utf-8")
            tymczasowy.replace(self.sciezka_stanu)
        except OSError as exc:
            log.debug("nie mogę zapisać stanu monitorowania: %s", exc)

    # --- polityka ---

    def odswiez_polityke(self) -> bool:
        try:
            polityka = pobierz_polityke(self.client, self.state)
        except Exception as exc:
            # Nieudane pobranie nie wyłącza monitorowania i NIE przedłuża
            # ważności poprzedniej polityki - po prostu sondujemy dalej to,
            # co już mamy, i próbujemy ponownie za chwile.
            self.ostatni_blad = str(exc)[:500]
            log.warning("polityka monitorowania niedostępna: %s", exc)
            return False

        self.ostatni_blad = ""
        self.polityka_pobrana_o = _iso(_teraz())
        self.interwal_raportu = polityka["interwal_raportu"]
        nowe = {cel["id"]: cel for cel in polityka["cele"]} if polityka["enabled"] else {}

        # Cel odebrany w panelu przestaje być sondowany od razu - razem ze
        # swoim stanem, żeby jego ponowne dodanie zaczynało od czystej karty.
        for zniknięty in set(self.stany) - set(nowe):
            self.stany.pop(zniknięty, None)

        teraz = time.monotonic()
        for identyfikator, cel in nowe.items():
            stan = self.stany.get(identyfikator)
            if stan is None:
                stan = StanCelu(id=identyfikator)
                self.stany[identyfikator] = stan
            # Odcisk znany SERWEROWI, nie agentowi: gdy serwer stracił zapis,
            # agent musi przysłać certyfikat ponownie, choć sam go zna.
            stan.znany_odcisk = cel["znany_odcisk"]
            poprzedni = self.cele.get(identyfikator)
            if cel["wymus"] or poprzedni is None or _rytm_zmieniony(poprzedni, cel):
                stan.nastepna_sonda = teraz
                if cel["protokol"] in PROTOKOLY_Z_TLS:
                    stan.nastepny_certyfikat = teraz
            if cel["wymus"]:
                # Sonda poza kolejnością to za mało: bez tego udany wynik
                # leżałby do końca kwadransa, a panel obiecuje go "przy
                # najbliższym cyklu". Awarie i tak jadą od razu jako zdarzenie,
                # więc bez tego wpisu natychmiastowe było TYLKO źle.
                self.pilne.add(identyfikator)
        self.cele = nowe
        return True

    # --- sondowanie ---

    def sonduj_zalegle(self) -> list[str]:
        """Sonduje cele, których termin minął. Zwraca powody natychmiastowej wysyłki."""
        teraz = time.monotonic()
        chwila = _teraz()
        zdarzenia = []
        for identyfikator, cel in self.cele.items():
            stan = self.stany.get(identyfikator)
            if stan is None or teraz < stan.nastepna_sonda:
                continue
            zdejmij = (cel["protokol"] in PROTOKOLY_Z_TLS
                       and teraz >= stan.nastepny_certyfikat)
            wynik = sonduj(cel, zdejmij_cert=zdejmij)
            zmiana = stan.zapisz(wynik, cel["liczba_prob"], chwila)
            stan.nastepna_sonda = teraz + cel["interwal_sekund"]
            if zdejmij:
                stan.nastepny_certyfikat = teraz + cel["interwal_certyfikatu"]
            self.ostatnia_sonda_o = _iso(chwila)
            if identyfikator in self.pilne:
                self.pilne.discard(identyfikator)
                zdarzenia.append(f"{identyfikator}:na zadanie")
            elif zmiana:
                zdarzenia.append(f"{identyfikator}:{zmiana}")
        return zdarzenia

    # --- raportowanie ---

    def wyslij(self, powod: str = "okresowy") -> bool:
        """Wysyła podsumowanie i przerwy. Zwraca True, gdy serwer przyjął."""
        teraz = _teraz()
        wpisy = []
        for identyfikator in self.cele:
            stan = self.stany.get(identyfikator)
            if stan is None:
                continue
            wpis = stan.do_wyslania(teraz)
            if wpis is not None:
                wpisy.append((stan, wpis))
        if not wpisy:
            return True

        raport = {"protocol": 1, "wyslano": _iso(teraz), "powod": powod,
                  "cele": [wpis for _, wpis in wpisy]}
        try:
            odpowiedz = self.client.post("/api/v1/agent/monitoring",
                                         self.state.agent_token, raport)
        except Exception as exc:
            # Wysyłka się nie udała - liczniki już wyzerowaliśmy, więc ten
            # okres przepadł. Świadomie: alternatywa jest kolejka rosnąca bez
            # ograniczeń na maszynie klienta, która przy dłuższej awarii
            # łączy zjadłaby dysk. Przerwa OTWARTA nie przepada, bo żyje
            # w stanie celu i pójdzie z następnym raportem.
            self.ostatni_blad = str(exc)[:500]
            log.warning("raport monitorowania nie poszedł: %s", exc)
            return False

        self.ostatni_raport_o = _iso(teraz)
        self.ostatni_raport_powod = powod
        for stan, wpis in wpisy:
            stan.potwierdz_wyslanie(wpis)
        if isinstance(odpowiedz, dict) and odpowiedz.get("interwal_raportu"):
            self.interwal_raportu = max(60, min(3600, int(odpowiedz["interwal_raportu"])))

        # HTTP 200 nie znaczy jeszcze, że cokolwiek wylądowało w panelu. Serwer
        # pomija cele, które w międzyczasie zniknęły albo dostały innego
        # wykonawce - i aż do tej pory agent tego NIE widział: raport odrzucony
        # w całości wyglądał u niego dokładnie tak samo jak przyjęty, a w panelu
        # zostawała cisza nie do wytłumaczenia z żadnej strony.
        self.przyjeto = int((odpowiedz or {}).get("przyjeto") or 0)
        self.pominieto = int((odpowiedz or {}).get("pominieto") or 0)
        if self.pominieto and not self.przyjeto:
            self.ostatni_blad = (
                f"serwer pominął wszystkie cele ({self.pominieto}) - "
                "nie jestem już ich wykonawcą albo zostały wyłączone")
            log.warning("raport monitorowania przyjęty, ale %s", self.ostatni_blad)
        else:
            self.ostatni_blad = ""
            if self.pominieto:
                log.info("raport monitorowania: przyjęto %d, pominięto %d",
                         self.przyjeto, self.pominieto)
        self._zapisz_stan()
        return True

    # --- pętla ---

    def krok(self) -> None:
        """Jeden obrót pętli. Wydzielony, żeby dało się go przetestować."""
        teraz = time.monotonic()
        if teraz >= self.nastepna_polityka:
            self.odswiez_polityke()
            self.nastepna_polityka = teraz + ODSTEP_POLITYKI
        for czytnik in (self.nutanix, self.vmware, self.openstack, self.proxmox, self.ceph, self.ome, self.netapp):
            try:
                czytnik.krok(teraz)
            except Exception as exc:
                # Dodatkowa funkcja nie może zatrzymać monitorowania usług.
                log.warning("krok odczytu %s: %s", czytnik.nazwa, exc)
        zdarzenia = self.sonduj_zalegle()
        if zdarzenia:
            # Początek i koniec potwierdzonej awarii idą natychmiast. Redukcja
            # ruchu dotyczy potwierdzeń, że wszystko działa - alarm, który
            # czeka kwadrans, przestaje być alarmem.
            log.info("monitorowanie: zdarzenia %s", ", ".join(zdarzenia))
            self.wyslij(powod="zdarzenie")
            self.nastepny_raport = time.monotonic() + self.interwal_raportu
        elif time.monotonic() >= self.nastepny_raport:
            self.wyslij()
            self.nastepny_raport = time.monotonic() + self.interwal_raportu
        # Na końcu obrotu, żeby świeżość tego pliku była dowodem, że pętla
        # żyje. Status starszy niż kilka obrotów znaczy "monitor nie chodzi".
        self.opublikuj_status()

    def petla(self, odstep_petli: int = 5) -> None:
        """Chodzi do zatrzymania. Błąd jednego obrotu nie kończy monitorowania."""
        log.info("monitorowanie wystartowało")
        self.nastepny_raport = time.monotonic() + PIERWSZY_RAPORT
        # Zaraz po starcie, żeby "cmdb-agent status" miał co pokazać jeszcze
        # przed pierwszą sondą.
        self.opublikuj_status()
        while not self.zatrzymaj.is_set():
            try:
                self.krok()
            except Exception as exc:
                # Pętla monitorowania nie może umrzeć na błędzie jednego
                # obrotu: to jedyne źródło wiedzy o dostępności, a jej cisza
                # wygląda tak samo jak sprawna usługa.
                log.exception("błąd obrotu monitorowania: %s", exc)
            self.zatrzymaj.wait(odstep_petli)
        # Ostatnia wysyłka przy zatrzymaniu: inaczej kwadrans pomiarów
        # przepadałby przy każdym restarcie usługi.
        try:
            self.wyslij(powod="okresowy")
        except Exception:
            pass
        self._zapisz_stan()
        self.opublikuj_status()
        log.info("monitorowanie zatrzymane")

    # --- co widać na maszynie ---

    def status(self) -> dict:
        """Pełny obraz monitorowania dla polecenia status i ikony w zasobniku.

        Operator stojący przy maszynie musi umieć odpowiedzieć na dwa pytania
        bez wchodzenia do panelu: CO ta maszyna sprawdza i czy to w ogóle
        chodzi. Sam brak wpisów w panelu tego nie rozstrzyga - wygląda tak samo,
        gdy nikt nie przypisał celów i gdy usługa monitorowania nie wstała.

        Nie publikujemy tu certyfikatów ani tokenów: plik jest czytelny dla
        każdego zalogowanego użytkownika, bo czyta go ikona w zasobniku.
        """
        lista = []
        for identyfikator, cel in self.cele.items():
            stan = self.stany.get(identyfikator)
            wpis = {
                "id": identyfikator,
                "nazwa": cel.get("nazwa") or "",
                "adres": f"{cel['host']}:{cel['port']}",
                "protokol": cel["protokol"],
                "interwal_sekund": cel["interwal_sekund"],
                "sond_w_okresie": stan.sond if stan else 0,
                "udanych_w_okresie": stan.udanych if stan else 0,
                "kolejne_bledy": stan.kolejne_bledy if stan else 0,
                "ostatnia_sonda": stan.ostatnia_sonda if stan else None,
                "przerwa_od": (stan.otwarta or {}).get("od", "") if stan else "",
            }
            lista.append(wpis)
        lista.sort(key=lambda w: (w["nazwa"].lower(), w["adres"]))
        return {
            "opublikowano": _iso(_teraz()),
            "cele": len(self.cele),
            # Liczymy przerwy POTWIERDZONE. Otwarta przerwa powstaje już przy
            # pierwszym błędzie (żeby nie zgubić jej początku), ale pojedyncza
            # zgubiona odpowiedź zdarza się w każdej sieci i nie jest awaria.
            "otwarte_przerwy": sum(
                1 for s in self.stany.values()
                if s.otwarta and (s.ostatnia_sonda or {}).get("potwierdzona_awaria")
            ),
            "interwal_raportu": self.interwal_raportu,
            "polityka_pobrana_o": self.polityka_pobrana_o,
            "ostatnia_sonda_o": self.ostatnia_sonda_o,
            "ostatni_raport_o": self.ostatni_raport_o,
            "ostatni_raport_powod": self.ostatni_raport_powod,
            "nutanix": self.nutanix.status(),
            "vmware": self.vmware.status(),
            "openstack": self.openstack.status(),
            "proxmox": self.proxmox.status(),
            "ceph": self.ceph.status(),
            "ome": self.ome.status(),
            "netapp": self.netapp.status(),
            "przyjeto": self.przyjeto,
            "pominieto": self.pominieto,
            "ostatni_blad": self.ostatni_blad,
            "lista": lista,
        }

    def opublikuj_status(self) -> None:
        """Zapisuje status atomowo. Błąd zapisu nie może zatrzymać sondowania."""
        if self.sciezka_statusu is None:
            return
        try:
            self.sciezka_statusu.parent.mkdir(parents=True, exist_ok=True)
            tymczasowy = self.sciezka_statusu.with_suffix(".tmp")
            tymczasowy.write_text(
                json.dumps(self.status(), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            try:
                # Plik czyta ikona w zasobniku, czyli zalogowany użytkownik,
                # a monitor chodzi jako SYSTEM/root.
                tymczasowy.chmod(0o644)
            except OSError:
                pass
            tymczasowy.replace(self.sciezka_statusu)
        except OSError as exc:
            log.debug("nie mogę opublikować statusu monitorowania: %s", exc)


def _rytm_zmieniony(poprzedni: dict, nowy: dict) -> bool:
    """Czy zmieniło się coś, co każe sondować od razu zamiast czekać."""
    return any(poprzedni.get(pole) != nowy.get(pole) for pole in
               ("host", "port", "protokol", "sciezka", "nazwa_tls", "interwal_sekund"))
