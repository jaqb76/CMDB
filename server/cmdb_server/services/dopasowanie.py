"""Wiązanie wykrytych urządzeń z maszynami, które już są w ewidencji.

Maszyna z agentem sama zgłasza swoje interfejsy, więc ewidencja wie, jakie ma
adresy sprzętowe i sieciowe. Skaner widzi to samo z drugiej strony. Jeśli oba
opisy wskazują na jedno, przypisanie jest wnioskiem, a nie zgadywaniem - i nie
ma powodu prosić o nie człowieka.

Siła dowodu nie jest jednak jednakowa:

* **Adres MAC** przypisuje automatycznie. Jest unikalny w segmencie, a maszyna
  zgłosiła go o sobie sama.
* **Adres IP** przypisuje tylko wtedy, gdy MAC-a nie znamy - czyli gdy
  urządzenie jest poza segmentem skanera i nie ma go w tablicy ARP.
* **Znany MAC, który do niczego nie pasuje**, zatrzymuje wiązanie po IP. To nie
  jest brak informacji, tylko informacja przeciwna: widzimy sprzęt, którego
  żadna maszyna o sobie nie zgłosiła.

Wszędzie obowiązuje warunek **dokładnie jednej** pasującej maszyny. Przypadki,
w których jeden adres wskazuje kilka maszyn, zdarzają się naprawdę: stacja
dokująca użycza MAC-a kolejnym laptopom, wirtualny MAC VRRP stoi na dwóch
routerach, adres bywa sklonowany. Wtedy decyduje człowiek, bo automat nie ma
z czego wybrać.

Dlaczego IP nie wystarcza samo: DHCP przenosi adresy. Adres, który wczoraj
należał do serwera, dziś może należeć do drukarki. Źle przypisanie po IP nie
zgłasza się samo - od tego momentu podatności i raporty lądowałyby pod
niewłaściwą maszyną, a nikt nie miałby powodu tego sprawdzić.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Asset

# Skąd wzięło się przypisanie - do pokazania w panelu i w dzienniku audytu.
# Automat, którego nie widać, jest gorszy od reki: nie da się go sprawdzić.
PO_MAC = "mac"
PO_IP = "ip"
RECZNIE = "reczne"


def indeks(db: Session, tenant_id: str) -> dict:
    """Adresy zgłoszone przez same maszyny: MAC -> zasoby, IP -> zasoby.

    Źródłem jest skrót raportu (``facts``), a nie pole ``primary_ip``: maszyna
    z kilkoma interfejsami ma kilka adresów i każdy z nich jest jej własny.
    Wycofane zasoby pomijamy - wiązanie z czymś, co przestało istnieć,
    tworzyłoby fałszywy obraz.
    """
    wg_mac: dict[str, set[str]] = {}
    wg_ip: dict[str, set[str]] = {}
    wiersze = db.execute(
        select(Asset.id, Asset.facts).where(
            Asset.tenant_id == tenant_id, Asset.lifecycle == "aktywny"
        )
    ).all()
    for asset_id, facts in wiersze:
        dane = facts or {}
        for mac in dane.get("mac_addresses") or []:
            klucz = str(mac).strip().upper()
            if klucz:
                wg_mac.setdefault(klucz, set()).add(asset_id)
        for adres in dane.get("ip_addresses") or []:
            klucz = str(adres).strip()
            if klucz:
                wg_ip.setdefault(klucz, set()).add(asset_id)
    return {"mac": wg_mac, "ip": wg_ip}


def dopasuj(katalog: dict, mac: str, ip: str) -> tuple[str | None, str, str]:
    """Zwraca (asset_id, sposób, uzasadnienie).

    Uzasadnienie wraca także przy odmowie - człowiek, który ogląda listę
    oczekujących, ma widzieć, dlaczego akurat to urządzenie na niego czeka.
    """
    klucz_mac = (mac or "").strip().upper()
    if klucz_mac:
        kandydaci = katalog["mac"].get(klucz_mac) or set()
        if len(kandydaci) == 1:
            return next(iter(kandydaci)), PO_MAC, f"zgodny adres MAC {klucz_mac}"
        if len(kandydaci) > 1:
            return None, "", (
                f"adres MAC {klucz_mac} wskazuje {len(kandydaci)} maszyny - "
                "wybierz właściwą"
            )
        # Znamy MAC i nie należy do żadnej maszyny w ewidencji. To przesłanka
        # przeciwko wiązaniu po adresie IP, a nie brak informacji.
        return None, "", f"adres MAC {klucz_mac} nieznany w ewidencji"

    klucz_ip = (ip or "").strip()
    kandydaci = katalog["ip"].get(klucz_ip) or set()
    if len(kandydaci) == 1:
        return next(iter(kandydaci)), PO_IP, f"adres {klucz_ip} zgłoszony przez samą maszynę"
    if len(kandydaci) > 1:
        return None, "", f"adres {klucz_ip} wskazuje {len(kandydaci)} maszyny - wybierz właściwą"
    return None, "", "brak maszyny o tym adresie"


def podpowiedzi(katalog: dict, mac: str, ip: str) -> set[str]:
    """Zasoby warte pokazania człowiekowi, gdy automat się wstrzymał."""
    wynik: set[str] = set()
    klucz_mac = (mac or "").strip().upper()
    if klucz_mac:
        wynik |= katalog["mac"].get(klucz_mac) or set()
    wynik |= katalog["ip"].get((ip or "").strip()) or set()
    return wynik
