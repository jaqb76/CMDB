"""Dodatkowe funkcjonalności agenta: katalog, stan i ślad odbioru konfiguracji.

Agent robi zawsze to samo (inwentaryzacja), a ponad to - tylko to, co mu
włączono na jego karcie: skaner sieci, monitorowanie usług, a docelowo
kolejne integracje. Każda funkcja ma własną konfigurację i własny adres,
spod którego agent ją pobiera; ten moduł niczego tu nie ujednolica poza
jednym - odpowiedzią na pytanie, co jest włączone i czy agent już o tym wie.

Katalog jest w kodzie, a nie w bazie: funkcja to kod po stronie agenta
i serwera, więc nie da się jej „dodać” formularzem.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import exists, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..discovery_policy import ScanPolicy
from ..models import (
    Asset, DiscoveryPolicy, MonitorUslugi, OdbiorFunkcjiAgenta, WirtualizacjaPolaczenie, utcnow,
)

SKANER = "skaner"
MONITOROWANIE = "monitorowanie"
NUTANIX = "nutanix"
VMWARE = "vmware"
OPENSTACK = "openstack"
PROXMOX = "proxmox"
CEPH = "ceph"
OME = "ome"
NETAPP = "netapp"
# Funkcje odczytu platform (wirtualizacja, pamięć masowa, sprzęt) - wspólna
# konfiguracja połączeń (services/nutanix.py).
WIRTUALIZACJA = (NUTANIX, VMWARE, OPENSTACK, PROXMOX, CEPH, NETAPP, OME)


@dataclass(frozen=True)
class Funkcja:
    klucz: str
    nazwa: str
    grupa: str
    opis: str


# Kolejność tu jest kolejnością w panelu - grupy występują w kolejności
# pierwszego pojawienia się.
KATALOG: tuple[Funkcja, ...] = (
    Funkcja(SKANER, "Skaner sieci", "Sieć",
            "Wykrywa urządzenia w podsieciach widzianych z tej maszyny."),
    Funkcja(MONITOROWANIE, "Monitorowanie usług", "Sieć",
            "Sprawdza z tej maszyny dostępność usług i ważność certyfikatów."),
    Funkcja(NUTANIX, "Nutanix Prism Central", "Wirtualizacja",
            "Odczytuje z Prism Central klastry, hosty i maszyny wirtualne (tylko odczyt, API v4)."),
    Funkcja(VMWARE, "VMware vCenter", "Wirtualizacja",
            "Odczytuje z vCenter klastry, hosty ESXi i maszyny wirtualne (tylko odczyt, REST API)."),
    Funkcja(OPENSTACK, "OpenStack", "Wirtualizacja",
            "Odczytuje z OpenStacka regiony, hypervisory Novy i maszyny wirtualne wszystkich projektów (tylko odczyt)."),
    Funkcja(PROXMOX, "Proxmox VE", "Wirtualizacja",
            "Odczytuje z Proxmox VE klaster, węzły, maszyny wirtualne QEMU i kontenery LXC (tylko odczyt, API token)."),
    Funkcja(CEPH, "Ceph", "Pamięć masowa",
            "Odczytuje z Ceph Dashboard stan klastra, pojemność, OSD, węzły i pule (tylko odczyt)."),
    Funkcja(NETAPP, "NetApp ONTAP", "Pamięć masowa",
            "Odczytuje z ONTAP węzły, agregaty, SVM, wolumeny, LUN-y, dyski, półki, interfejsy i SnapMirror "
            "(tylko odczyt, REST API)."),
    Funkcja(OME, "Dell OpenManage Enterprise", "Sprzęt",
            "Odczytuje z OME serwery Dell: Service Tag, iDRAC, firmware, CPU, RAM, dyski i stan; "
            "dopisuje je do istniejących kart po numerze seryjnym (tylko odczyt)."),
)
KLUCZE = {f.klucz for f in KATALOG}


def funkcja(klucz: str) -> Funkcja | None:
    return next((f for f in KATALOG if f.klucz == klucz), None)


def grupy() -> list[tuple[str, list[Funkcja]]]:
    wynik: dict[str, list[Funkcja]] = {}
    for f in KATALOG:
        wynik.setdefault(f.grupa, []).append(f)
    return list(wynik.items())


# --- wersja wydanej konfiguracji --------------------------------------------

def wersja_skanera(row: DiscoveryPolicy | None) -> str:
    """Ta sama rewizja, która agent dostaje w odpowiedzi."""
    return row.revision if row else "unassigned"


# Pola odpowiedzi, które zmieniają się bez zmiany konfiguracji: znacznik
# czasu wydania, znany odcisk certyfikatu (serwer uczy się go z wyników)
# i jednorazowe "sprawdź teraz". Liczone do skrótu dawałyby "czeka na
# odebranie" po każdym raporcie, choć administrator niczego nie zmieniał.
_ULOTNE_CELU = ("znany_odcisk", "wymus")


def wersja_monitorowania(polityka: dict) -> str:
    """Skrót treści polityki monitorowania - ona sama nie ma rewizji."""
    tresc = {
        "enabled": polityka.get("enabled", False),
        "interwal_raportu": polityka.get("interwal_raportu"),
        "cele": [
            {k: v for k, v in cel.items() if k not in _ULOTNE_CELU}
            for cel in polityka.get("cele", [])
        ],
    }
    surowe = json.dumps(tresc, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(surowe.encode()).hexdigest()[:32]


def polityka_monitorowania(db: Session, asset: Asset) -> dict:
    """Dokładnie to, co dostanie agent - wspólne dla endpointu i panelu.

    Gdyby panel liczył wersje z czego innego niż endpoint, "odebrana" nigdy
    nie zgadzałaby się z "biezaca" dla maszyny wyłączonej albo przy
    monitorowaniu wyłączonym w całej instalacji.
    """
    from ..config import get_settings
    from . import monitoring

    if not asset.is_active or asset.enrollment_blocked or not get_settings().monitoring_enabled:
        return {"enabled": False, "interwal_raportu": get_settings().monitoring_report_seconds,
                "cele": [], "wydano": utcnow().isoformat()}
    return monitoring.polityka_dla_agenta(db, asset)


def zapisz_odbior(db: Session, asset: Asset, klucz: str, wersja: str) -> None:
    """Zapamiętuje, że agent pobrał te wersje. Wola to endpoint agenta.

    Upsert, bo agent przychodzi po konfiguracje wielokrotnie, a dwa procesy
    serwera mogą obsłużyć dwa zapytania tej samej maszyny naraz.
    """
    teraz = utcnow()
    db.execute(
        insert(OdbiorFunkcjiAgenta)
        .values(asset_id=asset.id, funkcja=klucz, tenant_id=asset.tenant_id,
                wersja=wersja, odebrano=teraz)
        .on_conflict_do_update(
            index_elements=["asset_id", "funkcja"],
            set_={"wersja": wersja, "odebrano": teraz, "tenant_id": asset.tenant_id},
        )
    )


# --- stan na karcie maszyny -------------------------------------------------

@dataclass
class StanFunkcji:
    funkcja: Funkcja
    wlaczona: bool
    podsumowanie: str
    wersja: str
    odebrana_wersja: str | None
    odebrano: datetime | None

    @property
    def czeka(self) -> bool:
        """Konfiguracja zmieniona, a agent jeszcze jej nie pobrał.

        Funkcja nigdy niewłączona i nigdy niepobrana nie "czeka" - nie ma
        na co. Wyłączenie czeka tak samo jak włączenie: do chwili odbioru
        agent pracuje na poprzednim ustawieniu.
        """
        if self.odebrana_wersja is None:
            return self.wlaczona
        return self.odebrana_wersja != self.wersja


def stan(db: Session, asset: Asset) -> list[StanFunkcji]:
    odbiory = {
        o.funkcja: o for o in db.execute(
            select(OdbiorFunkcjiAgenta).where(OdbiorFunkcjiAgenta.asset_id == asset.id)
        ).scalars()
    }

    def _odb(klucz: str) -> tuple[str | None, datetime | None]:
        o = odbiory.get(klucz)
        return (o.wersja, o.odebrano) if o else (None, None)

    wynik: list[StanFunkcji] = []

    row = db.get(DiscoveryPolicy, asset.id)
    polityka = ScanPolicy.model_validate(row.config) if row else ScanPolicy()
    if polityka.enabled:
        zakres = ["automatyczne podsieci"] if polityka.auto_subnets else []
        zakres += polityka.cidrs
        podsumowanie = ", ".join(zakres) or "brak zakresu"
    else:
        # Plakietka "wylaczona" mówi to samo - drugi napis byłby echem.
        podsumowanie = ""
    wynik.append(StanFunkcji(funkcja(SKANER), polityka.enabled, podsumowanie,
                             wersja_skanera(row), *_odb(SKANER)))

    pol = polityka_monitorowania(db, asset)
    liczba = len(pol["cele"])
    wynik.append(StanFunkcji(
        funkcja(MONITOROWANIE), bool(pol["enabled"]),
        f"{liczba} {_cele(liczba)}" if liczba else "brak celów",
        wersja_monitorowania(pol), *_odb(MONITOROWANIE),
    ))

    from . import nutanix
    for klucz in WIRTUALIZACJA:
        lista = nutanix.polaczenia(db, asset, klucz)
        wlaczone = [r for r in lista if r.wlaczona]
        if len(lista) == 1 and wlaczone:
            r = lista[0]
            liczby = r.odczyt_liczby or {}
            podsumowanie = r.adres
            if r.odczyt_ok and liczby and klucz == NETAPP:
                podsumowanie += (f" · węzły {liczby.get('wezly', 0)}, wolumeny {liczby.get('wolumeny', 0)}, "
                                 f"dyski {liczby.get('dyski', 0)}")
            elif r.odczyt_ok and liczby and klucz == OME:
                podsumowanie += (f" · serwery {liczby.get('serwery', 0)}, "
                                 f"na istniejących kartach {liczby.get('dopasowane', 0)}")
            elif r.odczyt_ok and liczby and klucz == CEPH:
                podsumowanie += (f" · hosty {liczby.get('hosty', 0)}, OSD {liczby.get('osd', 0)}, "
                                 f"pule {liczby.get('pule', 0)}")
            elif r.odczyt_ok and liczby:
                podsumowanie += (f" · klastry {liczby.get('klastry', 0)}, "
                                 f"hosty {liczby.get('hosty', 0)}, VM {liczby.get('vm', 0)}")
        elif len(lista) > 1:
            vm = sum((r.odczyt_liczby or {}).get("vm", 0) for r in wlaczone if r.odczyt_ok)
            podsumowanie = f"połączenia: {len(lista)} (włączone: {len(wlaczone)})"
            if vm:
                podsumowanie += f" · VM {vm}"
        else:
            podsumowanie = ""
        wynik.append(StanFunkcji(funkcja(klucz), bool(wlaczone), podsumowanie,
                                 nutanix.wersja_zbiorcza(lista), *_odb(klucz)))
    return wynik


def _cele(n: int) -> str:
    if n == 1:
        return "cel"
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return "cele"
    return "celów"


# --- filtr listy sprzętu ----------------------------------------------------

def warunek_filtra(klucz: str):
    """Warunek SQL "na tej maszynie włączono funkcje" dla listy sprzętu."""
    if klucz == SKANER:
        return exists().where(
            DiscoveryPolicy.asset_id == Asset.id,
            DiscoveryPolicy.config["enabled"].as_boolean().is_(True),
        )
    if klucz == MONITOROWANIE:
        return exists().where(
            MonitorUslugi.wykonawca_id == Asset.id,
            MonitorUslugi.aktywny.is_(True),
        )
    if klucz in WIRTUALIZACJA:
        return exists().where(
            WirtualizacjaPolaczenie.asset_id == Asset.id,
            WirtualizacjaPolaczenie.dostawca == klucz,
            WirtualizacjaPolaczenie.wlaczona.is_(True),
        )
    return None
