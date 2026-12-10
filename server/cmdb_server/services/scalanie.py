"""Łączenie wpisu ręcznego z maszyną, która zgłosiła się agentem.

Typowa droga: ktoś wpisuje sprzęt zanim ten trafi do sieci - zna dostawce,
umowę, lokalizacje i date zakupu. Później na tej samej maszynie staje agent
i rejestruje się WŁASNYM identyfikatorem odczytanym ze sprzętu, który z
"reczne:<uuid>" nie ma nic wspólnego. Powstają dwa wpisy o tym samym sprzęcie.

Scalenie jest bezpieczne, bo oba opisy są ROZŁĄCZNE. Raport agenta nadpisuje
wyłącznie hostname, domenę, system, architekturę, producenta, model, numer
seryjny, adres i wersje agenta. Nie dotyka niczego, co wpisuje człowiek:
dostawcy, zakupu, gwarancji, lokalizacji, opiekuna ani uwag. Przeniesienie
tych pól nie jest więc rozstrzyganiem konfliktu, tylko dołożeniem tego,
o co agent się nie upomina.

Zostaje rekord agenta, a nie ręczny: to on będzie zbierał raporty, migawki,
zmiany i poświadczenia. Wpis ręczny zostaje WYCOFANY, a nie skasowany -
historia zostaje, a pomyłkę da się zobaczyć.
"""
from __future__ import annotations

import logging

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..models import (
    LIFECYCLE_AKTYWNY,
    LIFECYCLE_WYCOFANY,
    ZRODLO_AGENT,
    ZRODLO_RECZNE,
    Asset,
    AssetRelation,
    DiscoveryDevice,
    utcnow,
)
from .scoping import TenantContext, audit

log = logging.getLogger(__name__)

# Pola opisujące sprzęt od strony człowieka. Agent żadnego z nich nie zapisuje,
# więc przenosimy je bez pytania o pierwszeństwo.
POLA_RECZNE = (
    "lokalizacja_id", "miejsce", "dostawca_id", "owner_id", "uzytkownik_id",
    "role_label", "notes", "purchase_date", "warranty_until", "purchase_price",
    "purchase_currency", "invoice_number", "support_contract", "purchase_notes",
)

# Numery seryjne, które producent zostawił niewypełnione. Wiązanie po nich
# scaliłoby ze sobą maszyny nie mające ze sobą nic wspólnego - a to jest
# dokładnie ten rodzaj błędu, którego nikt nie zauważa.
SMIECIOWE_SERIALE = {
    "", "0", "00000000", "0123456789", "123456789", "1234567890",
    "default string", "none", "n/a", "na", "not specified", "not applicable",
    "to be filled by o.e.m.", "to be filled by oem", "system serial number",
    "chassis serial number", "serial number", "invalid", "unknown",
    "oem", "xxxxxxx", "000000000000",
}

# Tylko te rodzaje mogą być tą samą rzeczą co maszyna z agentem. Drukarka
# i monitor z przypadkowo tym samym numerem seryjnym nie są kandydatami -
# agent stoi na komputerze, nie na monitorze.
RODZAJE_Z_AGENTEM = {"komputer", "vm", "host"}

MIN_DLUGOSC_SERIALA = 4


def sensowny_serial(numer: str | None) -> bool:
    """Czy po tym numerze wolno cokolwiek wiązać."""
    czysty = (numer or "").strip()
    if len(czysty) < MIN_DLUGOSC_SERIALA:
        return False
    if czysty.casefold() in SMIECIOWE_SERIALE:
        return False
    # Same zera albo same iksy to też wypełniacz, tyle że własnej produkcji.
    return len(set(czysty.casefold()) - {"0", "x", "-", " "}) > 0


def kandydat(db: Session, ctx: TenantContext, maszyna: Asset) -> Asset | None:
    """Wpis ręczny opisujący tę samą maszynę, o ile jest dokładnie jeden.

    Warunek "dokładnie jeden" jest tu istotniejszy niż samo dopasowanie:
    przy dwóch kandydatach automat nie ma z czego wybrać, a źle scalenie
    jest nieodwracalne.
    """
    if maszyna.zrodlo != ZRODLO_AGENT or not sensowny_serial(maszyna.serial_number):
        return None
    numer = maszyna.serial_number.strip()
    pasujace = db.execute(
        select(Asset).where(
            Asset.tenant_id == ctx.tenant_id,
            Asset.id != maszyna.id,
            Asset.zrodlo == ZRODLO_RECZNE,
            Asset.lifecycle == LIFECYCLE_AKTYWNY,
            Asset.serial_number.is_not(None),
        )
    ).scalars().all()
    zgodne = [w for w in pasujace
              if (w.serial_number or "").strip().casefold() == numer.casefold()
              and w.typ in RODZAJE_Z_AGENTEM]
    return zgodne[0] if len(zgodne) == 1 else None


def scal(db: Session, ctx: TenantContext, docelowy: Asset, zrodlowy: Asset,
         sposob: str, ip: str | None = None) -> list[str]:
    """Przenosi dane ręczne do maszyny z agentem i wycofuje wpis ręczny.

    Zwraca nazwy przeniesionych pól - wywołujący pokazuje je człowiekowi,
    żeby scalenie nie było zdarzeniem bez śladu.
    """
    if docelowy.id == zrodlowy.id:
        raise ValueError("nie można scalić wpisu z samym sobą")
    if docelowy.tenant_id != ctx.tenant_id or zrodlowy.tenant_id != ctx.tenant_id:
        raise ValueError("scalanie działa wyłącznie w obrębie jednej firmy")

    przeniesione: list[str] = []
    for pole in POLA_RECZNE:
        nowa = getattr(zrodlowy, pole, None)
        if nowa in (None, ""):
            continue
        if getattr(docelowy, pole, None) not in (None, ""):
            # Wartość w rekordzie docelowym jest nowsza i ktoś ją tam wpisał
            # świadomie - scalenie nie może jej cicho zastąpić.
            continue
        setattr(docelowy, pole, nowa)
        przeniesione.append(pole)

    # Odwołania do wycofywanego wpisu przepinamy, inaczej relacje i wykryte
    # urządzenia wskazywałyby rekord, który zniknął z ewidencji.
    for kolumna in (AssetRelation.source_id, AssetRelation.target_id):
        db.execute(update(AssetRelation)
                   .where(kolumna == zrodlowy.id, AssetRelation.tenant_id == ctx.tenant_id)
                   .values({kolumna.key: docelowy.id}))
    db.execute(update(DiscoveryDevice)
               .where(DiscoveryDevice.asset_id == zrodlowy.id,
                      DiscoveryDevice.tenant_id == ctx.tenant_id)
               .values(asset_id=docelowy.id))

    zrodlowy.lifecycle = LIFECYCLE_WYCOFANY
    zrodlowy.is_active = False
    zrodlowy.last_change_at = utcnow()
    docelowy.last_change_at = utcnow()

    audit(db, ctx, action="asset.scalony", target=docelowy.hostname,
          detail={"z_wpisu": zrodlowy.id, "nazwa_wpisu": zrodlowy.hostname,
                  "do_maszyny": docelowy.id, "sposob": sposob,
                  "przeniesione": przeniesione},
          ip=ip, actor=ctx.actor if sposob == "recznie" else "scalanie-automatyczne")
    log.info("scalono wpis ręczny %s z maszyną %s (%s): %d pól",
             zrodlowy.hostname, docelowy.hostname, sposob, len(przeniesione))
    return przeniesione


def scal_automatycznie(db: Session, ctx: TenantContext, maszyna: Asset) -> Asset | None:
    """Łączy sama, gdy dowód jest jednoznaczny. Zwraca scalony wpis albo None."""
    zrodlowy = kandydat(db, ctx, maszyna)
    if zrodlowy is None:
        return None
    scal(db, ctx, maszyna, zrodlowy, sposob="automatycznie")
    return zrodlowy
