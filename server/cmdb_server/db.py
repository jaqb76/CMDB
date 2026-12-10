"""Silnik bazy danych i sesje SQLAlchemy."""
from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from .config import get_settings

log = logging.getLogger(__name__)

_settings = get_settings()

engine: Engine = create_engine(
    _settings.database_url,
    pool_pre_ping=True,
    future=True,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)


def get_db() -> Iterator[Session]:
    """Zależność FastAPI: sesja per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def session_scope() -> Iterator[Session]:
    """Sesja dla skryptów CLI - commit/rollback automatycznie."""
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


# Dowolna stała - liczy się tylko to, że wszystkie procesy używają tej samej.
KLUCZ_BLOKADY_SCHEMATU = 0x434D4442  # "CMDB"


def init_db() -> None:
    """Tworzy schemat. Docelowo zastąpione migracjami Alembic.

    Serwer produkcyjny działa w kilku procesach roboczych i KAŻDY z nich
    wykonuje te funkcje przy starcie. Bez blokady wszystkie sprawdzają naraz,
    że tabel nie ma, i wszystkie próbują je utworzyć - jeden proces wygrywa,
    reszta dostaje "duplicate key value violates unique constraint
    pg_type_typname_nsp_index" i nie wstaje. Kontener wówczas pada i wstaje
    ponownie, a przy drugim starcie tabele już są, więc awaria wygląda na
    jednorazowa - mimo że wróci przy każdej zmianie schematu.

    Blokada doradcza Postgresa jest trzymana na poziomie połączenia, więc
    obejmuje cały przebieg tworzenia schematu, a nie pojedynczą transakcję.
    """
    from sqlalchemy import text

    from . import models  # noqa: F401  (rejestracja mapperow)

    with engine.connect() as conn:
        conn.execute(text("SELECT pg_advisory_lock(:klucz)"),
                     {"klucz": KLUCZ_BLOKADY_SCHEMATU})
        conn.commit()
        try:
            _utworz_schemat()
        finally:
            conn.execute(text("SELECT pg_advisory_unlock(:klucz)"),
                         {"klucz": KLUCZ_BLOKADY_SCHEMATU})
            conn.commit()


def _utworz_schemat() -> None:
    from . import models  # noqa: F401

    models.Base.metadata.create_all(bind=engine)
    _dodaj_brakujace_kolumny()
    _utworz_indeksy_gin()


def _dodaj_brakujace_kolumny() -> None:
    """Dokłada kolumny, których nie ma w istniejących tabelach.

    create_all tworzy brakujące TABELE, ale nie rusza tabel już istniejących -
    po dołożeniu pola do modelu baza z danymi zostawała ze starym układem
    i zapytania kończyły się błędem o nieznaną kolumnę.

    Świadomie obsługujemy tylko dokładanie kolumn dopuszczających NULL,
    czyli przypadek bezpieczny i odwracalny. Zmiany typów, usuwanie kolumn
    i przenoszenie danych wymagają Alembica - to rozwiązanie pomostowe,
    które ma pozwolić zaktualizować działającą instalację bez utraty danych.
    """
    from sqlalchemy import inspect, text

    from . import models

    inspector = inspect(engine)
    istniejace_tabele = set(inspector.get_table_names())
    dodane: set[tuple[str, str]] = set()

    for tabela in models.Base.metadata.sorted_tables:
        if tabela.name not in istniejace_tabele:
            continue
        obecne = {kolumna["name"] for kolumna in inspector.get_columns(tabela.name)}
        for kolumna in tabela.columns:
            if kolumna.name in obecne:
                continue
            typ = kolumna.type.compile(dialect=engine.dialect)
            definicja = f"{kolumna.name} {typ}"

            if not kolumna.nullable:
                # Kolumna wymagana da się dołożyć do tabeli z danymi tylko
                # wtedy, gdy znamy wartość dla już istniejących wierszy.
                wartosc = _domyslna_wartosc(kolumna)
                if wartosc is None:
                    log.warning(
                        "kolumna %s.%s jest wymagana i nie ma wartości domyślnej - "
                        "dodaj ją migracja ręcznie",
                        tabela.name,
                        kolumna.name,
                    )
                    continue
                definicja += f" NOT NULL DEFAULT {wartosc}"

            with engine.begin() as conn:
                conn.execute(text(f"ALTER TABLE {tabela.name} ADD COLUMN {definicja}"))
            log.info("dodano brakującą kolumnę %s.%s", tabela.name, kolumna.name)
            dodane.add((tabela.name, kolumna.name))

    if ("agent_releases", "arch") in dodane:
        _uzupelnij_architekture_wydan()

    _popraw_ograniczenie_czasu()
    _popraw_unikalnosc_wydan()
    _usun_stare_pola_slownikow()
    _przenies_osoby_do_slownika()
    _popraw_unikalnosc_schematow()
    _usun_pomiary_monitorow()
    _przenies_polaczenia_wirtualizacji()
    _poszerz_wektory_cvss()
    _popraw_rodzaje_relacji()


def _popraw_ograniczenie_czasu() -> None:
    """Wymienia warunek czasu pracy: z "dodatni" na "niezerowy".

    Pierwotnie czas pracy mógł być tylko dodatni. Skoro jednak wpisu nie da się
    poprawić ani skasować, jedyna droga do naprawienia pomyłki jest wpis ujemny
    ("-15") - i baza musi go przepuścić. Zera nadal nie wpuszczamy: wpis o zerze
    minut niczego nie mówi.
    """
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    if "helpdesk_czas" not in set(inspector.get_table_names()):
        return
    nazwy = {w["name"] for w in inspector.get_check_constraints("helpdesk_czas")}
    if "ck_czas_niezerowy" in nazwy:
        return

    with engine.begin() as conn:
        conn.execute(text(
            "ALTER TABLE helpdesk_czas DROP CONSTRAINT IF EXISTS ck_czas_dodatni"
        ))
        conn.execute(text(
            "ALTER TABLE helpdesk_czas ADD CONSTRAINT ck_czas_niezerowy CHECK (minuty <> 0)"
        ))
    log.info("czas pracy: warunek 'minuty > 0' wymieniony na 'minuty <> 0'")


def _popraw_unikalnosc_wydan() -> None:
    """Wymienia stare ograniczenie unikalności wersji agenta.

    Pierwotnie wydanie było identyfikowane samym numerem wersji, bo agent był
    tylko dla Windows. Dziś wydanie to numer PLUS system PLUS architektura -
    ta sama wersja 0.5.2 istnieje jako plik dla Windows i jako paczka źródeł
    dla Linuksa, a wydania dla ARM i x86 to dwa różne pliki.

    Migracja pomostowa dokłada kolumny, ale nie rusza ograniczeń, więc bazy
    założone wcześniej nadal odrzucały drugą wersję o tym samym numerze -
    i to błędem o naruszeniu unikalności, który wyglądał jak awaria serwera.
    """
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    if "agent_releases" not in set(inspector.get_table_names()):
        return

    indeksy = {i["name"]: i for i in inspector.get_indexes("agent_releases")}
    stary = indeksy.get("ix_agent_releases_version")
    nowy = "uq_release_version_os_arch"

    if stary is not None and stary.get("unique"):
        with engine.begin() as conn:
            conn.execute(text("DROP INDEX ix_agent_releases_version"))
            conn.execute(text("CREATE INDEX ix_agent_releases_version ON agent_releases (version)"))
        log.info("wymieniono ograniczenie unikalności wersji agenta na wersje+system+architekturę")
        indeksy.pop("ix_agent_releases_version", None)

    if nowy not in indeksy:
        with engine.begin() as conn:
            conn.execute(
                text(
                    f"CREATE UNIQUE INDEX IF NOT EXISTS {nowy} "
                    "ON agent_releases (version, os_family, arch)"
                )
            )


def _uzupelnij_architekture_wydan() -> None:
    """Ustawia architekturę wgranym wcześniej wydaniom, czytając ich pliki.

    Kolumna dokładana jest z wartością domyślna, bo inaczej nie da się jej
    dodać do tabeli z danymi. Domyślna wartość jest jednak tylko zgadywaniem:
    wydanie dla ARM zostałoby oznaczone jako x86_64 i serwer zaproponowałby
    je Raspberry Pi jako plik nie do uruchomienia - czyli dokładnie ta awaria,
    której rozróżnianie architektur ma zapobiegać. Nagłówek pliku jest faktem,
    więc odczytujemy go i poprawiamy zapis.
    """
    from sqlalchemy import select, update

    from . import models
    from .config import get_settings
    from .services import architektura

    katalog = Path(get_settings().release_dir)
    poprawione = 0
    with Session(engine) as db:
        wydania = db.execute(
            select(models.AgentRelease.id, models.AgentRelease.storage_name,
                   models.AgentRelease.version, models.AgentRelease.arch)
        ).all()
        for identyfikator, nazwa_pliku, wersja, zapisana in wydania:
            wykryta = architektura.wykryj_z_pliku(katalog / nazwa_pliku)
            if wykryta is None:
                log.warning(
                    "nie mogę odczytać architektury wydania %s - zostaje %s, "
                    "wgraj plik ponownie jeśli to wydanie dla innej architektury",
                    wersja, zapisana,
                )
                continue
            if wykryta != zapisana:
                db.execute(
                    update(models.AgentRelease)
                    .where(models.AgentRelease.id == identyfikator)
                    .values(arch=wykryta)
                )
                log.info("wydanie %s: architektura %s -> %s", wersja, zapisana, wykryta)
                poprawione += 1
        db.commit()
    if poprawione:
        log.info("poprawiono architekturę %d wydań", poprawione)


def _domyslna_wartosc(kolumna) -> str | None:
    """Wartość domyślna kolumny w postaci gotowej do wstawienia w SQL.

    Obsługujemy wyłącznie proste wartości stale. Domyślne wyliczane funkcja
    (np. znacznik czasu) nie dają jednej wartości dla istniejących wierszy,
    więc takie przypadki zostawiamy do ręcznej migracji.
    """
    zrodlo = kolumna.default or kolumna.server_default
    if zrodlo is None:
        return None
    wartosc = getattr(zrodlo, "arg", None)
    if wartosc is None or callable(wartosc):
        return None
    if isinstance(wartosc, bool):
        # PostgreSQL ma osobny typ boolean i nie przyjmie tu liczby - ALTER
        # TABLE z DEFAULT 0 kończy się błędem "column is of type boolean but
        # default expression is of type integer", czyli serwer nie wstaje po
        # aktualizacji.
        return "TRUE" if wartosc else "FALSE"
    if isinstance(wartosc, (int, float)):
        return str(wartosc)
    if isinstance(wartosc, str):
        return "'" + wartosc.replace("'", "''") + "'"
    return None


def _utworz_indeksy_gin() -> None:
    """Indeksy GIN na kolumnach JSONB - po nich szukamy wewnątrz raportów."""
    from sqlalchemy import text

    statements = [
        "CREATE INDEX IF NOT EXISTS ix_snapshot_payload_gin "
        "ON inventory_snapshots USING gin (payload jsonb_path_ops)",
        "CREATE INDEX IF NOT EXISTS ix_asset_facts_gin "
        "ON assets USING gin (facts jsonb_path_ops)",
    ]
    with engine.begin() as conn:
        for stmt in statements:
            conn.execute(text(stmt))


# Kolumny tekstowe zastąpione odwołaniem do wpisu słownika. Wartości nie są
# przenoszone świadomie: to były luźne napisy bez struktury, a przypisania
# powstają od nowa jako relacje. Migracja pomostowa umie tylko DOKŁADAĆ
# kolumny, więc usunięcie musi być wypisane wprost.
STARE_POLA_SLOWNIKOW = (
    ("owners", "department"),      # dział należy do osoby, nie do maszyny
    ("assets", "lokalizacja"),
    ("assets", "vendor"),
)


def _usun_stare_pola_slownikow() -> None:
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    istniejace = set(inspector.get_table_names())
    for tabela, kolumna in STARE_POLA_SLOWNIKOW:
        if tabela not in istniejace:
            continue
        if kolumna not in {k["name"] for k in inspector.get_columns(tabela)}:
            continue
        with engine.begin() as conn:
            conn.execute(text(f"ALTER TABLE {tabela} DROP COLUMN {kolumna}"))
        log.warning(
            "usunięto kolumnę %s.%s wraz z zawartością - przypisania słownikowe "
            "wpisuje się od nowa jako relacje", tabela, kolumna,
        )


def _przenies_osoby_do_slownika() -> None:
    """Przenosi tabele owners do słownika jako kategorie "osoba".

    Danych NIE tracimy: każda osoba staje się wpisem słownika, a wpis dostaje
    TEN SAM identyfikator co poprzednio. Dzięki temu assets.owner_id
    i assets.uzytkownik_id nadal wskazują właściwą osobę i nie trzeba ich
    przepisywać - zmienia się wyłącznie tabela, do której prowadza.

    Kolejność ma znaczenie: najpierw wpisy, potem przepięcie kluczy obcych,
    na końcu usunięcie tabeli. Odwrotna zostawiłaby maszyny ze wskazaniem
    na nieistniejący wiersz.
    """
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    if "owners" not in set(inspector.get_table_names()):
        return

    with engine.begin() as conn:
        osoby = conn.execute(text(
            "SELECT id, tenant_id, full_name, email, phone, dzial_id, notes FROM owners"
        )).mappings().all()

        uzyte: set[tuple[str, str]] = set()
        for osoba in osoby:
            nazwa = " ".join((osoba["full_name"] or "").split()) or osoba["email"]
            klucz = nazwa.lower()
            # Słownik ma unikalny klucz w obrębie firmy, a dwie osoby mogą się
            # nazywać tak samo. Rozróżnia je wtedy adres - jedyne, co na pewno
            # było unikalne w starej tabeli.
            if (osoba["tenant_id"], klucz) in uzyte:
                nazwa = f"{nazwa} ({osoba['email']})"
                klucz = nazwa.lower()
            uzyte.add((osoba["tenant_id"], klucz))

            atrybuty = {"imie_nazwisko": nazwa, "email": osoba["email"]}
            if osoba["phone"]:
                atrybuty["telefon"] = osoba["phone"]
            if osoba["dzial_id"]:
                atrybuty["dzial"] = osoba["dzial_id"]
            if osoba["notes"]:
                atrybuty["notatki"] = osoba["notes"]

            conn.execute(
                text(
                    "INSERT INTO slowniki (id, tenant_id, kategoria, wartosc, klucz,"
                    " atrybuty, utworzony, utworzyl)"
                    " VALUES (:id, :tenant_id, 'osoba', :wartosc, :klucz,"
                    " CAST(:atrybuty AS jsonb), now(), 'migracja osob')"
                    " ON CONFLICT DO NOTHING"
                ),
                {"id": osoba["id"], "tenant_id": osoba["tenant_id"], "wartosc": nazwa,
                 "klucz": klucz, "atrybuty": json.dumps(atrybuty, ensure_ascii=False)},
            )

        # Klucze obce trzeba przepiąć jawnie: create_all ich nie rusza, a bez
        # tego usunięcie tabeli owners by się nie powiodło.
        for kolumna in ("owner_id", "uzytkownik_id"):
            nazwy = conn.execute(text(
                "SELECT tc.constraint_name FROM information_schema.table_constraints tc"
                " JOIN information_schema.key_column_usage kcu"
                "   ON tc.constraint_name = kcu.constraint_name"
                " WHERE tc.table_name = 'assets' AND tc.constraint_type = 'FOREIGN KEY'"
                "   AND kcu.column_name = :kolumna"
            ), {"kolumna": kolumna}).scalars().all()
            for nazwa in nazwy:
                conn.execute(text(f'ALTER TABLE assets DROP CONSTRAINT "{nazwa}"'))
            conn.execute(text(
                f"ALTER TABLE assets ADD CONSTRAINT assets_{kolumna}_slownik_fkey"
                f" FOREIGN KEY ({kolumna}) REFERENCES slowniki (id) ON DELETE SET NULL"
            ))

        conn.execute(text("DROP TABLE owners CASCADE"))

    log.warning("przeniesiono %d osób do słownika i usunięto tabele owners", len(osoby))


def _popraw_unikalnosc_schematow() -> None:
    """Schemat rozróżnia się teraz także rodzajem sprzętu.

    Wcześniej para (firma, kategoria) była unikalna, bo schemat opisywał tylko
    słownik. Odkąd każdy rodzaj sprzętu ma własny zestaw pól, ta sama firma ma
    kilka schematów kategorii "sprzet" - po jednym na rodzaj.
    """
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    if "schematy_slownikow" not in set(inspector.get_table_names()):
        return
    nazwy = {o["name"] for o in inspector.get_unique_constraints("schematy_slownikow")}
    if "uq_schemat_kategoria" not in nazwy:
        return
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE schematy_slownikow "
                          "DROP CONSTRAINT uq_schemat_kategoria"))
        conn.execute(text("ALTER TABLE schematy_slownikow "
                          "ADD CONSTRAINT uq_schemat_kategoria_rodzaj "
                          "UNIQUE (tenant_id, kategoria, rodzaj)"))
    log.info("schematy rozróżniane także rodzajem sprzętu")


def _usun_pomiary_monitorow() -> None:
    """Kasuje tabele pojedynczych pomiarów monitorowania.

    Pierwsza wersja monitorowania sondowała z serwera i zapisywała każda
    sondę osobnym wierszem. Sonduje teraz agent i przysyła podsumowania
    okien wraz z samymi przerwami, więc wiersz na sondę nie ma już kogo
    opisywać - a przy sondowaniu co minutę rósł o 1440 wierszy dziennie
    na każdy cel.

    Danych nie przenosimy: pochodziły z sondowania, którego już nie ma,
    i opisywały widok z serwera, a nie z sieci usługi. Zachowanie ich
    zawyżałoby albo zaniżało dostępność liczona teraz z okien agenta.
    """
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    if "pomiary_monitorow" not in set(inspector.get_table_names()):
        return
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE pomiary_monitorow CASCADE"))
    log.warning(
        "usunięto tabele pomiary_monitorow - dostępność liczy się teraz "
        "z okien raportowanych przez agenta"
    )


def _przenies_polaczenia_wirtualizacji() -> None:
    """Jedno połączenie na agenta -> dowolnie wiele (wirtualizacja_polaczenia).

    Wiersz dawnej tabeli staje się połączeniem z tym samym identyfikatorem
    rewizji - agent nie widzi zmiany konfiguracji, a jego wynik w locie
    nadal zostanie przyjęty. Obiekty widziane przez tego agenta dostają
    wskazanie na połączenie, żeby zniknięcie oceniane było jak dotąd.
    Przeniesiony wiersz jest kasowany w tej samej transakcji, więc usunięte
    później połączenie nie wraca przy kolejnym starcie.
    """
    from sqlalchemy import select, update

    from . import models

    with session_scope() as db:
        for dostawca, model in (("nutanix", models.NutanixUstawienia), ("vmware", models.VmwareUstawienia)):
            for stary in db.execute(select(model)).scalars().all():
                nowe = models.WirtualizacjaPolaczenie(
                    tenant_id=stary.tenant_id, asset_id=stary.asset_id, dostawca=dostawca,
                    **{k: getattr(stary, k) for k in (
                        "wlaczona", "adres", "uzytkownik", "haslo", "ca_pem", "interwal_minut",
                        "revision", "updated_by", "updated_at", "test_zlecony_o", "test_o",
                        "test_ok", "test_opis", "odczyt_zlecony_o", "odczyt_o", "odczyt_ok",
                        "odczyt_blad", "odczyt_liczby")},
                )
                db.add(nowe)
                db.flush()
                db.execute(update(models.NutanixObiekt).where(
                    models.NutanixObiekt.czytnik_id == stary.asset_id,
                    models.NutanixObiekt.dostawca == dostawca,
                    models.NutanixObiekt.polaczenie_id.is_(None),
                ).values(polaczenie_id=nowe.id))
                db.delete(stary)
                log.info("wirtualizacja: przeniesiono konfiguracje %s agenta %s", dostawca, stary.asset_id)


def _popraw_rodzaje_relacji() -> None:
    """Warunek na rodzaj relacji zgodny z models.RELATION_KINDS.

    create_all nie zmienia ograniczeń istniejącej tabeli, więc baza sprzed
    nowego rodzaju (np. cluster_storage: region OpenStacka -> klaster Ceph)
    odrzucałaby go błędem naruszenia warunku. Wymieniamy warunek, gdy nie
    obejmuje któregoś rodzaju.
    """
    from sqlalchemy import inspect, text

    from . import models

    inspector = inspect(engine)
    if "asset_relations" not in set(inspector.get_table_names()):
        return
    obecny = next((w.get("sqltext") or "" for w in inspector.get_check_constraints("asset_relations")
                   if w["name"] == "ck_relation_kind"), "")
    if all(f"'{k}'" in obecny for k in models.RELATION_KINDS):
        return
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE asset_relations DROP CONSTRAINT IF EXISTS ck_relation_kind"))
        conn.execute(text(f"ALTER TABLE asset_relations ADD CONSTRAINT ck_relation_kind "
                          f"CHECK ({models.WARUNEK_RODZAJU_RELACJI})"))
    log.info("relacje: warunek rodzaju obejmuje teraz %s", ", ".join(models.RELATION_KINDS))


def _poszerz_wektory_cvss() -> None:
    """Wektory CVSS 4.0 bywają dłuższe niż 128 znaków.

    Kolumny miały 128 znaków, co wystarczało na CVSS 3.1, ale ocena w wersji
    4.0 z NVD przerywała zapis całego przebiegu ("value too long"). Poszerzenie
    varchar w Postgresie nie przepisuje danych.
    """
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    tabele = set(inspector.get_table_names())
    for tabela, kolumna in (("cve_scores", "vector"), ("cve_ubuntu", "vector"),
                            ("cve_entries", "cvss_vector")):
        if tabela not in tabele:
            continue
        for opis in inspector.get_columns(tabela):
            if opis["name"] == kolumna and (getattr(opis["type"], "length", None) or 0) < 512:
                with engine.begin() as conn:
                    conn.execute(text(
                        f"ALTER TABLE {tabela} ALTER COLUMN {kolumna} TYPE VARCHAR(512)"))
                log.info("poszerzono kolumnę %s.%s do 512 znaków", tabela, kolumna)
