"""Model danych CMDB.

Zasada: wszystko co przysyła agent lądujemy w JSON (payload snapshotu).
Do kolumn relacyjnych wyciągamy tylko to, po czym filtrujemy/sortujemy w UI.
Każda tabela z danymi klienta niesie tenant_id - izolacja firm jest wymuszana
na poziomie zapytań (patrz services/scoping.py).
"""
from __future__ import annotations

import uuid
from datetime import date, datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, TSVECTOR
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

# Raporty agentów trzymamy w JSONB - binarnej postaci Postgresa, po której da
# się szukać i która da się zaindeksować (indeksy GIN zakłada db.py).
JSONType = JSONB()


# Cykl życia zasobu. Wycofanie jest decyzja człowieka i zostaje w bazie
# razem z całą historią - zasób znika z domyślnych list, ale nie z systemu.
LIFECYCLE_AKTYWNY = "aktywny"
LIFECYCLE_WYCOFANY = "wycofany"
LIFECYCLE_WSZYSTKIE = (LIFECYCLE_AKTYWNY, LIFECYCLE_WYCOFANY)


# Skąd wzięły się dane zasobu. Agent nie zaloguje się do drukarki ani do
# switcha, więc taki sprzęt wpisuje człowiek - i te wpisy trzeba odróżnić,
# bo nie wolno ich oceniać miara "od kiedy nie było kontaktu".
ZRODLO_AGENT = "agent"
ZRODLO_RECZNE = "reczne"
# Klaster, host albo maszyna wirtualna odczytana z Nutanix Prism Central.
# Nie ma własnego agenta, więc tak jak wpis ręczny nie podlega ocenie
# "bez kontaktu" - ale też nie jest do ręcznej edycji, bo nadpisałby ją
# kolejny odczyt.
ZRODLO_NUTANIX = "nutanix"
# To samo dla VMware vCenter, OpenStacka i Proxmox VE.
ZRODLO_VMWARE = "vmware"
ZRODLO_OPENSTACK = "openstack"
ZRODLO_PROXMOX = "proxmox"
# Klaster Ceph odczytany z Ceph Dashboard - pamięć masowa, nie wirtualizacja,
# ale ta sama droga odczytu (konfiguracja połączenia, test, odczyt agenta).
ZRODLO_CEPH = "ceph"
# Serwer z Dell OpenManage Enterprise, którego nie ma jeszcze w ewidencji. Serwer,
# który już jest (ten sam Service Tag), dostaje dane OME na swojej karcie.
ZRODLO_OME = "ome"
# Klaster NetApp ONTAP - pamięć masowa, jak Ceph.
ZRODLO_NETAPP = "netapp"
ZRODLA_WIRTUALIZACJI = (ZRODLO_NUTANIX, ZRODLO_VMWARE, ZRODLO_OPENSTACK, ZRODLO_PROXMOX, ZRODLO_CEPH, ZRODLO_OME,
                        ZRODLO_NETAPP)

# Rodzaj sprzętu. Maszyny z agentem są komputerami; resztę wybiera człowiek.
TYP_KOMPUTER = "komputer"
TYPY_SPRZETU: dict[str, str] = {
    TYP_KOMPUTER: "Komputer / serwer",
    "siec": "Sprzęt sieciowy",
    "drukarka": "Drukarka / skaner",
    "monitor": "Monitor",
    "telefon": "Telefon / tablet",
    "inne": "Inne",
    "vm": "Maszyna wirtualna",
    "host": "Host wirtualizacji",
    "klaster": "Klaster",
    "magazyn": "Pamięć masowa",
    "aplikacja": "Aplikacja",
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime | None) -> datetime | None:
    """Normalizuje date do UTC-aware.

    Baza oddaje daty ze strefą, ale do porównań trafiają też daty z raportów
    agenta - a te są napisami ISO i bywają bez strefy. Porównanie daty ze
    strefą z datą bez strefy rzuca TypeError, więc wszystkie porównania
    w kodzie Pythona przepuszczamy przez tę funkcję.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    """Firma / klient. Korzeń izolacji danych."""

    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    # Ustawienia firmowe. Puste znaczy "jak w konfiguracji serwera" - firmy
    # różnią się charakterem: flota laptopów bywa offline tygodniami, a
    # serwerownia odzywa się co godzinę i tydzień ciszy to awaria.
    report_interval_seconds: Mapped[int | None] = mapped_column(Integer)
    stale_after_hours: Mapped[int | None] = mapped_column(Integer)
    snapshot_retention: Mapped[int | None] = mapped_column(Integer)
    notes: Mapped[str | None] = mapped_column(Text)
    # Czy w tej firmie wolno logować się kontem lokalnym (hasło w CMDB).
    # Firma z własnym AD może to wyłączyć - wtedy jedyna droga jest katalog,
    # a osoba usunięta z AD nie ma już zapasowego hasła w CMDB. Superadmin,
    # audytor i technicy nie należą do firmy, więc ich to nie dotyczy.
    logowanie_lokalne: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # Konta lokalne tej firmy muszą mieć weryfikacje dwuetapowa (TOTP).
    # Kto jej nie ma, ustawia ją przy najbliższym logowaniu.
    wymagaj_mfa: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Biometria w aplikacji Android: "dozwolona", "wymagana" albo "wylaczona".
    biometria: Mapped[str] = mapped_column(String(16), default="dozwolona", nullable=False)
    # Co ile dni pełne logowanie (haslo/AD) mimo biometrii.
    biometria_dni: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    # Czy PIN/wzor telefonu może zastąpić odcisk palca.
    biometria_pin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Po ilu minutach w tle aplikacja prosi o ponowne potwierdzenie.
    blokada_aplikacji_minut: Mapped[int] = mapped_column(Integer, default=5, nullable=False)

    assets: Mapped[list["Asset"]] = relationship(back_populates="tenant")


ZRODLO_LOKALNE = "lokalne"
ZRODLO_AD = "ad"

# Hasło-atrapa kont, które nie logują się hasłem CMDB. Nie jest poprawnym
# skrótem Argon2, więc żadne hasło do niego nie pasuje.
HASLO_NIEUZYWANE = "!"


class PortalUser(Base):
    """Użytkownik panelu WWW. Zwykły user widzi tylko swoją firmę."""

    __tablename__ = "portal_users"
    __table_args__ = (UniqueConstraint("email", name="uq_portal_user_email"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=True, index=True
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str | None] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    session_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    # admin  - może zarządzać tokenami, opiekunami i użytkownikami swojej firmy
    # viewer - tylko odczyt
    role: Mapped[str] = mapped_column(String(20), default="viewer", nullable=False)
    # superadmin nie należy do żadnej firmy i widzi wszystkie
    is_superadmin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Audytor: widzi wszystkie firmy, ale nie może zmienić w nich niczego.
    # Osobna flaga, a nie rola "viewer" bez tenanta - rola opisuje uprawnienia
    # WEWNĄTRZ firmy, a to jest uprawnienie do przekraczania jej granicy.
    is_global_viewer: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Skąd pochodzi tożsamość konta: "lokalne" (hasło w CMDB) albo "ad"
    # (katalog LDAP/AD). Konto z katalogu ma hasło-atrapę - sprawdza je AD,
    # a jego uprawnienia wynikają z grup i nadpisuje je każda synchronizacja.
    zrodlo: Mapped[str] = mapped_column(String(16), default=ZRODLO_LOKALNE, nullable=False)
    katalog_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("katalogi.id", ondelete="SET NULL"), index=True
    )
    # Stały identyfikator w katalogu (objectGUID). Po nim, a nie po adresie
    # e-mail, łączymy konto z osobą: adres się zmienia, GUID nie.
    zewnetrzny_id: Mapped[str | None] = mapped_column(String(64), index=True)
    # Grupy, z których wynika obecna rola - do pokazania w panelu, skąd
    # ktoś ma dostęp.
    uprawnienia_z: Mapped[list | None] = mapped_column(JSONType)
    ostatnia_synchronizacja: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Wyłączenie przez superadmina. Synchronizacja z AD przywraca dostęp
    # kontom, które sama wyłączyła - ręcznie wyłączonego nie ruszy.
    wylaczone_recznie: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Weryfikacja dwuetapowa kont lokalnych: sekret TOTP zaszyfrowany (trzeba
    # go odczytać, żeby policzyć kod) i numer ostatnio użytego okna czasu -
    # ten sam kod nie przejdzie drugi raz.
    totp_szyfr: Mapped[str | None] = mapped_column(Text)
    totp_wlaczone: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    totp_ostatni_krok: Mapped[int | None] = mapped_column(Integer)

    tenant: Mapped[Tenant | None] = relationship()

    @property
    def z_katalogu(self) -> bool:
        return self.zrodlo == ZRODLO_AD


class EnrollmentToken(Base):
    """Token rejestracyjny wydawany firmie.

    Agent używa go WYŁĄCZNIE przy pierwszym uruchomieniu (enrollment), po czym
    dostaje własne, indywidualne poświadczenie (AgentCredential). Dzięki temu
    wyciek z jednej maszyny nie kompromituje całej firmy.
    W bazie trzymamy wyłącznie skrót SHA-256 - wartość jawna pokazujemy raz.
    """

    __tablename__ = "enrollment_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    prefix: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    use_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(255))

    tenant: Mapped[Tenant] = relationship()

    @property
    def is_usable(self) -> bool:
        if self.revoked_at is not None:
            return False
        expires_at = as_utc(self.expires_at)
        if expires_at is not None and expires_at < utcnow():
            return False
        return True


class GlobalAgentTarget(Base):
    """Wersja agenta uznana za oficjalna - dla firm bez własnego ustawienia.

    Osobna tabela zamiast znacznika na wydaniu, bo warunek "tylko jedna
    oficjalna na system" musi być niemożliwy do złamania. Znacznik trzeba by
    pilnować kodem, a błąd w tym miejscu po cichu psułby rozstrzyganie dla
    wszystkich firm naraz. UNIQUE(os_family) załatwia to strukturalnie.
    """

    __tablename__ = "global_agent_targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    os_family: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    release_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_releases.id", ondelete="CASCADE"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_by: Mapped[str | None] = mapped_column(String(255))


class TenantAgentTarget(Base):
    """Wersja agenta oczekiwana w danej firmie, osobno dla każdego systemu.

    Pojedyncza maszyna może mieć własne ustawienie, które ma pierwszeństwo -
    pozwala to wypchnąć nową wersję na kilka maszyn testowych, nie ruszając
    reszty floty.
    """

    __tablename__ = "tenant_agent_targets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "os_family", name="uq_target_tenant_os"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    os_family: Mapped[str] = mapped_column(String(32), nullable=False)
    release_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_releases.id", ondelete="CASCADE"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_by: Mapped[str | None] = mapped_column(String(255))


# Słowniki firmowe. Kategoria jest zamknięta, wartości otwarte - działów
# i lokalizacji nie da się przewidzieć, ale ich lista musi być skończona,
# żeby "Ksiegowosc", "ksiegowosc" i "Księgowość" nie były trzema działami.
KATEGORIE_SLOWNIKA: dict[str, str] = {
    # Osoby są słownikiem jak każdy inny: ta sama karta, te same pola opisane
    # schematem, ta sama zasada uzupełniania. Wcześniej miały własną tabelę
    # i własny formularz, więc te same pojęcia działały w dwóch miejscach
    # inaczej - a dodanie osobie pola wymagało migracji.
    "osoba": "Osoby",
    "lokalizacja": "Lokalizacje",
    "dzial": "Działy",
    "dostawca": "Dostawcy",
    # Rodzaje sprzętu też są słownikiem: firma dokłada "Projektor" albo "UPS"
    # bez czekania na wydanie serwera. Każdy rodzaj niesie przy tym własny
    # zestaw pól - inne dla monitora, inne dla przełącznika.
    "rodzaj": "Rodzaje sprzętu",
}


class WpisSlownika(Base):
    """Jedna wartość słownika firmowego (dział, lokalizacja, dostawca).

    Słownik nie ogranicza tego, co można wpisać - każda nowa wartość wpisana
    w formularzu od razu do niego trafia. Służy do podpowiadania już używanych
    nazw, żeby literówka nie tworzyła drugiego "magazynu".

    Klucz unikalności liczymy z wartości znormalizowanej (małe litery, bez
    zbędnych spacji), a pokazujemy wersje wpisana przez człowieka.
    """

    __tablename__ = "slowniki"
    __table_args__ = (
        UniqueConstraint("tenant_id", "kategoria", "klucz", name="uq_slownik_wartosc"),
        Index("ix_slownik_tenant_kategoria", "tenant_id", "kategoria"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kategoria: Mapped[str] = mapped_column(String(32), nullable=False)
    wartosc: Mapped[str] = mapped_column(String(200), nullable=False)
    klucz: Mapped[str] = mapped_column(String(200), nullable=False)
    # Wartości pól opisanych schematem firmy. Kolumna zamiast osobnej tabeli
    # wartości: wzorzec encja-atrybut-wartosc wygląda elegancko i zamienia
    # każde pytanie w łańcuch złączeń. Tu wystarczy zwykły WHERE po indeksie.
    atrybuty: Mapped[dict | None] = mapped_column(JSONType, default=dict)
    utworzony: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    utworzyl: Mapped[str | None] = mapped_column(String(255))


class SchematSlownika(Base):
    """Jakie pola ma wpis słownika w TEJ firmie.

    Schemat jest danymi, nie kolumnami - dodanie atrybutu to zapis wiersza,
    a nie migracja i wydanie serwera. Firma dostaje kopie wzorca przy pierwszym
    użyciu i od tej chwili schemat należy wyłącznie do niej.
    """

    __tablename__ = "schematy_slownikow"
    __table_args__ = (
        UniqueConstraint("tenant_id", "kategoria", "rodzaj", name="uq_schemat_kategoria_rodzaj"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kategoria: Mapped[str] = mapped_column(String(32), nullable=False)
    # Dla kategorii "sprzet" wskazuje rodzaj, którego dotyczy zestaw pól.
    # Pusty ciąg dla schematów słownikowych - kolumna wchodzi w klucz
    # unikalności, a NULL nie porównuje się sam ze sobą.
    rodzaj: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    definicja: Mapped[dict] = mapped_column(JSONType, nullable=False)
    zmieniony: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    zmienil: Mapped[str | None] = mapped_column(String(255))

    tenant: Mapped[Tenant] = relationship()


class Asset(Base):
    """Maszyna (serwer/stacja). Kolumny = pola po których filtrujemy w UI."""

    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "machine_id", name="uq_asset_tenant_machine"),
        Index("ix_asset_tenant_lastseen", "tenant_id", "last_seen"),
        Index("ix_asset_tenant_hostname", "tenant_id", "hostname"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Stabilny identyfikator maszyny liczony przez agenta (UUID płyty / machine-id).
    machine_id: Mapped[str] = mapped_column(String(128), nullable=False)

    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    fqdn: Mapped[str | None] = mapped_column(String(255))
    domain: Mapped[str | None] = mapped_column(String(255))
    os_family: Mapped[str | None] = mapped_column(String(32), index=True)
    arch: Mapped[str | None] = mapped_column(String(16), index=True)
    os_name: Mapped[str | None] = mapped_column(String(200))
    os_version: Mapped[str | None] = mapped_column(String(100))
    manufacturer: Mapped[str | None] = mapped_column(String(200))
    model: Mapped[str | None] = mapped_column(String(200))
    serial_number: Mapped[str | None] = mapped_column(String(128), index=True)
    primary_ip: Mapped[str | None] = mapped_column(String(64))
    agent_version: Mapped[str | None] = mapped_column(String(32))
    enrollment_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Rodzaj sprzętu i sposób, w jaki trafił do bazy. Zasób wpisany ręcznie
    # (drukarka, switch) nie ma agenta i nigdy się nie odezwie - bez tego
    # rozróżnienia każdy taki wpis trafiałby na listę "bez kontaktu".
    typ: Mapped[str] = mapped_column(String(32), nullable=False, default=TYP_KOMPUTER, index=True)
    zrodlo: Mapped[str] = mapped_column(String(16), nullable=False, default=ZRODLO_AGENT, index=True)

    owner_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("slowniki.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Opiekun odpowiada za sprzęt, użytkownik przy nim siedzi - to często dwie
    # różne osoby (laptop prezesa ma opiekuna w IT). Obie wskazują na te sama
    # listę osób, bo to ten sam katalog ludzi w firmie.
    uzytkownik_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("slowniki.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Gdzie sprzęt fizycznie stoi. Agent tego nie wie - wpisuje człowiek,
    # a podpowiedzi biorą się ze słownika lokalizacji firmy.
    lokalizacja_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("slowniki.id", ondelete="SET NULL"), index=True
    )
    # Miejsce WEWNĄTRZ lokalizacji należy do sprzętu, nie do adresu: dwie
    # maszyny pod tym samym adresem stoją w innych pomieszczeniach.
    miejsce: Mapped[str | None] = mapped_column(String(200))
    # Rola maszyny wpisywana ręcznie w panelu (np. "serwer plików", "laptop księgowość").
    role_label: Mapped[str | None] = mapped_column(String(200))
    tags: Mapped[list | None] = mapped_column(JSONType, default=list)

    # Skrócone podsumowanie do listy (cpu/ram/dyski) - żeby nie czytać całego payloadu.
    facts: Mapped[dict | None] = mapped_column(JSONType, default=dict)
    # Pola właściwe dla RODZAJU sprzętu: przekątna monitora, liczba portów
    # przełącznika, licznik wydruków. Opisuje je schemat przypięty do rodzaju,
    # więc dołożenie pola jest zapisem, a nie migracja.
    atrybuty: Mapped[dict | None] = mapped_column(JSONType, default=dict)

    # Aktualizacja agenta: ustawienie na maszynie ma pierwszeństwo przed firmowym.
    target_release_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("agent_releases.id", ondelete="SET NULL")
    )
    upgrade_status: Mapped[str | None] = mapped_column(String(20))
    upgrade_detail: Mapped[str | None] = mapped_column(Text)
    upgrade_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_change_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Cykl życia zasobu: decyzja człowieka, a nie stan wyliczany.
    # "Bez kontaktu" celowo NIE jest tu zapisywane - wynika z last_seen
    # w chwili patrzenia. Zapisane po godzinie byłoby już nieprawdziwe
    # i wymagałoby zadania, które je odświeża.
    # --- zakup i gwarancja ---
    # Wpisywane ręcznie: agent nie ma skąd znać daty zakupu ani warunków
    # umowy. Data końca gwarancji jest tu najważniejsza - to na niej opiera
    # się raport o wygasającym wsparciu.
    purchase_date: Mapped[date | None] = mapped_column(Date)
    warranty_until: Mapped[date | None] = mapped_column(Date, index=True)
    dostawca_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("slowniki.id", ondelete="SET NULL"), index=True
    )
    purchase_price: Mapped[float | None] = mapped_column(Float)
    purchase_currency: Mapped[str | None] = mapped_column(String(8))
    invoice_number: Mapped[str | None] = mapped_column(String(120))
    support_contract: Mapped[str | None] = mapped_column(String(200))
    purchase_notes: Mapped[str | None] = mapped_column(Text)

    lifecycle: Mapped[str] = mapped_column(
        String(20), nullable=False, default=LIFECYCLE_AKTYWNY, index=True
    )
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retired_by: Mapped[str | None] = mapped_column(String(255))
    retired_reason: Mapped[str | None] = mapped_column(Text)

    # Zastąpione przez lifecycle. Kolumna zostaje, bo istniejące bazy mają ją
    # jako NOT NULL bez wartości domyślnej po stronie silnika - usunięcie
    # z modelu zepsułoby wstawianie nowych wierszy.
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    tenant: Mapped[Tenant] = relationship(back_populates="assets")
    # Dwa klucze obce do tej samej tabeli - SQLAlchemy nie zgadnie, który
    # należy do której relacji, więc wskazujemy je jawnie.
    owner: Mapped["WpisSlownika | None"] = relationship(foreign_keys=[owner_id])
    uzytkownik: Mapped["WpisSlownika | None"] = relationship(foreign_keys=[uzytkownik_id])
    # Wpisy słownika jako obiekty, nie napisy: dopiero przez nie widać telefon
    # dostawcy czy adres lokalizacji.
    lokalizacja: Mapped["WpisSlownika | None"] = relationship(foreign_keys=[lokalizacja_id])
    dostawca: Mapped["WpisSlownika | None"] = relationship(foreign_keys=[dostawca_id])
    snapshots: Mapped[list["InventorySnapshot"]] = relationship(
        back_populates="asset", cascade="all, delete-orphan", order_by="InventorySnapshot.collected_at.desc()"
    )


class AssetCurrentReport(Base):
    """Ostatni pełny odczyt, niezależny od historii zmian konfiguracji."""
    __tablename__ = "asset_current_reports"
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    payload: Mapped[dict] = mapped_column(JSONType, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class ReportReceipt(Base):
    """Idempotencja także dla raportów bez zmiany i po retencji snapshotów."""
    __tablename__ = "report_receipts"
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)
    report_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


RELATION_KINDS = {
    "vm_host": "VM → host",
    "host_cluster": "Host → klaster",
    "application_server": "Aplikacja → serwer",
    # Klaster (np. region OpenStacka) trzyma dane w pamięci masowej (np. Ceph).
    "cluster_storage": "Klaster → pamięć masowa",
}
# Warunek bazy na rodzaj relacji - z tej samej listy, żeby nie rozjechały się.
WARUNEK_RODZAJU_RELACJI = "kind IN (" + ", ".join(f"'{k}'" for k in RELATION_KINDS) + ")"


class AssetRelation(Base):
    __tablename__ = "asset_relations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "source_id", "target_id", "kind", name="uq_asset_relation"),
        CheckConstraint("source_id <> target_id", name="ck_relation_not_self"),
        CheckConstraint(WARUNEK_RODZAJU_RELACJI, name="ck_relation_kind"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_by: Mapped[str | None] = mapped_column(String(255))
    source: Mapped[Asset] = relationship(foreign_keys=[source_id])
    target: Mapped[Asset] = relationship(foreign_keys=[target_id])


class AgentCredential(Base):
    """Indywidualne poświadczenie agenta wydane po enrollmencie."""

    __tablename__ = "agent_credentials"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    enrollment_token_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("enrollment_tokens.id", ondelete="SET NULL")
    )
    prefix: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_ip: Mapped[str | None] = mapped_column(String(64))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    asset: Mapped[Asset] = relationship()

    @property
    def is_usable(self) -> bool:
        return self.revoked_at is None


class InventorySnapshot(Base):
    """Pełny raport agenta w postaci JSON - źródło prawdy o stanie maszyny."""

    __tablename__ = "inventory_snapshots"
    __table_args__ = (
        Index("ix_snapshot_asset_collected", "asset_id", "collected_at"),
        Index("ix_snapshot_tenant_collected", "tenant_id", "collected_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    schema_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Skrót payloadu - identyczny raport nie tworzy nowego wiersza.
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    payload: Mapped[dict] = mapped_column(JSONType, nullable=False)

    asset: Mapped[Asset] = relationship(back_populates="snapshots")


class AgentRelease(Base):
    """Wersja agenta wgrana przez superadmina, gotowa do rozesłania.

    Sam plik leży na dysku serwera (katalog z konfiguracji), w bazie trzymamy
    metadane i skrót. Skrót jest tu kluczowy: agent porównuje go po pobraniu
    i odmawia podmiany, jeśli się nie zgadza. Bez tego kanał aktualizacji
    byłby po prostu zdalnym uruchamianiem dowolnego kodu na każdej maszynie.
    """

    __tablename__ = "agent_releases"
    __table_args__ = (
        UniqueConstraint("version", "os_family", "arch", name="uq_release_version_os_arch"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    version: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    # Agent jest budowany osobno dla każdego systemu - plik dla Windows nie
    # uruchomi się na Linuksie i odwrotnie. Wersja bez tego rozróżnienia
    # pozwalałaby wysłać maszynie plik, którego nie ma jak wykonać.
    os_family: Mapped[str] = mapped_column(String(32), nullable=False, default="windows", index=True)
    # Rodzina systemu nie wystarcza: ELF dla x86-64 i dla ARM64 to oba "linux",
    # a plik zbudowany dla jednej architektury nie uruchomi się na drugiej.
    # Odczytywane z nagłówka pliku, nie z deklaracji wgrywającego.
    arch: Mapped[str] = mapped_column(String(16), nullable=False, default="x86_64", index=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    # Nazwa pliku w magazynie serwera (skrót + rozszerzenie).
    storage_name: Mapped[str] = mapped_column(String(128), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)
    # Podpisany, uporządkowany opis zmian z manifestu CI. Nie jest generowany
    # z przypadkowej listy wszystkich commitów serwera.
    changelog: Mapped[list | None] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_by: Mapped[str | None] = mapped_column(String(255))


    provenance: Mapped[ReleaseProvenance | None] = relationship(
        "ReleaseProvenance", lazy="joined", uselist=False, passive_deletes="all")


class ReleaseProvenance(Base):
    """Signed evidence and import tombstone. Never just a trusted boolean."""
    __tablename__ = "release_provenance"
    __table_args__ = (UniqueConstraint("repository", "tag", "kind", name="uq_release_import_source"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    release_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("agent_releases.id", ondelete="SET NULL"), unique=True)
    repository: Mapped[str] = mapped_column(String(255))
    tag: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(16))
    envelope: Mapped[dict] = mapped_column(JSONType)
    setup_storage_name: Mapped[str | None] = mapped_column(String(128))
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ReleaseImportStatus(Base):
    __tablename__ = "release_import_status"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    last_attempt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    state: Mapped[str] = mapped_column(String(32), default="waiting")
    detail: Mapped[str | None] = mapped_column(Text)
    next_page: Mapped[int] = mapped_column(Integer, default=2)


class AgentUpgradeLog(Base):
    """Ślad każdej próby aktualizacji - kto zlecił, co się stało na maszynie."""

    __tablename__ = "agent_upgrade_log"
    __table_args__ = (Index("ix_upgrade_tenant_created", "tenant_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    release_id: Mapped[str | None] = mapped_column(String(36))
    from_version: Mapped[str | None] = mapped_column(String(32))
    to_version: Mapped[str | None] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(20), nullable=False)  # zlecona|pobrana|ok|blad
    detail: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AssetChange(Base):
    """Pojedyncza zmiana wykryta między dwoma raportami maszyny.

    Różnice zapisujemy, zamiast liczyć je na żądanie. Inaczej pytanie
    "gdzie w zeszłym miesiącu doszło konto administratora" wymagałoby
    wczytania i porównania każdej pary raportów w całej flocie; tutaj jest
    to jedno zapytanie po indeksie.

    Wpisy powstają tylko przy realnej zmianie - raport identyczny z poprzednim
    jest odrzucany wcześniej przez deduplikacje, więc tabela rośnie w tempie
    zmian, a nie w tempie raportowania.
    """

    __tablename__ = "asset_changes"
    __table_args__ = (
        Index("ix_change_tenant_time", "tenant_id", "occurred_at"),
        Index("ix_change_asset_time", "asset_id", "occurred_at"),
        Index("ix_change_kategoria", "tenant_id", "category"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    snapshot_id: Mapped[str | None] = mapped_column(String(36))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    # hardware | software | users | network | os
    category: Mapped[str] = mapped_column(String(20), nullable=False)
    # dodano | usunięto | zmieniono
    action: Mapped[str] = mapped_column(String(20), nullable=False)
    # Ścieżka w raporcie, np. "software.packages" - do filtrowania.
    path: Mapped[str] = mapped_column(String(120), nullable=False)
    # Czytelny opis, np. "7-Zip 23.01" albo "NEWNODE\nowy_admin".
    label: Mapped[str] = mapped_column(String(400), nullable=False)
    old_value: Mapped[str | None] = mapped_column(Text)
    new_value: Mapped[str | None] = mapped_column(Text)


class AuditLog(Base):
    """Ślad audytowy operacji wrażliwych (tokeny, logowania, zmiany właściciela)."""

    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_tenant_created", "tenant_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str | None] = mapped_column(String(36), index=True)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str | None] = mapped_column(String(255))
    detail: Mapped[dict | None] = mapped_column(JSONType)
    ip: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


# --- podatności -------------------------------------------------------------

class CveFeed(Base):
    """Stan kanału danych o podatnościach.

    Wiek danych jest częścią wyniku, dokładnie tak samo jak przy brakujących
    aktualizacjach. "Brak znanych podatności" według kanału sprzed trzech
    miesięcy nie znaczy "maszyna bezpieczna" - znaczy "nie wiemy". Bez tego
    zapisu nie dałoby się tego rozróżnić.
    """

    __tablename__ = "cve_feeds"
    __table_args__ = (UniqueConstraint("source", "release", name="uq_cve_feed_source_release"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    # "debian", "ubuntu" albo "msrc".
    source: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    # Nazwa kodowa wydania ("bookworm", "jammy") albo "windows" dla MSRC.
    release: Mapped[str] = mapped_column(String(64), nullable=False)
    fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    entries: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # "ok" albo "blad" - pobranie mogło się nie udać, a stare dane zostają.
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ok")
    detail: Mapped[str | None] = mapped_column(Text)
    # Znacznik wersji pobranego pliku ("v2|ETag|Last-Modified"). Przy kolejnym
    # odświeżeniu serwer pyta, czy plik się zmienił, i przy odpowiedzi 304 nie
    # pobiera ani nie przetwarza go ponownie. Pierwszy człon to wersja odczytu
    # po naszej stronie - zmiana sposobu czytania kanału wymusza pełne pobranie.
    walidator: Mapped[str | None] = mapped_column(String(512))


class CveEntry(Base):
    """Pojedyncze "pakiet P w wydaniu W jest podatny na C poniżej wersji V".

    Klucz jest po pakiecie ŹRÓDŁOWYM, bo tak indeksują dane dystrybucje.
    Zainstalowane są pakiety binarne, więc agent podaje jedno i drugie.
    """

    __tablename__ = "cve_entries"
    __table_args__ = (
        Index("ix_cve_lookup", "source", "release", "package"),
        UniqueConstraint("source", "release", "package", "cve", name="uq_cve_entry"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    release: Mapped[str] = mapped_column(String(64), nullable=False)
    package: Mapped[str] = mapped_column(String(255), nullable=False)
    cve: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    # Wersja, w której lukę naprawiono. Puste znaczy, że poprawki jeszcze nie
    # ma - wtedy podatna jest każda zainstalowana wersja.
    fixed_version: Mapped[str | None] = mapped_column(String(128))
    # "resolved" (jest poprawka) albo "open" (nie ma jeszcze poprawki).
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="resolved")
    severity: Mapped[str | None] = mapped_column(String(32))
    # Powód, dla którego dystrybucja nie wyda poprawki - najczęściej
    # "Minor issue". Takie wpisy są prawdziwe, ale nie są do zrobienia:
    # zmieszane z resztą utopiłyby to, na co administrator może zareagować.
    no_fix_reason: Mapped[str | None] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    # Ocena CVSS podana przez samą dystrybucję (Red Hat ma ją w OVAL). Używana,
    # gdy NVD jeszcze nie ocenił luki.
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None] = mapped_column(String(512))
    # Słabości (CWE) wskazane przez dystrybucje, np. "CWE-787,CWE-20".
    cwe: Mapped[str | None] = mapped_column(String(255))


class CweEntry(Base):
    """Opis słabości z katalogu MITRE CWE - do okna szczegółów podatności.

    NVD mówi tylko "CWE-787". Co to znaczy i czym grozi (naruszenie pamięci,
    wykonanie kodu, odmowa usługi) opisuje katalog MITRE; te same treści
    pokazują strony Red Hata w sekcji "Understanding the Weakness".
    """

    __tablename__ = "cwe_entries"

    id: Mapped[str] = mapped_column(String(16), primary_key=True)   # "787"
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    # [{"scopes": ["Integrity"], "impacts": ["Modify Memory"], "note": "..."}]
    consequences: Mapped[list | None] = mapped_column(JSONType)


class CveSyncStatus(Base):
    """Stan pobierania danych o podatnościach w tle - jeden wiersz (id=1).

    Pobieranie ocen bez klucza NVD trwa kilkadziesiąt minut, więc nie może
    wisieć na żądaniu HTTP (nginx przerywał je po minucie). Panel czyta stąd,
    co się dzieje i jak daleko doszło.
    """

    __tablename__ = "cve_sync_status"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="idle")
    phase: Mapped[str | None] = mapped_column(String(64))
    done: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    detail: Mapped[str | None] = mapped_column(Text)


class CveUbuntu(Base):
    """Ocena podatności według Ubuntu: priorytet i CVSS z ubuntu.com.

    NVD ocenia świeże CVE z opóźnieniem tygodni, a Ubuntu ma ocenę CVSS
    i własny priorytet ("Medium") zwykle od dnia publikacji. Priorytet Ubuntu
    uwzględnia to, jak luka dotyka ICH pakietów - bywa niższy niż CVSS, bo
    np. podatna funkcja jest w Ubuntu wyłączona.
    """

    __tablename__ = "cve_ubuntu"

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    # Pusty napis: Ubuntu nie zna tego CVE (żeby nie pytać w kółko).
    priority: Mapped[str | None] = mapped_column(String(32))
    base_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str | None] = mapped_column(String(16))
    vector: Mapped[str | None] = mapped_column(String(512))
    summary: Mapped[str | None] = mapped_column(Text)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CveScore(Base):
    """Ocena CVSS pojedynczej podatności.

    Dane dystrybucji mówią, czy pakiet jest podatny, ale nie podają wagi w skali
    CVSS - Debian ma własną skalę "urgency", Ubuntu nie podaje żadnej. Ocena
    pochodzi więc z NVD i jest tu buforowana na stale: dla wydanego CVE zmienia
    się rzadko, a limit zapytań do NVD wynosi 5 na 30 sekund.

    Pobieramy oceny wyłącznie dla podatności faktycznie dopasowanych do maszyn.
    Ściąganie ich dla całego kanału oznaczałoby dziesiątki tysięcy zapytań po to,
    by opisać luki, których u nikogo nie ma.
    """

    __tablename__ = "cve_scores"

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    base_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str | None] = mapped_column(String(16), index=True)
    vector: Mapped[str | None] = mapped_column(String(512))
    published: Mapped[str | None] = mapped_column(String(32))
    # Krotki opis luki z NVD (po angielsku) - żeby z listy było widać, czego
    # dotyczy, bez otwierania każdego CVE. Pusty napis: NVD opisu nie ma.
    summary: Mapped[str | None] = mapped_column(Text)
    # Słabości według NVD ("CWE-787,CWE-20"); pusty napis - NVD nie podał.
    cwe: Mapped[str | None] = mapped_column(String(255))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Pusty wynik też zapamiętujemy - inaczej przy każdym odświeżeniu pytalibyśmy
    # o te same CVE, których NVD nie zna (np. świeże, jeszcze nieopisane).
    found: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class BlokadaLogowania(Base):
    """Nieudane próby logowania do panelu i wynikająca z nich blokada.

    Trzymana w bazie, a nie w pamięci procesu, z dwóch powodów. Serwer
    produkcyjny działa w kilku procesach roboczych, więc licznik w pamięci
    dawałby tylokrotnie więcej prób, ile jest procesów. Po drugie restart
    serwera zerowałby go doszczętnie, a atakujący nie musi czekać na restart -
    wystarczy, że poczeka na wdrożenie.

    Klucz opisuje, czego dotyczy blokada: "konto:<email>" albo "ip:<adres>".
    Konto chroni hasło konkretnego użytkownika, adres - probe rozproszona
    po wielu kontach.
    """

    __tablename__ = "blokady_logowania"

    klucz: Mapped[str] = mapped_column(String(320), primary_key=True)
    licznik: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    blokada_do: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    ostatnia_proba: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class StatystykaRuchu(Base):
    """Zapytania do portalu zliczone w minutach i grupach adresów.

    Każdy proces roboczy liczy w pamięci i co pół minuty dopisuje swoje
    liczby do wiersza (minuta, grupa) - baza sumuje je sama, więc wynik jest
    wspólny dla wszystkich procesów. Pojedyncze zapytania nie są zapisywane:
    tabela rośnie o najwyżej kilka wierszy na minutę, niezależnie od ruchu.

    Czasy odpowiedzi są w przedziałach (do 50 ms, do 100 ms, ...), bo
    z przedziałów da się policzyć percentyl, a ze średniej nie - jedna
    minutowa odpowiedź ginie w tysiącu szybkich.
    """

    __tablename__ = "statystyki_ruchu"

    minuta: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    grupa: Mapped[str] = mapped_column(String(24), primary_key=True)
    liczba: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bledy_4xx: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bledy_5xx: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    suma_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    maks_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    # Liczba odpowiedzi w przedziałach czasu. Osobne kolumny, a nie lista,
    # bo dopisanie przy konflikcie klucza musi je zsumować w samej bazie.
    do_50: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    do_100: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    do_250: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    do_500: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    do_1000: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    do_2500: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    powyzej: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


# --- raporty i poczta -------------------------------------------------------

class UstawieniaPoczty(Base):
    """Poświadczenia SMTP jednej firmy.

    Każda firma wpisuje własne: raporty mają wychodzić z jej domeny i przez
    jej serwer, a nie przez wspólną skrzynkę operatora - inaczej wiadomości
    o jednej organizacji szłyby infrastruktura, do której ma dostęp inna.

    Hasło jest szyfrowane kluczem serwera. Musi być odwracalne, bo SMTP
    wymaga podania go przy każdym połączeniu - skrót tu nie wystarczy.
    """

    __tablename__ = "ustawienia_poczty"

    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True
    )
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=587)
    uzytkownik: Mapped[str | None] = mapped_column(String(255))
    haslo_szyfr: Mapped[str | None] = mapped_column(Text)
    # "starttls" (587), "ssl" (465) albo "brak" - serwery wewnętrzne bywają
    # bez szyfrowania, ale wtedy to świadomy wybór, a nie domysł.
    szyfrowanie: Mapped[str] = mapped_column(String(16), nullable=False, default="starttls")
    nadawca: Mapped[str] = mapped_column(String(320), nullable=False)
    nazwa_nadawcy: Mapped[str | None] = mapped_column(String(200))
    aktywne: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    ostatni_blad: Mapped[str | None] = mapped_column(Text)
    zaktualizowano: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )


class DefinicjaRaportu(Base):
    """Raport wysyłany cyklicznie do wskazanych adresatów.

    Firm może być kilkanaście, a każda chce czego innego - stąd definicja
    zamiast jednego raportu wbudowanego. Rodzaj określa, co raport zawiera,
    częstotliwość - jak często ma przyjść.
    """

    __tablename__ = "definicje_raportow"
    __table_args__ = (Index("ix_raport_tenant", "tenant_id", "aktywny"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    nazwa: Mapped[str] = mapped_column(String(200), nullable=False)
    # "podatnosci", "sprzet" albo "gwarancje".
    rodzaj: Mapped[str] = mapped_column(String(32), nullable=False)
    # "dziennie", "tygodniowo" albo "miesiecznie".
    czestotliwosc: Mapped[str] = mapped_column(String(16), nullable=False, default="tygodniowo")
    # Adresaci rozdzieleni przecinkiem albo średnikiem - rozbierane przy wysyłce.
    adresaci: Mapped[str] = mapped_column(Text, nullable=False)
    # Wysyłka poza firmę nie może być niespodzianką - włącza się ją jawnie
    # przy definicji raportu.
    do_dostawcow: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    aktywny: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Które atrybuty pokazać w tabeli. Puste = zestaw domyślny, żeby raport
    # dodany bez zastanowienia i tak był czytelny.
    kolumny: Mapped[list | None] = mapped_column(JSONType)
    # Kiedy raport ostatnio poszedł i z jakim skutkiem. Bez tego nie da się
    # odróżnić "jeszcze nie był wysyłany" od "wysyłka się nie udaje".
    ostatnia_wysylka: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ostatni_status: Mapped[str | None] = mapped_column(String(16))
    ostatni_blad: Mapped[str | None] = mapped_column(Text)
    utworzony: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    utworzyl: Mapped[str | None] = mapped_column(String(255))


class DiscoveryPolicy(Base):
    """Desired scan settings, writable only by CMDB administrators."""
    __tablename__ = "discovery_policies"
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    config: Mapped[dict] = mapped_column(JSONType, nullable=False)
    revision: Mapped[str] = mapped_column(String(36), nullable=False, default=new_id)
    updated_by: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class OdbiorFunkcjiAgenta(Base):
    """Którą wersję konfiguracji dodatkowej funkcji agent ostatnio pobrał.

    Zapis w panelu nie znaczy, że funkcja działa: serwer nie wola agenta,
    tylko czeka, aż ten sam przyjdzie po konfiguracje. Bez tego śladu
    "wlaczone" w panelu i "dziala" na maszynie były nie do odróżnienia -
    a różnica potrafi trwać godzinę albo, przy wyłączonej maszynie, zawsze.

    Wersja to znacznik treści wydanej agentowi (rewizja polityki albo skrót
    listy celów), więc porównanie z bieżącą mówi, czy zmiana już dotarła.
    """

    __tablename__ = "agent_odbior_funkcji"

    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True
    )
    funkcja: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    wersja: Mapped[str] = mapped_column(String(64), nullable=False)
    odebrano: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class _UstawieniaWirtualizacji:
    """Wspólne kolumny konfiguracji odczytu platformy wirtualizacji.

    Łączy się AGENT, nie serwer: to on stoi w sieci, w której jest Prism
    albo vCenter, a serwer CMDB nie musi jej widzieć. Hasło leży tu
    zaszyfrowane i trafia wyłącznie do tego agenta, w świeżej odpowiedzi
    ważnej 60 sekund.
    """

    wlaczona: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    adres: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    uzytkownik: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    haslo: Mapped[str | None] = mapped_column(Text)
    # Pusty = zaufane urzędy systemu maszyny z agentem (tak jest z firmowym
    # CA dodanym do systemu). Wyłączenia weryfikacji nie ma i nie będzie.
    ca_pem: Mapped[str | None] = mapped_column(Text)
    interwal_minut: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    revision: Mapped[str] = mapped_column(String(36), nullable=False, default=new_id)
    updated_by: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    # Test połączenia zleca panel, wykonuje agent przy najbliższym
    # sprawdzeniu konfiguracji.
    test_zlecony_o: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    test_o: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    test_ok: Mapped[bool | None] = mapped_column(Boolean)
    test_opis: Mapped[str | None] = mapped_column(Text)

    # "Odczytaj teraz" z panelu - agent robi pełny odczyt przy najbliższym
    # sprawdzeniu konfiguracji, nie czekając na swój odstęp.
    odczyt_zlecony_o: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    odczyt_o: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    odczyt_ok: Mapped[bool | None] = mapped_column(Boolean)
    odczyt_blad: Mapped[str | None] = mapped_column(Text)
    odczyt_liczby: Mapped[dict | None] = mapped_column(JSONType, default=dict)


class WirtualizacjaPolaczenie(_UstawieniaWirtualizacji, Base):
    """Jedno połączenie agenta z Prism Central, vCenter albo OpenStackiem.

    Agent może czytać dowolnie wiele platform obu rodzajów - każda ma
    własny adres, konto, test i odczyt. Zniknięcie obiektów ocenia się
    w obrębie połączenia, które je widziało.
    """

    __tablename__ = "wirtualizacja_polaczenia"
    __table_args__ = (Index("ix_wirt_polaczenie_asset", "asset_id", "dostawca"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    # nutanix | vmware | openstack | proxmox | ceph | ome | netapp
    dostawca: Mapped[str] = mapped_column(String(16), nullable=False)
    # Własna nazwa w panelu, np. "POD01"; pusta = adres.
    nazwa: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    utworzono: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    # Tylko OpenStack, logowanie hasłem: domena konta (pusta = "Default")
    # i projekt, w którym ma role. Pusty projekt = application credential.
    domena: Mapped[str | None] = mapped_column(String(255))
    projekt: Mapped[str | None] = mapped_column(String(255))
    # Tylko OpenStack: ręczne adresy Novy i Cindera zamiast tych z katalogu
    # usług (katalog bywa z nazwami, których agent nie rozwiązuje).
    adres_compute: Mapped[str | None] = mapped_column(String(255))
    adres_volumes: Mapped[str | None] = mapped_column(String(255))
    # Tylko OpenStack i Ceph: jawna zgoda na http - hasło i token idą wtedy
    # otwartym tekstem. Domyślnie wyłączona; https zawsze z weryfikacją certyfikatu.
    bez_tls: Mapped[bool | None] = mapped_column(Boolean)


class NutanixUstawienia(_UstawieniaWirtualizacji, Base):
    """Dawna konfiguracja (jedno połączenie na agenta) - tylko do przeniesienia
    do wirtualizacja_polaczenia przy starcie, patrz db._przenies_polaczenia_wirtualizacji.
    """

    __tablename__ = "nutanix_ustawienia"

    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True
    )
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )


class VmwareUstawienia(_UstawieniaWirtualizacji, Base):
    """Dawna konfiguracja vCenter - jak NutanixUstawienia, tylko do przeniesienia."""

    __tablename__ = "vmware_ustawienia"

    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True
    )
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )


class NutanixObiekt(Base):
    """Klaster, host albo VM widziana w Prism Central albo w vCenter.

    Nazwa tabeli została z pierwszej integracji; kolumna dostawca mówi, skąd
    obiekt pochodzi.

    asset_id wskazuje wpis w ewidencji. Dla VM z agentem to maszyna agenta -
    jedna karta z danymi z obu źródeł - a dla pozostałych wpis założony
    z odczytu (źródło "nutanix").
    """

    __tablename__ = "nutanix_obiekty"
    __table_args__ = (
        UniqueConstraint("tenant_id", "rodzaj", "ext_id", name="uq_nutanix_obiekt"),
        Index("ix_nutanix_obiekt_asset", "asset_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # nutanix | vmware | openstack | proxmox - identyfikatory VMware, OpenStacka
    # i Proxmoxa mają przedrostek adresu platformy, bo "vm-123" powtarza się
    # w każdym vCenter, "RegionOne" - w każdym OpenStacku, a VMID 100 - w każdym Proxmoxie.
    dostawca: Mapped[str] = mapped_column(String(16), nullable=False, default="nutanix")
    # klaster | host | vm
    rodzaj: Mapped[str] = mapped_column(String(16), nullable=False)
    ext_id: Mapped[str] = mapped_column(String(64), nullable=False)
    nazwa: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    dane: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    asset_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="SET NULL")
    )
    # Połączenie, którego odczyt ostatnio widział obiekt - ono jedno ocenia
    # jego zniknięcie.
    polaczenie_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("wirtualizacja_polaczenia.id", ondelete="SET NULL"), index=True
    )
    # Agent, którego odczyt ostatnio widział obiekt. Zniknięcie ocenia
    # wyłącznie ten sam czytnik - drugi agent czytający inny Prism nie
    # może „usunąć” cudzych maszyn tylko dlatego, że ich nie widzi.
    czytnik_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="SET NULL"), index=True
    )
    widziany_o: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    zniknal_o: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    asset: Mapped["Asset | None"] = relationship(foreign_keys=[asset_id])


class DiscoveryScanner(Base):
    """Last scan status, including empty, failed and partial scans."""
    __tablename__ = "discovery_scanners"
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    scanned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    details: Mapped[dict] = mapped_column(JSONType, nullable=False)


class DiscoveryDevice(Base):
    """Candidate, not an asset. IP is scoped to scanner to separate sites/VLANs."""
    __tablename__ = "discovery_devices"
    __table_args__ = (UniqueConstraint("scanner_id", "ip", name="uq_discovery_scanner_ip"),
                      Index("ix_discovery_tenant_seen", "tenant_id", "last_seen"))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    scanner_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    ip: Mapped[str] = mapped_column(String(64), nullable=False)
    mac: Mapped[str] = mapped_column(String(17), nullable=False, default="")
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    device_type: Mapped[str] = mapped_column(String(32), nullable=False, default="inne")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    observation: Mapped[dict] = mapped_column(JSONType, nullable=False)
    asset_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("assets.id", ondelete="SET NULL"))
    # Skąd wzięło się powiązanie: "mac", "ip" albo "reczne". Automat, którego
    # nie widać, jest gorszy od reki - tego pola używa panel i dziennik audytu.
    link_mode: Mapped[str | None] = mapped_column(String(16))
    link_reason: Mapped[str | None] = mapped_column(String(200))


# --- monitorowanie usług i certyfikatów -------------------------------------

# Stan celu. "nieznany" celowo NIE jest tym samym co "ok": cel dopiero dodany
# albo wyłączony nie został jeszcze sprawdzony, a zielona kropka przy czymś,
# czego nikt nie zmierzył, jest gorsza niż jawne przyznanie się do niewiedzy.
STAN_OK = "ok"
STAN_OSTRZEZENIE = "ostrzezenie"
STAN_AWARIA = "awaria"
STAN_NIEZNANY = "nieznany"
# "Nie dotyczy" to co innego niż "nie wiem". Cel sprawdzany po TCP nie ma
# certyfikatu i mieć go nie będzie - więc brak oceny certyfikatu nie jest tu
# luka w wiedzy i nie może psuć stanu całego celu.
STAN_NIE_DOTYCZY = "nie_dotyczy"
STANY_MONITORA = (STAN_OK, STAN_OSTRZEZENIE, STAN_AWARIA, STAN_NIEZNANY,
                  STAN_NIE_DOTYCZY)

# Kolejność wagi stanów - stan celu to najgorszy ze składowych (dostępność,
# certyfikat). Dzięki temu działająca usługa z certyfikatem wygasającym za
# tydzień nie świeci na zielono.
# "Nie dotyczy" wazy tyle co "ok", czyli nic: przy równej wadze max() zwraca
# pierwszy składnik, a pierwsza jest dostępność - działający cel TCP świeci
# więc na zielono, zamiast na zawsze zostawać "nieznany" przez certyfikat,
# którego nigdy nie będzie miał.
WAGA_STANU = {STAN_OK: 0, STAN_NIE_DOTYCZY: 0, STAN_NIEZNANY: 1,
              STAN_OSTRZEZENIE: 2, STAN_AWARIA: 3}

# Co sprawdzamy pod adresem. TCP odpowiada na pytanie "czy port przyjmuje
# połączenia", TLS dodatkowo zdejmuje certyfikat - także z usług, które nie
# mówią po HTTP (SMTPS, IMAPS, LDAPS, RDP), a HTTP(S) pyta jeszcze aplikacje
# o kod odpowiedzi. Otwarty port nie znaczy, że aplikacja za nim żyje.
PROTOKOL_TCP = "tcp"
PROTOKOL_TLS = "tls"
PROTOKOL_HTTP = "http"
PROTOKOL_HTTPS = "https"
PROTOKOLY_MONITORA: dict[str, str] = {
    PROTOKOL_TCP: "TCP - port przyjmuje połączenia",
    PROTOKOL_TLS: "TLS - połączenie szyfrowane i certyfikat",
    PROTOKOL_HTTP: "HTTP - kod odpowiedzi serwera WWW",
    PROTOKOL_HTTPS: "HTTPS - kod odpowiedzi i certyfikat",
}
# Protokoły, przy których zdejmujemy certyfikat.
PROTOKOLY_Z_TLS = (PROTOKOL_TLS, PROTOKOL_HTTPS)
# Protokoły, przy których pytamy aplikacje o kod odpowiedzi.
PROTOKOLY_Z_HTTP = (PROTOKOL_HTTP, PROTOKOL_HTTPS)
PORTY_DOMYSLNE = {PROTOKOL_TCP: 443, PROTOKOL_TLS: 443, PROTOKOL_HTTP: 80, PROTOKOL_HTTPS: 443}


class MonitorUslugi(Base):
    """Cel monitorowania: adres IP albo nazwa, port i sposób sprawdzenia.

    Celowo NIE jest to zasób (Asset). Usługa bywa czymś, co nie ma sprzętu
    w ewidencji - certyfikat domeny u zewnętrznego dostawcy, adres VIP na
    load balancerze, ten sam serwer widziany pod czterema nazwami. Wiązanie
    z zasobem jest możliwe (asset_id), ale nie wymagane.

    Sprawdza AGENT, nie serwer - patrz services/monitoring.py. Ta tabela jest
    więc zapisem ZAMIARU (co, jak często, z której maszyny) plus ostatnim
    znanym stanem; sama niczego nie odpytuje.

    Stan jest tu ZAPISANY, w odróżnieniu od "bez kontaktu" przy maszynie,
    które wynika z last_seen w chwili patrzenia. Różnica jest istotna:
    o zmianie stanu usługi trzeba powiadomić w momencie, w którym nastąpiła,
    a nie wtedy, gdy ktoś akurat otworzy stronę.
    """

    __tablename__ = "monitory_uslug"
    __table_args__ = (
        UniqueConstraint("tenant_id", "nazwa", name="uq_monitor_nazwa"),
        Index("ix_monitor_tenant_aktywny", "tenant_id", "aktywny"),
        Index("ix_monitor_wykonawca", "wykonawca_id", "aktywny"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    nazwa: Mapped[str] = mapped_column(String(200), nullable=False)

    # Maszyna z agentem, która wykonuje sprawdzenia. To ona stoi w sieci,
    # w której usługa żyje - serwer CMDB często tej sieci nie widzi wcale,
    # a gdyby widział wszystkie naraz, byłby jednym miejscem z wglądem
    # w sieci wszystkich firm. Agent jest JEDYNYM wykonawca: serwer nie ma
    # czym sondować i nie ma trybu, w którym by to robił.
    #
    # SET NULL, a nie CASCADE: zniknięcie maszyny nie może po cichu zabrać
    # konfiguracji celu razem z historią jego awarii. Cel bez wykonawcy jest
    # widocznym problemem do naprawienia - trzeba go przepisać innemu
    # agentowi - a nie danymi do wyrzucenia.
    wykonawca_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="SET NULL"), index=True
    )

    # Adres IP albo nazwa DNS. Nazwa jest rozwiązywana przy KAŻDYM sprawdzeniu,
    # bo zmiana adresu pod nazwą jest sama w sobie informacja.
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=443)
    protokol: Mapped[str] = mapped_column(String(16), nullable=False, default=PROTOKOL_HTTPS)
    # Ścieżka pytana po HTTP(S). Strona główna bywa przekierowaniem, a
    # /health mówi o aplikacji więcej.
    sciezka: Mapped[str] = mapped_column(String(500), nullable=False, default="/")
    # Kod uznawany za poprawny. 0 znaczy "każdy kod poniżej 400".
    oczekiwany_kod: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Nazwa wysyłana w SNI i sprawdzana w certyfikacie, gdy różni się od
    # adresu - przy monitorowaniu po IP inaczej nie da się trafić we właściwy
    # certyfikat serwera obsługującego kilka domen.
    nazwa_tls: Mapped[str | None] = mapped_column(String(255))
    # Czy łańcuch certyfikatu ma być uznany za wymagany. Wewnętrzne usługi
    # często mają certyfikat własnego urzędu, którego agent nie zna - wtedy
    # niezaufany łańcuch jest stanem normalnym, a nie awaria. Data ważności
    # jest sprawdzana zawsze, niezależnie od tego ustawienia.
    weryfikuj_lancuch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # Dwa osobne rytmy, bo to dwa różne pytania. "Czy odpowiada" ma sens co
    # minutę; "do kiedy ważny certyfikat" zmienia odpowiedź raz na kilka
    # miesięcy i pytanie o to co minutę jest wyłącznie hałasem.
    interwal_sekund: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    interwal_certyfikatu: Mapped[int] = mapped_column(Integer, nullable=False, default=86400)
    limit_sekund: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    # Po ilu kolejnych nieudanych próbach uznajemy usługę za niedostępna.
    # Jedna zgubiona odpowiedź zdarza się w każdej sieci; powiadomienie o niej
    # uczy ludzi ignorowania powiadomień.
    liczba_prob: Mapped[int] = mapped_column(Integer, nullable=False, default=2)

    # Ile dni przed końcem ważności certyfikatu zaczynamy ostrzegać i alarmować.
    prog_ostrzezenia_dni: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    prog_alarmu_dni: Mapped[int] = mapped_column(Integer, nullable=False, default=7)

    # Powiązanie z zasobem jest opcjonalne - patrz dokumentacja klasy.
    asset_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="SET NULL"), index=True
    )

    powiadamiaj: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Adresy rozdzielone przecinkiem, średnikiem albo nowa linia.
    adresaci: Mapped[str | None] = mapped_column(Text)
    aktywny: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # Żądanie sprawdzenia poza kolejnością, złożone z panelu. Nie ma tu flagi
    # do wyzerowania: agent dostaje żądanie, dopóki ostatnie sprawdzenie jest
    # starsze niż żądanie, więc przychodzący wynik gasi je sam.
    wymuszone_o: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # --- stan z ostatniego raportu agenta ---
    stan: Mapped[str] = mapped_column(String(16), nullable=False, default=STAN_NIEZNANY)
    # Dostępność i certyfikat są oceniane osobno, bo osobno się psuja
    # i osobno o nich powiadamiamy. Widoczny stan celu to gorszy z tych dwóch.
    stan_dostepnosci: Mapped[str] = mapped_column(String(16), nullable=False, default=STAN_NIEZNANY)
    stan_certyfikatu: Mapped[str] = mapped_column(String(16), nullable=False, default=STAN_NIEZNANY)
    ostatnie_sprawdzenie: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Kiedy agent ostatnio się odezwał w sprawie tego celu. Różne od
    # ostatniego sprawdzenia: agent może sondować co minutę, a raportować
    # co kwadrans - i to cisza AGENTA, a nie usługi, znaczy "nie wiem".
    ostatni_raport: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ostatnia_zmiana_stanu: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ostatni_blad: Mapped[str | None] = mapped_column(Text)
    czas_odpowiedzi_ms: Mapped[int | None] = mapped_column(Integer)
    ostatni_kod: Mapped[int | None] = mapped_column(Integer)
    ostatni_adres: Mapped[str | None] = mapped_column(String(64))

    # --- ostatnio zdjęty certyfikat ---
    cert_podmiot: Mapped[str | None] = mapped_column(String(500))
    cert_wystawca: Mapped[str | None] = mapped_column(String(500))
    cert_od: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cert_do: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Odcisk rozróżnia certyfikaty. Po odnowieniu zmienia się, a wraz z nim
    # zerują się progi powiadomień - inaczej odnowiony certyfikat nie
    # doczekałby się żadnego ostrzeżenia przed następnym końcem ważności.
    # Agent przysyła sam odcisk, a cały certyfikat dopiero gdy odcisk się
    # zmienił - certyfikat ważny rok nie ma po co jechać przez sieć co dobę.
    cert_odcisk: Mapped[str | None] = mapped_column(String(95))
    cert_nazwy: Mapped[list | None] = mapped_column(JSONType)
    cert_zaufany: Mapped[bool | None] = mapped_column(Boolean)
    cert_blad: Mapped[str | None] = mapped_column(Text)

    # --- co już zostało zgłoszone ---
    # Zapisujemy stan, o którym powiadomiliśmy, a nie sam fakt wysłania:
    # dzięki temu wiadomość idzie przy KAŻDEJ zmianie i tylko przy zmianie.
    powiadomiona_dostepnosc: Mapped[str | None] = mapped_column(String(16))
    # Ostatni ogłoszony próg certyfikatu w dniach (0 = już wygasł). Sam stan
    # nie wystarczy: certyfikat stoi w "ostrzezeniu" przez trzy tygodnie,
    # a kolejne progi mają się odezwać po drodze.
    powiadomiony_prog: Mapped[int | None] = mapped_column(Integer)
    # Stan certyfikatu, o którym już zgłosiliśmy - łapie to, czego próg nie
    # widzi: niezaufany łańcuch i powrót do porządku po odnowieniu.
    powiadomiony_stan_cert: Mapped[str | None] = mapped_column(String(16))
    powiadomiony_odcisk: Mapped[str | None] = mapped_column(String(95))
    ostatnie_powiadomienie: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    blad_powiadomienia: Mapped[str | None] = mapped_column(Text)

    utworzony: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    utworzyl: Mapped[str | None] = mapped_column(String(255))

    asset: Mapped["Asset | None"] = relationship(foreign_keys=[asset_id])
    wykonawca: Mapped["Asset | None"] = relationship(foreign_keys=[wykonawca_id])


class OknoMonitorowania(Base):
    """Podsumowanie jednego okresu raportowania jednego celu.

    Tu mieszka odpowiedź na "ile z tego działało". Agent sonduje co minutę,
    ale nie przysyła tysiąca wierszy "ok" - przysyła jeden wiersz: "od 12:30
    do 12:45 wykonałem 15 sond, 9 się udało". Doba monitorowania co minutę to
    96 wierszy zamiast 1440, a procent dostępności wychodzi z nich dokładnie
    ten sam.

    Okno mówi TAKŻE, że agent w ogóle monitorował. Bez tego nie da się
    odróżnić "usługa działała" od "nikt nie patrzył" - a to dwie zupełnie
    różne rzeczy, które w procencie dostępności wyglądałyby identycznie.
    """

    __tablename__ = "okna_monitorowania"
    __table_args__ = (
        UniqueConstraint("monitor_id", "poczatek", name="uq_okno_monitor_poczatek"),
        Index("ix_okno_monitor_czas", "monitor_id", "koniec"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    monitor_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("monitory_uslug.id", ondelete="CASCADE"), nullable=False
    )
    poczatek: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    koniec: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    sond: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    udanych: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    przyjeto: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class PrzerwaDostepnosci(Base):
    """Jedna przerwa w działaniu usługi: od kiedy do kiedy nie odpowiadała.

    To jest treść raportu agenta. Nie wysyłamy tysiąca potwierdzeń, że wszystko
    gra - wysyłamy to, czego brakowało: "12:34:34 - 12:40:22, connection
    refused". Przerwa jeszcze trwająca ma pusty ``koniec`` i zostaje domknięta
    kolejnym raportem; rozpoznajemy ją po (monitor_id, początek), bo początek
    przerwy jest jej tożsamością.
    """

    __tablename__ = "przerwy_dostepnosci"
    __table_args__ = (
        UniqueConstraint("monitor_id", "poczatek", name="uq_przerwa_monitor_poczatek"),
        Index("ix_przerwa_monitor_czas", "monitor_id", "poczatek"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    monitor_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("monitory_uslug.id", ondelete="CASCADE"), nullable=False
    )
    poczatek: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Puste znaczy "trwa nadal" - nie "trwała zero sekund".
    koniec: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    blad: Mapped[str | None] = mapped_column(String(500))
    # Ile sond nie powiodło się w tej przerwie. Rozróżnia jedno zgubione
    # pakiety od godziny ciszy.
    sond: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    monitor: Mapped["MonitorUslugi"] = relationship()

    @property
    def trwanie_sekund(self) -> int | None:
        """Ile trwała. None, gdy trwa nadal - a nie zero."""
        if self.koniec is None:
            return None
        return int((as_utc(self.koniec) - as_utc(self.poczatek)).total_seconds())


# ============================================================================
# HELPDESK
# ============================================================================
#
# Zgłoszenia klientów obsługiwane z jednej skrzynki pocztowej. Firma nie jest
# tu nowym bytem - to ten sam Tenant, co w reszcie CMDB, bo technik obsługujący
# zgłoszenia firmy ma widzieć także jej kartotekę sprzętu. Drugi rejestr firm
# rozjechałby się z pierwszym w tygodniu.

# Statusy zgłoszenia. Kolejność jest kolejnością kolumn na tablicy.
STATUS_NOWE = "nowe"
STATUS_W_TRAKCIE = "w_trakcie"
STATUS_OCZEKUJE = "oczekuje"
STATUS_ZAMKNIETE = "zamkniete"
STATUSY_ZGLOSZENIA: dict[str, str] = {
    STATUS_NOWE: "Nowe",
    STATUS_W_TRAKCIE: "W trakcie",
    STATUS_OCZEKUJE: "Oczekuje",
    STATUS_ZAMKNIETE: "Zamknięte",
}
STATUSY_OTWARTE = (STATUS_NOWE, STATUS_W_TRAKCIE, STATUS_OCZEKUJE)

# Typ zgłoszenia jest pomocniczy i może zostać pusty - projekt zakłada, że
# helpdesk ma działać bez kategoryzowania niczego.
TYPY_ZGLOSZENIA: dict[str, str] = {
    "incydent": "Incydent",
    "prosba": "Prośba / zmiana",
    "inne": "Inne",
}

# Skąd wzięło się zgłoszenie zakładane ręcznie. Wartość trafia do śladu
# w historii ("zgłoszenie utworzone (telefon) jako BON-12"), więc jest napisem
# do czytania, a nie kluczem obcym - zgłoszenia z poczty mają tu "e-mail".
ZRODLA_RECZNE: dict[str, str] = {
    "telefon": "Telefon",
    "osobiscie": "Osobiście",
    "inne": "Inne",
}

# Rodzaje wpisów w wątku. Wszystkie leżą w jednej tabeli, bo zgłoszenie ma być
# jedna chronologiczna rozmowa - trzy osobne listy trzeba by scalać przy
# każdym wyświetleniu i przy każdym scalaniu można się pomylić o kolejność.
WPIS_OD_KLIENTA = "od_klienta"
WPIS_DO_KLIENTA = "do_klienta"
WPIS_WEWNETRZNY = "wewnetrzny"
WPIS_SYSTEM = "system"
RODZAJE_WPISOW = (WPIS_OD_KLIENTA, WPIS_DO_KLIENTA, WPIS_WEWNETRZNY, WPIS_SYSTEM)

# Stan wiadomości, której nadawcy nie dało się przypisać do firmy.
NIEROZPOZNANA_CZEKA = "czeka"
NIEROZPOZNANA_ZIGNOROWANA = "zignorowana"
NIEROZPOZNANA_PRZYPISANA = "przypisana"


class HelpdeskUstawienia(Base):
    """Jedna skrzynka helpdesku dla całego systemu.

    Klienci wszystkich firm piszą pod jeden adres, więc ustawień jest dokładnie
    jeden komplet - stąd sztywny klucz główny. Tabela z jednym wierszem jest
    brzydsza od pliku konfiguracyjnego, ale hasło skrzynki musi dać się zmienić
    z panelu bez restartu procesu, a plik tego nie da.

    Hasła są szyfrowane kluczem serwera (services/sekrety.py): IMAP i SMTP
    wymagają ich w postaci jawnej przy każdym połączeniu, więc skrót nie
    wystarczy.
    """

    __tablename__ = "helpdesk_ustawienia"
    __table_args__ = (
        CheckConstraint("klucz = 'helpdesk'", name="ck_helpdesk_ustawienia_jeden_wiersz"),
    )

    klucz: Mapped[str] = mapped_column(String(16), primary_key=True, default="helpdesk")

    # --- odbiór ---
    imap_host: Mapped[str | None] = mapped_column(String(255))
    imap_port: Mapped[int] = mapped_column(Integer, nullable=False, default=993)
    imap_szyfrowanie: Mapped[str] = mapped_column(String(16), nullable=False, default="ssl")
    imap_uzytkownik: Mapped[str | None] = mapped_column(String(255))
    imap_haslo_szyfr: Mapped[str | None] = mapped_column(Text)
    imap_folder: Mapped[str] = mapped_column(String(120), nullable=False, default="INBOX")
    # Co robimy z wiadomością po pobraniu: "przeczytana" (domyślnie),
    # "przenies" do folderu albo "nic". Kasowania nie ma i nie będzie -
    # helpdesk czyta cudzą skrzynkę i nie jest od sprzątania w niej.
    imap_po_pobraniu: Mapped[str] = mapped_column(String(16), nullable=False, default="przeczytana")
    imap_folder_docelowy: Mapped[str | None] = mapped_column(String(120))
    imap_interwal_sekund: Mapped[int] = mapped_column(Integer, nullable=False, default=120)

    # --- wysyłka ---
    smtp_host: Mapped[str | None] = mapped_column(String(255))
    smtp_port: Mapped[int] = mapped_column(Integer, nullable=False, default=587)
    smtp_szyfrowanie: Mapped[str] = mapped_column(String(16), nullable=False, default="starttls")
    smtp_uzytkownik: Mapped[str | None] = mapped_column(String(255))
    smtp_haslo_szyfr: Mapped[str | None] = mapped_column(Text)
    nadawca: Mapped[str | None] = mapped_column(String(320))
    nazwa_nadawcy: Mapped[str | None] = mapped_column(String(200))
    stopka: Mapped[str | None] = mapped_column(Text)

    # --- zachowanie ---
    potwierdzenie_wlaczone: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    potwierdzenie_tresc: Mapped[str | None] = mapped_column(Text)
    # Mail o zakończeniu sprawy. Osobny włącznik od potwierdzenia przyjęcia,
    # bo to dwie różne decyzje: jedna firma chce obu, inna tylko domknięcia.
    zamkniecie_wlaczone: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    zamkniecie_tresc: Mapped[str | None] = mapped_column(Text)
    # Puste znaczy "nie usuwaj nigdy" i taka jest wartość domyślna: nierozpoznana
    # poczta bywa jedynym śladem po zgubionym zgłoszeniu.
    usun_zignorowane_po_dniach: Mapped[int | None] = mapped_column(Integer)
    usun_spam_po_dniach: Mapped[int | None] = mapped_column(Integer)

    aktywne: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ostatnie_pobranie: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ostatni_blad: Mapped[str | None] = mapped_column(Text)
    zaktualizowano: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )


class HelpdeskFirma(Base):
    """Ustawienia helpdeskowe firmy: skrót numeru i licznik zgłoszeń.

    Numeracja idzie osobno dla każdej firmy, więc skrót jest częścią numeru -
    bez niego "123" dwóch firm byłoby tym samym napisem w temacie maila
    i odpowiedź klienta trafiałaby do cudzego zgłoszenia.
    """

    __tablename__ = "helpdesk_firmy"

    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True
    )
    skrot: Mapped[str] = mapped_column(String(8), nullable=False, unique=True, index=True)
    # Ostatni nadany numer. Nie liczba zgłoszeń: skasowanie zgłoszenia nie może
    # spowodować, że następne dostanie numer już użyty w korespondencji.
    licznik: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    aktywna: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    tenant: Mapped[Tenant] = relationship()


class HelpdeskDomena(Base):
    """Domena nadawcy wskazująca firmę.

    Domena należy do jednej firmy - stąd unikalność. Odwrotnie wolno: firma
    może mieć ich kilka, bo po konsolidacji poczta przychodzi z dwóch adresów
    i obie drogi mają prowadzić do tej samej numeracji.
    """

    __tablename__ = "helpdesk_domeny"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Zawsze małymi literami - porównanie domen jest bez względu na wielkość,
    # a normalizacja przy zapisie jest tańsza niż lower() w każdym zapytaniu.
    domena: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    dodal: Mapped[str | None] = mapped_column(String(255))
    utworzono: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    tenant: Mapped[Tenant] = relationship()


class HelpdeskDostep(Base):
    """Technik dopuszczony do firmy.

    Jeden wpis otwiera i zgłoszenia firmy, i jej kartotekę w CMDB: kto obsługuje
    zgłoszenie o niedziałającej drukarce, ten musi zobaczyć te drukarkę.
    Rozdzielenie tych dwóch praw dawałoby technika, który czyta zgłoszenie
    o sprzęcie, którego nie może otworzyć.
    """

    __tablename__ = "helpdesk_dostepy"
    __table_args__ = (
        UniqueConstraint("user_id", "tenant_id", name="uq_helpdesk_dostep"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("portal_users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    nadal: Mapped[str | None] = mapped_column(String(255))
    utworzono: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    # "reczne" nadaje superadmin, "ad" wynika z grupy w katalogu operatora.
    # Synchronizacja dotyka tylko swoich wpisów - ręcznie nadanego dostępu
    # nie odbierze.
    zrodlo: Mapped[str] = mapped_column(String(16), default="reczne", nullable=False)

    user: Mapped[PortalUser] = relationship()
    tenant: Mapped[Tenant] = relationship()


class Zgloszenie(Base):
    """Jedno zgłoszenie klienta."""

    __tablename__ = "helpdesk_zgloszenia"
    __table_args__ = (
        UniqueConstraint("tenant_id", "numer", name="uq_zgloszenie_numer_firmy"),
        CheckConstraint(
            "status IN ('nowe', 'w_trakcie', 'oczekuje', 'zamkniete')",
            name="ck_zgloszenie_status",
        ),
        Index("ix_zgloszenie_firma_status", "tenant_id", "status"),
        Index("ix_zgloszenie_aktywnosc", "ostatnia_aktywnosc"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Numer w obrębie firmy i ten sam numer w postaci, która idzie w temacie
    # maila. Trzymamy oba, bo po napisie z tematu ("BON-123") szukamy przy
    # każdej przychodzącej odpowiedzi - rozkładanie go na części w zapytaniu
    # kosztowałoby indeks. Po przeniesieniu zgłoszenie dostaje kolejny numer
    # firmy docelowej, a dawny trafia do NumerPoprzedniZgloszenia.
    numer: Mapped[int] = mapped_column(Integer, nullable=False)
    numer_pelny: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)

    temat: Mapped[str] = mapped_column(String(500), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=STATUS_NOWE)
    typ: Mapped[str | None] = mapped_column(String(20))

    zglaszajacy_email: Mapped[str] = mapped_column(String(320), nullable=False, index=True)
    zglaszajacy_nazwa: Mapped[str | None] = mapped_column(String(200))

    technik_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("portal_users.id", ondelete="SET NULL"), index=True
    )
    utworzono: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    ostatnia_aktywnosc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    zamkniete_o: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    tenant: Mapped[Tenant] = relationship()
    technik: Mapped[PortalUser | None] = relationship()


class PrzeniesienieZgloszenia(Base):
    """Niezmienny zapis zmiany firmy i granica odbiorców korespondencji."""

    __tablename__ = "helpdesk_przeniesienia"
    __table_args__ = (Index("ix_przeniesienie_zgloszenie_czas", "zgloszenie_id", "utworzono"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    zgloszenie_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("helpdesk_zgloszenia.id", ondelete="CASCADE"), nullable=False
    )
    # Identyfikatory i nazwy pozostają w historii także po usunięciu firmy/konta.
    firma_z: Mapped[str] = mapped_column(String(36), nullable=False)
    firma_do: Mapped[str] = mapped_column(String(36), nullable=False)
    autor: Mapped[str] = mapped_column(String(255), nullable=False)
    powod: Mapped[str] = mapped_column(String(1000), nullable=False)
    szczegoly: Mapped[dict] = mapped_column(JSONType, nullable=False)
    utworzono: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class NumerPoprzedniZgloszenia(Base):
    """Numer, pod którym zgłoszenie było znane przed przeniesieniem.

    Klient i technicy pamiętają stary numer, a odpowiedzi ze starym znacznikiem
    w temacie mają trafić do tej samej sprawy. Numery nie wracają do obiegu,
    bo licznik firmy tylko rośnie - stary numer wskazuje więc jedną sprawę.
    """

    __tablename__ = "helpdesk_numery_poprzednie"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    zgloszenie_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("helpdesk_zgloszenia.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    numer_pelny: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    # Firma, która nadała numer. Bez klucza obcego, jak w rejestrze przeniesień.
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    utworzono: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class ZgloszenieSprzet(Base):
    """Sprzęt, którego dotyczy zgłoszenie.

    Tabela łącząca, a nie pole przy zgłoszeniu: jedna awaria potrafi dotyczyć
    kilku urządzeń (drukarka i przełącznik, do którego jest wpięta), a jedno
    urządzenie zbiera zgłoszenia przez całe życie - i to jest jego karta
    napraw. Pole w zgłoszeniu dawałoby pierwsze, ale nie drugie.

    ``zrodlo`` mówi, skąd wzięło się powiązanie: "automat" to sprzęt
    zgłaszającego rozpoznany po jego adresie, "reczne" to wybór technika.
    Bez tego rozróżnienia nie da się później ocenić, czy automat trafia.
    """

    __tablename__ = "helpdesk_zgloszenie_sprzet"
    __table_args__ = (
        UniqueConstraint("zgloszenie_id", "asset_id", name="uq_zgloszenie_sprzet"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    zgloszenie_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("helpdesk_zgloszenia.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    zrodlo: Mapped[str] = mapped_column(String(16), nullable=False, default="reczne")
    dodal: Mapped[str | None] = mapped_column(String(255))
    utworzono: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    zgloszenie: Mapped[Zgloszenie] = relationship()
    asset: Mapped["Asset"] = relationship()


class WpisZgloszenia(Base):
    """Wpis w wątku: mail od klienta, odpowiedź, komentarz albo zdarzenie.

    Komentarz wewnętrzny leży w tej samej tabeli co odpowiedź do klienta, ale
    różni się jednym polem - i to pole decyduje, czy treść wyjdzie na zewnątrz.
    Dlatego wysyłka pyta o rodzaj wpisu w jednym miejscu (services/helpdesk),
    zamiast ufać, że każdy widok pamięta o filtrze.
    """

    __tablename__ = "helpdesk_wpisy"
    __table_args__ = (
        CheckConstraint(
            "rodzaj IN ('od_klienta', 'do_klienta', 'wewnetrzny', 'system')",
            name="ck_wpis_rodzaj",
        ),
        Index("ix_wpis_zgloszenie_czas", "zgloszenie_id", "utworzono"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    zgloszenie_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("helpdesk_zgloszenia.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    rodzaj: Mapped[str] = mapped_column(String(20), nullable=False)
    # Autor jest technikiem (konto panelu) albo klientem (sam adres e-mail).
    autor_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("portal_users.id", ondelete="SET NULL")
    )
    autor_email: Mapped[str | None] = mapped_column(String(320))
    autor_nazwa: Mapped[str | None] = mapped_column(String(200))
    tresc: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # Nagłówki potrzebne do wątkowania. Message-ID wiadomości wychodzących
    # zapisujemy, bo klient odpowie na nią i przyśle je w In-Reply-To.
    message_id: Mapped[str | None] = mapped_column(String(500), index=True)
    in_reply_to: Mapped[str | None] = mapped_column(String(500))
    # Adresy z kopii. Klient często pisze z przełożonym w DW i odpowiedź ma
    # trafić do tych samych osób - inaczej połowa rozmowy dzieje się bez nich.
    dw: Mapped[list | None] = mapped_column(JSONType)

    utworzono: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )
    wyslano_o: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    blad_wysylki: Mapped[str | None] = mapped_column(Text)

    zgloszenie: Mapped[Zgloszenie] = relationship()
    autor: Mapped[PortalUser | None] = relationship()


class ZalacznikWpisu(Base):
    r"""Plik przysłany przez klienta albo doklejony do odpowiedzi.

    Sama treść pliku leży na dysku, w bazie zostaje opis i ścieżka względna.
    Zrzut ekranu bywa całym zgłoszeniem ("nie działa, załączam") i bez niego
    technik pyta o to, co już dostał.

    Nazwę pliku na dysku nadajemy sami z identyfikatora wpisu i licznika -
    nazwa z maila trafia wyłącznie do kolumny ``nazwa``. Klient może przysłać
    "..\..\etc\passwd" i taka nazwa nie ma prawa dotknąć systemu plików.
    """

    __tablename__ = "helpdesk_zalaczniki"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    wpis_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("helpdesk_wpisy.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    zgloszenie_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("helpdesk_zgloszenia.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    nazwa: Mapped[str] = mapped_column(String(255), nullable=False)
    typ_mime: Mapped[str | None] = mapped_column(String(120))
    rozmiar: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Ścieżka WZGLĘDEM katalogu załączników z konfiguracji. Katalog bywa
    # przenoszony między wdrożeniami, a ścieżka bezwzględna w bazie zamienia
    # przenosiny w ręczną migrację.
    sciezka: Mapped[str] = mapped_column(String(500), nullable=False)
    utworzono: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    wpis: Mapped["WpisZgloszenia"] = relationship()


class CzasPracy(Base):
    """Minuty dopisane do zgłoszenia przez jednego technika.

    Wpisu nie da się zmienić ani skasować - pomyłkę prostuje kolejny wpis.
    Czas pracy trafia na faktury klientów, więc musi być rejestrem zdarzeń,
    a nie polem, które ktoś poprawi przed końcem miesiąca.

    tenant_id jest tu powtórzony za zgłoszeniem świadomie: raport za miesiąc
    sumuje setki tysięcy wierszy per firma i nie ma powodu, żeby robił to
    złączeniem.
    """

    __tablename__ = "helpdesk_czas"
    __table_args__ = (
        # Zero nie jest czasem pracy. Minus JEST - to korekta pomyłki, bo wpisu
        # nie da się poprawić ani skasować. Że suma zgłoszenia nie schodzi
        # poniżej zera, pilnuje services/helpdesk.dodaj_czas: tego jednym
        # warunkiem na wierszu sprawdzić się nie da.
        CheckConstraint("minuty <> 0", name="ck_czas_niezerowy"),
        Index("ix_czas_firma_data", "tenant_id", "utworzono"),
        Index("ix_czas_technik_data", "technik_id", "utworzono"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    zgloszenie_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("helpdesk_zgloszenia.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    technik_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("portal_users.id", ondelete="RESTRICT"), nullable=False
    )
    minuty: Mapped[int] = mapped_column(Integer, nullable=False)
    opis: Mapped[str | None] = mapped_column(String(500))
    utworzono: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    zgloszenie: Mapped[Zgloszenie] = relationship()
    technik: Mapped[PortalUser] = relationship()


class NierozpoznanaWiadomosc(Base):
    """Poczta, której domena nadawcy nie wskazuje żadnej firmy.

    Nie kasujemy jej i nie odpowiadamy na nią: skrzynka służy wyłącznie
    helpdeskowi, więc obca domena to zwykle spam - ale "zwykle" nie znaczy
    "zawsze", a skasowane zgłoszenie klienta nie zostawia po sobie śladu.
    """

    __tablename__ = "helpdesk_nierozpoznane"
    __table_args__ = (
        CheckConstraint(
            "stan IN ('czeka', 'zignorowana', 'przypisana')", name="ck_nierozpoznana_stan"
        ),
        Index("ix_nierozpoznana_stan_czas", "stan", "otrzymano"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    nadawca_email: Mapped[str] = mapped_column(String(320), nullable=False)
    nadawca_nazwa: Mapped[str | None] = mapped_column(String(200))
    domena: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    temat: Mapped[str | None] = mapped_column(String(500))
    tresc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    message_id: Mapped[str | None] = mapped_column(String(500), index=True)
    naglowki: Mapped[dict | None] = mapped_column(JSONType)
    otrzymano: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    stan: Mapped[str] = mapped_column(String(20), nullable=False, default=NIEROZPOZNANA_CZEKA)
    decyzje_podjal: Mapped[str | None] = mapped_column(String(255))
    decyzja_o: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    zgloszenie_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("helpdesk_zgloszenia.id", ondelete="SET NULL")
    )

    # Miejsce na ocenę AI (etap 2). Puste pola nie zmieniają niczego w działaniu
    # helpdesku - lista bez ocen jest zwykła skrzynka do przejrzenia.
    ocena_ai: Mapped[str | None] = mapped_column(String(32))
    ocena_pewnosc: Mapped[float | None] = mapped_column(Float)


class IgnorowanaDomena(Base):
    """Reguła: poczta z tej domeny nie trafia na listę do przejrzenia.

    Reguła odsuwa wiadomości od oczu operatora, ale ich nie kasuje - leżą
    w nierozpoznanych ze stanem "zignorowana". Licznik pokazuje, ile poczty
    reguła przechwyciła, żeby pomyłkę dało się zauważyć i cofnąć.
    """

    __tablename__ = "helpdesk_ignorowane_domeny"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    domena: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    zalozyl: Mapped[str | None] = mapped_column(String(255))
    utworzono: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    przechwycone: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ostatnia_wiadomosc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# --- baza wiedzy -------------------------------------------------------------
#
# Artykuł trzyma STAN BIEŻĄCY w zwykłych kolumnach, a historie w osobnej
# tabeli. W poprzednim systemie cały artykuł razem z historią był jednym
# dokumentem JSON: wiersz rósł bez końca, lista czytała całą historię, żeby
# pokazać tytuł, a baza nie pilnowała żadnej wartości.

# Kategorie przejęte 1:1 z poprzedniego systemu, razem z kodami - import
# starych artykułów nie wymaga tłumaczenia.
KATEGORIE_WIEDZY: dict[str, str] = {
    "procedures": "Procedury operacyjne",
    "troubleshooting": "Rozwiązywanie problemów",
    "runbooks": "Runbooki incydentów",
    "architecture": "Dokumentacja architektoniczna",
    "monitoring": "Monitoring i alerty",
    "security": "Bezpieczeństwo",
    "deployment": "Wdrożenia",
}

# Krótkie nazwy do znaczników na listach - pełna nazwa jest w podpowiedzi.
KATEGORIE_WIEDZY_KROTKIE: dict[str, str] = {
    "procedures": "Procedura",
    "troubleshooting": "Problem",
    "runbooks": "Runbook",
    "architecture": "Architektura",
    "monitoring": "Monitoring",
    "security": "Bezpieczeństwo",
    "deployment": "Wdrożenie",
}

# Operacje zapisywane w historii artykułu.
OPERACJE_WIEDZY = ("utworzenie", "zmiana", "usuniecie", "przywrocenie")

# Rodzaje wpisów słownika bazy wiedzy. Tag opisuje temat artykułu, system
# wskazuje, czego artykuł dotyczy - nazwa systemu równa nazwie hosta albo
# FQDN maszyny wiąże artykuł z tą maszyną.
SLOWNIK_WIEDZY_TAG = "tag"
SLOWNIK_WIEDZY_SYSTEM = "system"


class WiedzaPrzestrzen(Base):
    """Przestrzeń bazy wiedzy - odpowiednik przestrzeni Confluence.

    Należy do jednej firmy, tak jak zasoby. Wspólnej przestrzeni dla wielu
    firm świadomie nie ma: technik i tak widzi tylko firmy, do których ma
    dostęp, a artykuł z cudzej firmy nie może dopasować naszej maszyny.
    """

    __tablename__ = "wiedza_przestrzenie"
    __table_args__ = (
        UniqueConstraint("tenant_id", "klucz", name="uq_wiedza_przestrzen"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    nazwa: Mapped[str] = mapped_column(String(120), nullable=False)
    # Klucz unikalności z nazwy znormalizowanej: "Sieć" i "sieć " to ta sama
    # przestrzeń.
    klucz: Mapped[str] = mapped_column(String(120), nullable=False)
    skrot: Mapped[str] = mapped_column(String(4), nullable=False, default="")
    opis: Mapped[str | None] = mapped_column(String(300))
    kolejnosc: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    utworzono: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    utworzyl: Mapped[str | None] = mapped_column(String(255))


class WiedzaArtykul(Base):
    """Artykuł bazy wiedzy w stanie bieżącym."""

    __tablename__ = "wiedza_artykuly"
    __table_args__ = (
        CheckConstraint(
            "kategoria IN (" + ", ".join(f"'{k}'" for k in KATEGORIE_WIEDZY) + ")",
            name="ck_wiedza_kategoria",
        ),
        CheckConstraint("id <> rodzic_id", name="ck_wiedza_nie_sam_sobie_rodzicem"),
        Index("ix_wiedza_tenant_zmieniono", "tenant_id", "zmieniono"),
        Index("ix_wiedza_szukaj", "szukaj", postgresql_using="gin"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Przestrzeni z artykułami nie da się usunąć - RESTRICT pilnuje tego
    # także wtedy, gdy ktoś ominie formularz.
    przestrzen_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("wiedza_przestrzenie.id", ondelete="RESTRICT"),
        nullable=False, index=True,
    )
    rodzic_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("wiedza_artykuly.id", ondelete="SET NULL"), index=True
    )
    kolejnosc: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    tytul: Mapped[str] = mapped_column(String(200), nullable=False)
    streszczenie: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    # Markdown. Serwer renderuje go z wyłączonym surowym HTML, więc treść
    # nie może wstrzyknąć znaczników do strony.
    tresc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    kategoria: Mapped[str] = mapped_column(String(32), nullable=False)
    notatki_zalacznikow: Mapped[str | None] = mapped_column(Text)
    notatki_diagramu: Mapped[str | None] = mapped_column(Text)

    # Warunki "Dotyczy": [{"pole": "host", "wartosc": "db0*"}]. Maszyna
    # pasuje, gdy spełnia KTÓRYKOLWIEK warunek albo nazywa się tak jak jeden
    # z systemów artykułu. Dopasowanie liczy się przy odczycie, więc nowa
    # maszyna pasuje od pierwszego raportu, bez zadania w tle.
    dotyczy: Mapped[list | None] = mapped_column(JSONType, default=list)

    wlasciciel: Mapped[str | None] = mapped_column(String(255))
    # Co ile miesięcy artykuł trzeba przejrzeć (0 = bez przeglądu).
    przeglad_co_mies: Mapped[int] = mapped_column(Integer, nullable=False, default=6)
    przeglad_do: Mapped[date | None] = mapped_column(Date, index=True)
    na_dyzur: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    wersja: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    utworzono: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    utworzyl: Mapped[str | None] = mapped_column(String(255))
    zmieniono: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    zmienil: Mapped[str | None] = mapped_column(String(255))

    # Usunięcie jest miękkie: artykuł znika z list, ale zostaje w bazie razem
    # z historią i załącznikami, i da się go przywrócić.
    usuniety_o: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    usunal: Mapped[str | None] = mapped_column(String(255))

    # Indeks pełnotekstowy liczony przy zapisie (services/wiedza.py) z tekstu
    # bez polskich znaków - dzięki temu "zakleszczenie" i "zakleszczenie"
    # bez ogonków trafiają w to samo, bez rozszerzenia unaccent, którego
    # założenie wymaga uprawnień superużytkownika bazy.
    szukaj: Mapped[str | None] = mapped_column(TSVECTOR)

    przestrzen: Mapped[WiedzaPrzestrzen] = relationship()
    slownik: Mapped[list["WiedzaSlownik"]] = relationship(
        secondary="wiedza_artykuly_slownik", order_by="WiedzaSlownik.wartosc"
    )

    @property
    def tagi(self) -> list[str]:
        return [w.wartosc for w in self.slownik if w.rodzaj == SLOWNIK_WIEDZY_TAG]

    @property
    def systemy(self) -> list[str]:
        return [w.wartosc for w in self.slownik if w.rodzaj == SLOWNIK_WIEDZY_SYSTEM]

    @property
    def etykieta_kategorii(self) -> str:
        return KATEGORIE_WIEDZY.get(self.kategoria, self.kategoria)

    @property
    def krotka_kategoria(self) -> str:
        return KATEGORIE_WIEDZY_KROTKIE.get(self.kategoria, self.kategoria)


class WiedzaSlownik(Base):
    """Tag albo system użyty w artykułach - źródło podpowiedzi.

    Słownik tylko rośnie: usunięcie artykułu nie kasuje wpisu, bo ta sama
    nazwa za tydzień znowu się przyda i ma się podpowiedzieć tak samo.
    """

    __tablename__ = "wiedza_slownik"
    __table_args__ = (
        UniqueConstraint("tenant_id", "rodzaj", "klucz", name="uq_wiedza_slownik"),
        CheckConstraint("rodzaj IN ('tag', 'system')", name="ck_wiedza_slownik_rodzaj"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rodzaj: Mapped[str] = mapped_column(String(10), nullable=False)
    wartosc: Mapped[str] = mapped_column(String(100), nullable=False)
    # Małe litery, pojedyncze spacje - po nim porównujemy z nazwą hosta.
    klucz: Mapped[str] = mapped_column(String(100), nullable=False, index=True)


class WiedzaArtykulSlownik(Base):
    __tablename__ = "wiedza_artykuly_slownik"

    artykul_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("wiedza_artykuly.id", ondelete="CASCADE"), primary_key=True
    )
    wpis_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("wiedza_slownik.id", ondelete="CASCADE"),
        primary_key=True, index=True,
    )


class WiedzaZalacznik(Base):
    """Plik dołączony do artykułu. Treść na dysku, w bazie opis i ścieżka.

    Nazwę pliku na dysku nadaje serwer - nazwa od użytkownika trafia
    wyłącznie do kolumny ``nazwa`` i nie dotyka systemu plików.
    """

    __tablename__ = "wiedza_zalaczniki"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    artykul_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("wiedza_artykuly.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    nazwa: Mapped[str] = mapped_column(String(255), nullable=False)
    typ_mime: Mapped[str | None] = mapped_column(String(120))
    rozmiar: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64))
    # Ścieżka WZGLĘDEM katalogu załączników bazy wiedzy.
    sciezka: Mapped[str] = mapped_column(String(500), nullable=False)
    dodano: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    dodal: Mapped[str | None] = mapped_column(String(255))


class WiedzaWersja(Base):
    """Jedna wersja artykułu: kto, kiedy i CO zmienił.

    ``zmiany`` ma postać {pole: {"old": ..., "new": ...}} i zawiera tylko pola,
    które się zmieniły - zapis bez zmian nie tworzy wersji wcale. Treść jest
    wyjątkiem: zapisujemy JEDEN raz tekst sprzed zmiany (``tresc_przed``),
    a nowy tekst jest w następnej wersji albo w samym artykule. Dzięki temu
    każdą wersję treści da się odtworzyć, a żaden tekst nie leży w bazie
    dwa razy.
    """

    __tablename__ = "wiedza_wersje"
    __table_args__ = (
        CheckConstraint(
            "operacja IN (" + ", ".join(f"'{o}'" for o in OPERACJE_WIEDZY) + ")",
            name="ck_wiedza_operacja",
        ),
    )

    artykul_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("wiedza_artykuly.id", ondelete="CASCADE"), primary_key=True
    )
    wersja: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kiedy: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    kto: Mapped[str | None] = mapped_column(String(255))
    operacja: Mapped[str] = mapped_column(String(16), nullable=False)
    opis_zmiany: Mapped[str | None] = mapped_column(String(300))
    zmiany: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    tresc_przed: Mapped[str | None] = mapped_column(Text)


# --- katalogi tożsamości (AD / LDAP) ------------------------------------------

# Role, jakie grupa katalogu może dać. Katalog firmy daje tylko role W TEJ
# firmie. Uprawnienia przekraczające granice firmy - superadmin, audytor,
# technik - daje wyłącznie katalog operatora: administrator domeny klienta
# może dopisać się do dowolnej grupy u siebie i nie może przez to zobaczyć
# innych firm.
ROLE_KATALOGU_FIRMY = ("admin", "viewer")
ROLE_KATALOGU_OPERATORA = ("superadmin", "audytor", "helpdesk")


class KatalogTozsamosci(Base):
    """Połączenie z AD/LDAP - jednej firmy albo operatora (tenant_id NULL)."""

    __tablename__ = "katalogi"
    __table_args__ = (UniqueConstraint("tenant_id", name="uq_katalog_firmy"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    nazwa: Mapped[str] = mapped_column(String(200), nullable=False)
    aktywny: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # Adresy serwerów po przecinku, w kolejności próby: ldaps://dc1:636, ...
    serwery: Mapped[str] = mapped_column(Text, nullable=False)
    starttls: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Certyfikat CA w PEM, gdy AD ma certyfikat z wewnętrznego urzędu.
    certyfikat_ca: Mapped[str | None] = mapped_column(Text)
    base_dn: Mapped[str] = mapped_column(String(512), nullable=False)
    bind_dn: Mapped[str] = mapped_column(String(512), nullable=False)
    bind_haslo_szyfr: Mapped[str | None] = mapped_column(Text)
    filtr_uzytkownika: Mapped[str | None] = mapped_column(String(1000))
    # Domeny loginu: ["abc.pl", "abc\\"] - po nich rozpoznajemy katalog.
    domeny: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)
    # Co z osobą, która nie należy do żadnej zmapowanej grupy:
    # "odmowa" (domyślnie) albo "viewer".
    bez_grupy: Mapped[str] = mapped_column(String(16), default="odmowa", nullable=False)
    utworzono: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ostatnia_synchronizacja: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ostatni_blad: Mapped[str | None] = mapped_column(Text)

    tenant: Mapped[Tenant | None] = relationship()
    mapowania: Mapped[list["MapowanieGrupy"]] = relationship(
        back_populates="katalog", cascade="all, delete-orphan",
        order_by="MapowanieGrupy.nazwa",
    )

    @property
    def operatora(self) -> bool:
        return self.tenant_id is None


class MapowanieGrupy(Base):
    """Grupa katalogu i rola, która daje w CMDB."""

    __tablename__ = "mapowania_grup"
    __table_args__ = (
        UniqueConstraint("katalog_id", "identyfikator", "rola", "tenant_id",
                         name="uq_mapowanie_grupy"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    katalog_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("katalogi.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # SID grupy (AD) albo jej DN (inne LDAP). SID nie zmienia się przy
    # przeniesieniu grupy do innej OU, DN tak.
    identyfikator: Mapped[str] = mapped_column(String(512), nullable=False)
    nazwa: Mapped[str] = mapped_column(String(300), nullable=False)
    dn: Mapped[str | None] = mapped_column(String(1000))
    rola: Mapped[str] = mapped_column(String(16), nullable=False)
    # Tylko dla roli "helpdesk" w katalogu operatora: którą firmę obsługuje.
    tenant_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    utworzono: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    katalog: Mapped[KatalogTozsamosci] = relationship(back_populates="mapowania")
    tenant: Mapped[Tenant | None] = relationship()


# --- jednorazowe linki: zaproszenia i reset hasła ---------------------------

LINK_ZAPROSZENIE = "zaproszenie"
LINK_RESET = "reset"
# Kod przekazywany aplikacji mobilnej po logowaniu kontem zewnętrznym
# w przeglądarce - ważny dwie minuty, wymieniany na token aplikacji.
LINK_MOBILE = "mobile"


class JednorazowyLink(Base):
    """Zaproszenie do założenia konta albo link do ustawienia nowego hasła.

    W bazie jest tylko skrót tokenu - link pokazujemy raz. Zaproszenie niesie
    wszystko, co będzie miało konto (firma, rola), więc osoba zapraszana nie
    może niczego zmienić - ustawia tylko własne hasło.
    """

    __tablename__ = "linki_jednorazowe"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    rodzaj: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("portal_users.id", ondelete="CASCADE"), index=True
    )
    tenant_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    zakres: Mapped[str | None] = mapped_column(String(16))
    rola: Mapped[str | None] = mapped_column(String(16))
    full_name: Mapped[str | None] = mapped_column(String(200))
    # Skrót weryfikatora PKCE od aplikacji mobilnej (tylko LINK_MOBILE): kod
    # przechwycony przez inną aplikację jest bez weryfikatora bezużyteczny.
    wyzwanie: Mapped[str | None] = mapped_column(String(128))
    wygasa: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    uzyto: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    utworzyl: Mapped[str | None] = mapped_column(String(255))
    utworzono: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --- konta zewnętrzne (Google, Microsoft, GitHub) ---------------------------

class TozsamoscZewnetrzna(Base):
    """Konto u zewnętrznego dostawcy powiązane z kontem CMDB.

    Wiążemy po parze (dostawca, sub) - stały identyfikator u dostawcy.
    Adres e-mail zapisujemy tylko do pokazania: GitHub czy prywatny Google nie
    są dowodem, że ktoś jest właścicielem adresu w danej domenie. Powiązanie
    powstaje wyłącznie z zaproszenia albo z zalogowanego konta.
    """

    __tablename__ = "tozsamosci_zewnetrzne"
    __table_args__ = (UniqueConstraint("dostawca", "sub", name="uq_tozsamosc_zewnetrzna"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("portal_users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    dostawca: Mapped[str] = mapped_column(String(16), nullable=False)
    sub: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str | None] = mapped_column(String(255))
    utworzono: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ostatnio_uzyta: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# --- urządzenia mobilne (biometria) -----------------------------------------

class UrzadzenieMobilne(Base):
    """Telefon, który po pełnym logowaniu może logować się biometria.

    Klucz prywatny leży w sprzętowym sejfie telefonu (Android Keystore)
    i wymaga biometrii przy każdym użyciu - serwer zna tylko klucz publiczny
    i sprawdza nim podpis jednorazowego wyzwania. Odcisk palca nigdy nie
    opuszcza telefonu. Odłączenie urządzenia działa natychmiast.
    """

    __tablename__ = "urzadzenia_mobilne"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("portal_users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    nazwa: Mapped[str] = mapped_column(String(200), nullable=False)
    # Klucz publiczny EC P-256, SubjectPublicKeyInfo w DER, base64.
    klucz_publiczny: Mapped[str] = mapped_column(Text, nullable=False)
    dodano: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ostatnio_uzyte: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ostatnie_pelne_logowanie: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False)
    # Znacznik czasu (ms) ostatnio przyjętego wyzwania - każde wyzwanie
    # przechodzi raz, a starsze od już użytego wcale.
    ostatnie_wyzwanie: Mapped[int | None] = mapped_column(BigInteger)
    odlaczono: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    powod_odlaczenia: Mapped[str | None] = mapped_column(String(200))
