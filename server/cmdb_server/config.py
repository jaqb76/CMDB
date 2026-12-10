"""Konfiguracja serwera CMDB (zmienne środowiskowe / plik .env)."""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CMDB_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    env: Literal["dev", "prod"] = "dev"

    # PostgreSQL - jedyny wspierany silnik, także w developmencie i testach.
    # Wcześniej dev i testy chodziły na SQLite. Wygoda kosztowała więcej, niż
    # dawała: SQLite nie ma typu boolean ani JSONB, więc migracje i zapytania
    # zachowywały się tam inaczej niż na produkcji, a różnica wychodziła
    # dopiero przy starcie serwera klienta. Jeden silnik wszędzie znaczy, że
    # to, co przeszło testy, zadziała tak samo na produkcji.
    database_url: str = "postgresql+psycopg://cmdb:cmdb@localhost:5432/cmdb"

    # Klucz do podpisywania ciasteczek sesyjnych. W prod MUSI być ustawiony.
    secret_key: str = "dev-only-insecure-key-change-me"

    session_cookie: str = "cmdb_session"
    session_max_age: int = 8 * 3600

    # Po ilu nieudanych próbach logowanie zostaje zablokowane i na ile godzin.
    # Blokada obejmuje konto ORAZ adres, z którego przyszły próby.
    login_max_failures: int = 3
    login_lockout_hours: int = 24

    # Weryfikacja dwuetapowa (TOTP) obowiązkowa dla lokalnych kont
    # superadmina. Domyślnie wyłączona, żeby aktualizacja nie zaskoczyła
    # nikogo ekranem konfiguracji - zalecamy włączenie na produkcji.
    mfa_superadmin: bool = False
    # Ważność linków jednorazowych.
    zaproszenie_dni: int = Field(default=7, ge=1, le=60)
    reset_hasla_minut: int = Field(default=60, ge=10, le=24 * 60)

    # Logowanie kontem zewnętrznym - wyłącznie dla osób z zaproszeniem.
    # Dostawca jest włączony, gdy ma ustawiony identyfikator i sekret
    # aplikacji zarejestrowanej u niego. Adres zwrotny do zarejestrowania:
    # <CMDB_PUBLIC_URL>/login/zewn/callback
    google_client_id: str = ""
    google_client_secret: SecretStr = SecretStr("")
    microsoft_client_id: str = ""
    microsoft_client_secret: SecretStr = SecretStr("")
    github_client_id: str = ""
    github_client_secret: SecretStr = SecretStr("")

    # Wymuszenie HTTPS (Secure cookie + HSTS + redirect). Wyłączane tylko w dev.
    require_https: bool = False

    # Ile snapshotów trzymamy per maszyna (0 = bez limitu).
    snapshot_retention: int = 50

    # Maksymalny rozmiar raportu przyjmowany od agenta.
    max_report_bytes: int = 8 * 1024 * 1024

    # Katalog z wgranymi wersjami agenta (pliki .exe rozsyłane na maszyny).
    release_dir: str = "./releases"
    # Załączniki zgłoszeń helpdesku. Osobny katalog od wydań agenta: te pliki
    # przysyła klient, więc nie mogą leżeć obok plików, które serwer wydaje
    # jako zaufane.
    helpdesk_dir: str = "./helpdesk"
    # Górna granica jednego załącznika. Skrzynka i tak odrzuci większe, ale
    # serwer nie może polegać na cudzych limitach.
    helpdesk_zalacznik_mb: int = 25
    # Załączniki artykułów bazy wiedzy. Osobny katalog, bo to pliki wgrywane
    # przez zespół, a nie przysyłane przez klientów - i osobno je się
    # przenosi oraz odtwarza z kopii.
    wiedza_dir: str = "./wiedza"
    # Górna granica jednego załącznika artykułu. Odpowiednik w nginx:
    # location dla /wiedza/a/.../zalaczniki w deploy/nginx.
    wiedza_zalacznik_mb: int = 16

    # --- kopie zapasowe ---
    # Katalog archiwów. Ten sam dla nocnego zadania i dla panelu, żeby lista
    # w panelu pokazywała to, co faktycznie leży na dysku.
    kopie_dir: str = "./kopie"
    # Ile kopii trzymamy. Dzienne rotują się codziennie, tygodniowe to kopie
    # z niedzieli - razem daje to miesiąc wstecz bez trzymania trzydziestu
    # plików.
    kopie_dziennych: int = 7
    kopie_tygodniowych: int = 4
    # Maksymalny rozmiar archiwum przyjmowanego przez formularz przywracania.
    # Większej kopii nie przepchniesz przeglądarka - zostaje scp i CLI.
    max_kopia_bytes: int = 512 * 1024 * 1024

    # --- oznaczenie instancji ---
    # Pusty napis znaczy produkcje: żaden pasek, żaden prefiks w tytule.
    # Na instancji testowej napis pojawia się u góry każdej strony i w tytule
    # karty przeglądarki - właściwą kartę znajduje się po tytule, nie po
    # kolorze. Etykieta jest tekstem, a nie flaga, bo obsługuje też instalacje
    # zapasowa ("KOPIA Z 17.09") i szkoleniowa.
    instancja: str = ""
    # Barwa z zamkniętej listy, nie dowolny kolor: wartość trafia do CSS jako
    # KLASA, bo Content-Security-Policy tej aplikacji ma style-src 'self'
    # i atrybut style="" jest w przeglądarce ignorowany.
    instancja_barwa: Literal["bursztyn", "czerwony", "fiolet", "zielony"] = "bursztyn"

    @property
    def etykieta_instancji(self) -> str:
        """Napis do paska. Na dev włącza się sam, nawet przy pustym polu.

        Zapomnieć można w obie strony, ale tylko jedna boli: instancja testowa
        wyglądająca jak produkcja. Dlatego CMDB_ENV=dev wystarcza, żeby
        oznaczenie było widać.
        """
        if self.instancja.strip():
            return self.instancja.strip()
        return "DEVELOPMENT" if self.env == "dev" else ''
    # Independent trust root, deployed by server operations, NEVER populated
    # from an upload/footer. SHA-256 -> {version, arch} of tested Windows workers.
    # Empty by default: no Windows worker can be activated/distributed.
    trusted_windows_builds: dict[str, dict[str, str]] = Field(default_factory=dict)
    release_import_enabled: bool = False
    release_repository: str = "jaqb76/CMDB"
    release_ref: str = "refs/heads/main"
    release_public_keys: dict[str, str] = Field(default_factory=dict)
    release_github_token: SecretStr = SecretStr("")
    release_import_interval: int = Field(default=300, ge=60, le=86400)

    @field_validator("release_public_keys", mode="before")
    @classmethod
    def empty_release_keys(cls, value):
        return {} if value is None else value

    @field_validator("release_public_keys")
    @classmethod
    def check_release_keys(cls, value):
        from .release_manifest import decode, key_id
        for identifier, public in value.items():
            if key_id(decode(public, 32)) != identifier:
                raise ValueError("release_public_keys: identyfikator nie odpowiada kluczowi")
        return value

    @field_validator("release_repository")
    @classmethod
    def check_release_repository(cls, value):
        import re
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value):
            raise ValueError("release_repository wymaga owner/repository")
        return value

    @field_validator("trusted_windows_builds", mode="before")
    @classmethod
    def empty_trust_catalog(cls, value):
        return {} if value is None else value

    @field_validator("trusted_windows_builds")
    @classmethod
    def validate_trusted_builds(cls, value):
        import re
        for digest, build in value.items():
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("trusted_windows_builds: wymagany mały hex SHA-256")
            if (set(build) != {"version", "arch"} or
                    not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?", build["version"]) or
                    build["arch"] not in {"x86_64", "x86", "aarch64", "arm"}):
                raise ValueError("trusted_windows_builds: wymagane version i arch sprawdzonego workera")
        return value
    # Wgrywana wersja agenta jest znacznie większa niż raport - spakowany
    # PyInstallerem agent z interfejsem ma około 30 MB.
    max_release_bytes: int = 128 * 1024 * 1024

    # Publiczny adres serwera, wpisywany w wydawany skrypt instalacyjny.
    # Za pośrednikiem (nginx) adres z żądania bywa adresem kontenera, więc
    # zgadywanie go z nagłówków kończyłoby się instalacja wskazująca w nicość.
    public_url: str = ""

    # Katalog ze źródłami agenta - jest tylko w repozytorium, nie w obrazie
    # produkcyjnym. Gdy istnieje, serwer sam odświeża paczkę do pobrania.
    agent_source_dir: str = ""

    # Katalog z paczką źródeł agenta. Domyślnie ten sam co magazyn wydań, ale
    # w obrazie produkcyjnym musi być osobny: wydania wgrywa administrator
    # i żyją w wolumenie, a paczka jest częścią obrazu i zmienia się razem
    # z kodem. Pusty wolumen podmontowany na magazyn wydań przysłoniłby ją.
    agent_bundle_dir: str = ""

    # Klucz do NVD. Bez niego limit wynosi 5 zapytań na 30 sekund, z nim 50 -
    # przy większej flocie różnica między kilkoma minutami a godzina.
    # Bezpłatny: https://nvd.nist.gov/developers/request-an-api-key
    nvd_api_key: str = ""

    # Co ile godzin serwer sam pobiera dane o podatnościach (kanały dystrybucji
    # i brakujące oceny CVSS). Dystrybucje wydaja poprawki codziennie, więc
    # doba to rozsądny rytm. 0 wyłącza pobieranie w tle - zostaje przycisk
    # na stronie Podatności.
    cve_refresh_hours: int = Field(default=24, ge=0)

    # --- monitorowanie usług i certyfikatów ---
    # Sonduje AGENT, nie serwer: usługa żyje w sieci klienta, której serwer
    # zwykle nie widzi. Serwer wydaje politykę, przyjmuje wyniki i powiadamia.
    monitoring_enabled: bool = True
    # Co ile sekund agent ma przysyłać podsumowanie okresu. Awarie idą osobno
    # i natychmiast, więc ten odstęp dotyczy wyłącznie potwierdzeń, że
    # wszystko działa - a takie potwierdzenie to jeden wiersz na cel.
    monitoring_report_seconds: int = Field(default=900, ge=60, le=3600)
    # Ile celów może mieć jedna firma.
    monitoring_max_targets: int = Field(default=200, ge=1, le=5000)
    # Ile celów wolno przypisać jednemu agentowi. Agent sonduje z maszyny,
    # która ma też inną pracę do wykonania - przy dwustu celach co minutę
    # monitorowanie przestaje być dodatkiem, a zaczyna być jej głównym zajęciem.
    monitoring_max_per_agent: int = Field(default=50, ge=1, le=500)
    # Ile dni trzymamy okna i przerwy. Dostępność liczy się z historii, więc
    # musi ona sięgać dalej niż okno, które pokazujemy w panelu.
    monitoring_history_days: int = Field(default=90, ge=1, le=730)
    # Adres pętli zwrotnej jako cel jest domyślnie zabroniony: 127.0.0.1
    # w panelu znaczy "maszyna agenta", a nie to, co zwykle ma na myśli
    # wpisujący - i takiego celu nie da się sprawdzić z zewnątrz.
    monitoring_allow_loopback: bool = False

    # Po ilu godzinach bez kontaktu maszyna jest oznaczana jako "stale".
    stale_after_hours: int = 48

    # Co ile sekund agent ma raportować (serwer narzuca to w odpowiedzi).
    report_interval_seconds: int = 3600

    log_level: str = "INFO"

    @field_validator("secret_key")
    @classmethod
    def _check_secret(cls, v: str, info) -> str:
        return v

    def validate_for_runtime(self) -> None:
        """Twarde zabezpieczenia, które nie mogą przejść na produkcje."""
        # Silnik bazy sprawdzamy w KAŻDYM trybie, nie tylko na produkcji.
        # Kod używa JSONB, blokad doradczych i indeksów GIN - na innym silniku
        # nie tyle działa gorzej, co nie działa wcale, a komunikat "nieznana
        # funkcja pg_advisory_lock" w połowie startu nie mówi nikomu, o co chodzi.
        if self.release_import_enabled and (not self.release_public_keys or not self.release_ref.startswith("refs/heads/")):
            raise RuntimeError("Import wydań wymaga zaufanych kluczy i zatwierdzonej gałęzi")
        if not self.database_url.startswith("postgresql"):
            raise RuntimeError(
                "CMDB działa wyłącznie na PostgreSQL - ustaw CMDB_DATABASE_URL "
                "w postaci postgresql+psycopg://uzytkownik:haslo@host:5432/baza "
                f"(jest: {self.database_url.split('://')[0]})"
            )
        if self.env != "prod":
            return
        problems = []
        if self.secret_key == "dev-only-insecure-key-change-me" or len(self.secret_key) < 32:
            problems.append("CMDB_SECRET_KEY musi być ustawiony i mieć >= 32 znaki")
        if not self.require_https:
            problems.append("CMDB_REQUIRE_HTTPS musi być włączone w trybie prod")
        if problems:
            raise RuntimeError("Błędna konfiguracja produkcyjna: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    return Settings()
