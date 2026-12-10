# Odtworzenie CMDB na czystym serwerze

Poniższa procedura służy do pełnego odtworzenia produkcyjnej instalacji CMDB na nowym
serwerze z Ubuntu. Odtwarzane są: kod aplikacji, konfiguracja, certyfikaty, baza
PostgreSQL oraz wolumeny z załącznikami i wydaniami agentów.

To droga dla kopii całego serwera (archiwum plików i osobny zrzut bazy). Archiwum
z wbudowanej kopii zapasowej (`cli kopia` albo panel → **Kopie zapasowe**) odtwarza się
inaczej — patrz [`kopie-zapasowe.md`](kopie-zapasowe.md#przenosiny-na-inny-serwer).

> **Poufne dane.** Kopia zawiera `.env`, certyfikaty i dane aplikacji. Przechowuj ją
> zaszyfrowaną i przenoś bezpiecznym kanałem. Nie dodawaj jej do repozytorium i nie
> wklejaj jej zawartości do logów ani zgłoszeń.

Polecenia wykonuj jako root (`sudo -i`): repozytorium leży w `/root/CMDB`, do którego
zwykły użytkownik nie ma dostępu.

## 1. Przygotuj nowy serwer

Zainstaluj Dockera z wtyczką Compose i sprawdź, czy działa:

```bash
apt-get update
apt-get install -y docker.io docker-compose-v2 ca-certificates
systemctl enable --now docker
docker version
docker compose version
```

PostgreSQL 16 przychodzi jako obraz kontenera (`postgres:16-alpine`) — nie instaluj go
na hoście. Serwer musi mieć wolne porty 80 i 443 oraz wychodzący dostęp HTTPS.

## 2. Sprawdź kopię

W katalogu kopii powinny być:

- `cmdb-files.tar` — kod, `.env`, certyfikaty i wolumeny Dockera,
- `cmdb-db.dump` — zrzut bazy z `pg_dump -Fc` (format custom),
- `cmdb-db-globals.sql` — role i ustawienia globalne PostgreSQL,
- `SHA256SUMS.txt` — sumy kontrolne plików kopii.

Wskaż katalog kopii (zmienna przyda się w kolejnych krokach) i sprawdź sumy:

```bash
KOPIA=/root/kopia-cmdb
cd "$KOPIA"
sha256sum -c SHA256SUMS.txt
```

Jeśli któraś suma się nie zgadza, nie kontynuuj.

## 3. Rozpakuj kod i wolumeny

Wolumeny trafiają prosto do `/var/lib/docker/volumes`, więc na czas rozpakowywania
Docker musi być zatrzymany — w kroku 1 został uruchomiony. Rozpakowanie pod działający
Docker może uszkodzić jego metadane wolumenów.

```bash
systemctl stop docker.socket docker
tar -C / -xf "$KOPIA/cmdb-files.tar" root/CMDB var/lib/docker/volumes
systemctl start docker
```

Typowa zawartość:

- `/root/CMDB` — repozytorium i konfiguracja produkcyjna,
- `/root/CMDB/deploy/.env` — sekrety i ustawienia środowiska,
- `/root/CMDB/deploy/certs/` — certyfikat i klucz prywatny,
- wolumeny `deploy_releases`, `deploy_helpdesk`, `deploy_wiedza`, `deploy_kopie`
  (jeśli archiwum zawiera też `deploy_pgdata`, patrz „Baza się nie inicjalizuje”
  w sekcji 11).

Agenta CMDB, jeśli działał na starym serwerze, zainstaluj od nowa poleceniem z zakładki
**Instalacja agenta**. Sam katalog `/opt/cmdb-agent` nie wystarczy: konfiguracja agenta
leży w `/etc/cmdb-agent`, a jego usługi w systemd.

Sprawdź pliki:

```bash
ls -l /root/CMDB/deploy/.env
ls -l /root/CMDB/deploy/certs/fullchain.pem /root/CMDB/deploy/certs/privkey.pem
docker volume ls -q | grep '^deploy_'
```

## 4. Ustaw uprawnienia konfiguracji

```bash
chmod 600 /root/CMDB/deploy/.env /root/CMDB/deploy/certs/privkey.pem
```

Procedura zakłada, że CMDB stoi w `/root/CMDB`, tak jak na starym serwerze. Jeśli
aplikacją ma zarządzać inny użytkownik niż `root`, przenieś katalog do jego katalogu
domowego. Ścieżki w `docker-compose.yml` są względne, więc zmienić trzeba tylko
ścieżki w tej procedurze i we wpisie crona z kopią zapasową.

## 5. Uruchom bazę i odtwórz role

Uruchom tylko kontener bazy:

```bash
cd /root/CMDB/deploy
docker compose up -d db
docker compose ps
```

Wszystkie dalsze polecenia `docker compose` wykonuj z katalogu `/root/CMDB/deploy`.
Compose znajdzie tam `docker-compose.yml` i `.env`, a projekt dostanie nazwę `deploy`,
tak jak na starym serwerze — stąd nazwy wolumenów `deploy_*`.

Poczekaj, aż `db` będzie w stanie `healthy`, potem odtwórz role globalne:

```bash
docker compose exec -T db psql -U cmdb -d postgres < "$KOPIA/cmdb-db-globals.sql"
```

Superużytkownikiem bazy jest konto z `POSTGRES_USER` (domyślnie `cmdb`), założone przez
obraz PostgreSQL przy pierwszym starcie. Roli `postgres` w tym kontenerze nie ma, więc
`psql -U postgres` skończy się błędem `role "postgres" does not exist`. Komunikat
`role "cmdb" already exists` przy imporcie ról jest spodziewany — można go zignorować.

Bazy `cmdb` nie trzeba zakładać: obraz tworzy ją przy pierwszym starcie na pustym
wolumenie (`POSTGRES_DB`). Sprawdź tylko, czy jest:

```bash
docker compose exec -T db psql -U cmdb -d postgres -c '\l cmdb'
```

Gdyby jej nie było, utwórz ją:

```bash
docker compose exec -T db psql -U cmdb -d postgres -c "CREATE DATABASE cmdb OWNER cmdb;"
```

## 6. Odtwórz dane PostgreSQL

```bash
docker compose exec -T db pg_restore -U cmdb -d cmdb --clean --if-exists \
  < "$KOPIA/cmdb-db.dump"
```

Sprawdź liczbę tabel:

```bash
docker compose exec -T db psql -U cmdb -d cmdb -v ON_ERROR_STOP=1 \
  -c "SELECT count(*) AS tabel FROM information_schema.tables WHERE table_schema='public';"
```

Spodziewana liczba zależy od wersji kopii; przy kopii, na której sprawdzano tę
procedurę (PostgreSQL 16), były to 64 tabele.

## 7. Uruchom pełny CMDB

```bash
cd /root/CMDB/deploy
export CMDB_WERSJA="$(git -C /root/CMDB log -1 --format='%h (%cs)')"
docker compose up -d --build
docker compose ps
```

`CMDB_WERSJA` trafia do obrazu i do stopki panelu — tak samo robi `deploy/wdroz.sh`.
Bez niej serwer poda wersję „nieznana”.

Sprawdź, czy serwer odpowiada:

```bash
curl -kfsS https://127.0.0.1/api/v1/health
docker compose logs --tail=100 server
```

Oczekiwana odpowiedź zawiera `"status":"ok"` i numer wersji. Kontenery `db`, `server`
i `proxy` muszą być w stanie `Up`, a `db` i `server` dodatkowo `healthy`.

## 8. DNS i certyfikat

`.env` pochodzi z kopii, więc powinien być kompletny. Upewnij się, że są w nim
co najmniej:

- `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_USER`,
- `CMDB_SECRET_KEY` — **ten sam co na starym serwerze**. Szyfruje zapisane w bazie
  sekrety (m.in. 2FA, hasła skrzynki helpdesku, LDAP, Nutanix); z innym kluczem baza
  wstanie bez błędu, ale te funkcje przestaną działać,
- `CMDB_PUBLIC_URL`,
- `CMDB_PROXY_SUBNET` i `CMDB_PROXY_IP`, jeśli na nowym serwerze domyślna sieć
  `172.30.77.0/24` koliduje z inną.

Jeśli serwer zachowuje nazwę, skieruj jej rekord DNS (adres z `CMDB_PUBLIC_URL`) na nowy
serwer. Jeśli nazwa ma być inna, zmień `CMDB_PUBLIC_URL` w `deploy/.env` i odtwórz
kontener poleceniem `docker compose up -d server`. Pamiętaj wtedy, że zainstalowane
agenty nadal łączą się pod starym adresem, a adres zwrotny logowania kontem Google,
Microsoft czy GitHub jest zarejestrowany u dostawcy na starą nazwę.

Certyfikat wystawiony dla nazwy DNS nie będzie ważny dla adresu IP. Do testów wystarczy
`curl -k`, ale na produkcji użyj certyfikatu dla właściwej nazwy i umieść go jako:

- `/root/CMDB/deploy/certs/fullchain.pem`,
- `/root/CMDB/deploy/certs/privkey.pem`.

Po zmianie certyfikatu lub konfiguracji nginx:

```bash
docker compose up -d --force-recreate proxy
```

## 9. Hasła i blokady kont po odtworzeniu

Hasła wracają razem z bazą. Jeśli mimo to trzeba komuś ustawić nowe, listę kont
odczytasz z bazy:

```bash
docker compose exec -T db psql -U cmdb -d cmdb \
  -c "SELECT id, email, role, is_superadmin FROM portal_users ORDER BY email;"
```

Nowe hasło konta lokalnego (polecenie zapyta o nie interaktywnie; `--bez-2fa` zdejmuje
dodatkowo weryfikację dwuetapową, np. po zgubieniu telefonu):

```bash
docker compose exec server python -m cmdb_server.cli \
  user-password --email adres@firma.pl
```

Zdjęcie blokady logowania — konta albo adresu IP, z którego przychodziły próby:

```bash
docker compose exec server python -m cmdb_server.cli odblokuj --email adres@firma.pl
docker compose exec server python -m cmdb_server.cli odblokuj --ip 203.0.113.10
```

Zamiast przykładowego `203.0.113.10` podaj rzeczywisty adres publiczny, z którego
logował się użytkownik.

## 10. Kontrola po odtworzeniu

```bash
cd /root/CMDB/deploy

# Kontenery
docker compose ps

# API
curl -kfsS https://127.0.0.1/api/v1/health

# Logi
docker compose logs --tail=100 server

# Wolumeny
docker volume ls -q | grep '^deploy_'

# Baza
docker compose exec -T db psql -U cmdb -d cmdb -c "SELECT count(*) FROM portal_users;"
```

Po zalogowaniu do panelu sprawdź:

- listę maszyn i ostatnie raporty,
- załączniki helpdesku i odbieranie poczty ze skrzynki helpdesku,
- artykuły i załączniki bazy wiedzy,
- wydania agentów,
- logowanie użytkowników, także z weryfikacją dwuetapową,
- poprawność publicznego adresu w skryptach instalacyjnych agentów,
- wpis crona z nocną kopią zapasową — crontab hosta nie jest odtwarzany tą procedurą
  (patrz [`kopie-zapasowe.md`](kopie-zapasowe.md#codziennie-o-300)).

## 11. Najczęstsze problemy

### Brak Docker Compose

Gdy `docker compose version` zgłasza nieznane polecenie, doinstaluj wtyczkę:

```bash
apt-get install -y docker-compose-v2
```

### Brak wolumenu po rozpakowaniu

Sprawdź, jakie wolumeny są w archiwum i w katalogu Dockera:

```bash
tar -tf "$KOPIA/cmdb-files.tar" | grep '^var/lib/docker/volumes/' | cut -d/ -f1-5 | sort -u
ls -la /var/lib/docker/volumes
```

Nie rozpakowuj wolumenów, gdy Docker działa — zatrzymaj go, rozpakuj archiwum i uruchom
go ponownie, jak w kroku 3.

### Baza się nie inicjalizuje

Jeśli wolumen `deploy_pgdata` przyszedł z archiwum i zawiera dane ze starego serwera,
obraz PostgreSQL pomija inicjalizację: zmienne `POSTGRES_*` nie mają wtedy wpływu,
a hasło roli `cmdb` jest takie jak na starym serwerze (musi się zgadzać
z `POSTGRES_PASSWORD` w `.env`). Nie usuwaj wtedy wolumenu, tylko odtwórz dane
poleceniem `pg_restore` (krok 6).

Jeśli baza z takim wolumenem w ogóle nie wstaje (pliki skopiowane z działającej bazy
bywają niespójne), zatrzymaj ją, usuń wolumen poleceniem
`docker volume rm deploy_pgdata` i zacznij od kroku 5 — `cmdb-db.dump` jest pełną kopią
danych.

### Logowanie nadal zwraca 429

To blokada po nieudanych próbach logowania. Jest zapisana w bazie, więc nie zdejmie jej
ani przeładowanie strony, ani restart kontenera. Zdejmij blokadę adresu
(`odblokuj --ip ADRES_IP`) i konta (`odblokuj --email EMAIL`), jak w sekcji 9.

Kod 429 zwraca też nginx po kilku szybkich próbach logowania z rzędu — ta blokada
mija sama po minucie.

### Serwer nie odpowiada pod swoją nazwą

Sprawdź odpowiedź lokalnie, podając nazwę serwera w nagłówku `Host`:

```bash
curl -kfsS -H 'Host: cmdb.newcenter.pl' https://127.0.0.1/api/v1/health
```

Jeśli lokalnie działa, sprawdź publiczny DNS, zaporę (porty 80 i 443) i certyfikat.
