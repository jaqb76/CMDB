# Odtworzenie CMDB na czystym serwerze

Poniższa procedura służy do pełnego odtworzenia produkcyjnej instalacji CMDB na nowym
serwerze Ubuntu z Linux. Odtwarzane są: źródła aplikacji, konfiguracja, certyfikaty,
baza PostgreSQL oraz wolumeny z załącznikami i wydaniami agentów.

> **Poufne dane.** Archiwum zawiera `.env`, certyfikaty i dane aplikacji.
> Przechowuj je zaszyfrowane i przenoś przez bezpieczny kanał. Nie dodawaj ich do
> repozytorium ani nie publikuj ich w logach.

## 1. Przygotuj nowy serwer

Zainstaluj Ubuntu i Docker Compose:

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 ca-certificates
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

Po tej komendzie wyloguj się i zaloguj ponownie albo uruchom nową sesję z grupą
`docker`. Sprawdź środowisko:

```bash
docker version
docker compose version
```

Serwer produkcyjny CMDB używa PostgreSQL 16. Muszą być dostępne porty 80 i 443 oraz
wychodzące połączenie HTTPS.

## 2. Weryfikuj paczkę kopii

Przygotuj katalog z plikami kopii:

- `cmdb-files.tar` — kod, `.env`, certyfikaty i wolumeny Docker,
- `cmdb-db.dump` — zrzut PostgreSQL w formacie własnym `pg_dump -Fc`,
- `cmdb-db-globals.sql` — role i ustawienia globalne PostgreSQL,
- `SHA256SUMS.txt` — sumy kontrolne plików kopii.

Uruchom weryfikację:

```bash
sha256sum -c SHA256SUMS.txt
```

Nie kontynuuj, gdy suma kontrolna się nie zgadza.

## 3. Rozpakuj kod i wolumeny

Na czystym serwerze rozpakuj zawartość archiwum do `/`:

```bash
sudo tar -C / -xf cmdb-files.tar root/CMDB opt/cmdb-agent var/lib/docker/volumes
```

Typowa zawartość to:

- `/root/CMDB` — repozytorium i konfiguracja produkcyjna,
- `/root/CMDB/deploy/.env` — sekretne ustawienia środowiska,
- `/root/CMDB/deploy/certs/` — certyfikat i klucz prywatny,
- wolumeny `deploy_releases`, `deploy_helpdesk`, `deploy_wiedza`, `deploy_kopie`.

Należy przywrócić archiwum z zatrzymanym Dockerem. Jeśli Docker był już uruchomiony,
uruchom najpierw czyste wolumeny i skopiuj dane ręcznie zamiast zastępować katalogi
Bazy danych działającego serwera.

Sprawdź pliki:

```bash
sudo ls -l /root/CMDB/deploy/.env
sudo ls -l /root/CMDB/deploy/certs/fullchain.pem /root/CMDB/deploy/certs/privkey.pem
sudo docker volume ls | grep '^deploy_'
```

## 4. Ustaw uprawnienia konfiguracji

```bash
sudo chmod 600 /root/CMDB/deploy/.env
sudo chmod 600 /root/CMDB/deploy/certs/privkey.pem
sudo chmod 755 /root/CMDB
```

Jeśli użytkownik niezależny od `root` ma zarządzać aplikacją, przenieś katalog
repozytorium z `/root/CMDB` do katalogu jego pracy i dostosuj w Compose ścieżki.
W niniejszej procedurze Docker Compose jest uruchamiany przez `sudo`.

## 5. Przywróć role i utwórz bazę

Uruchom tylko bazę PostgreSQL:

```bash
cd /root/CMDB
sudo docker compose -f deploy/docker-compose.yml up -d db
sudo docker compose -f deploy/docker-compose.yml ps
```

Nadaj nazwę kontenerowi zgodną z Twoją instalacją. Odtwarzając ten backup z codziennego
stosu nazwa jest zwykle `deploy-db-1`.

Poczekaj na stan `healthy`, potem odtwórz role globalne:

```bash
sudo docker exec -i deploy-db-1 psql -U postgres -d postgres \
  < cmdb-db-globals.sql
```

Plik `cmdb-db-globals.sql` może zawierać role istniejącej bazy. Jeśli przywracasz na
czystym serwerze i role nie istnieją, polecenie wykonuje zwykle czysty import.

Utwórz bazę tylko wtedy, gdy nie została utworzona przez Docker Compose:

```bash
sudo docker exec deploy-db-1 psql -U postgres -d postgres \
  -c "CREATE DATABASE cmdb OWNER cmdb;"
```

Ta komenda zwróci błąd, jeśli baza już istnieje — można ją zignorować po sprawdzeniu,
że baza działa.

## 6. Odtwórz dane PostgreSQL

Z katalogu kopii uruchom:

```bash
sudo docker exec -i deploy-db-1 pg_restore \
  -U cmdb -d cmdb --clean --if-exists \
  < cmdb-db.dump
```

Sprawdź liczbę tabel:

```bash
sudo docker exec deploy-db-1 psql -U cmdb -d cmdb -v ON_ERROR_STOP=1 \
  -c "SELECT count(*) AS tabel FROM information_schema.tables WHERE table_schema='public';"
```

Spodziewana liczba zależy od wersji kopii; przy PostgreSQL 16 i tym backupie była to
64 tabele.

## 7. Uruchom pełny CMDB

```bash
cd /root/CMDB
sudo docker compose -f deploy/docker-compose.yml up -d --build
sudo docker compose -f deploy/docker-compose.yml ps
```

Sprawdź zdrowie usługi:

```bash
curl -kfsS https://127.0.0.1/api/v1/health
sudo docker compose -f deploy/docker-compose.yml logs --tail=100 server
```

Oczekiwana odpowiedź zawiera `"status":"ok"`. Kontenery `db`, `server` i `proxy`
muszą być w stanie `Up` lub `healthy`.

## 8. DNS i certyfikat

W nowym środowisku podmień DNS `CMDB_PUBLIC_URL` na adres nowego serwera albo
zaktualizuj adres w `deploy/.env`. Wymagane wartości to co najmniej:

- `POSTGRES_PASSWORD`,
- `POSTGRES_DB`,
- `POSTGRES_USER`,
- `CMDB_SECRET_KEY`,
- `CMDB_PUBLIC_URL`,
- `CMDB_PROXY_SUBNET` i `CMDB_PROXY_IP`, jeśli sieć produkcyjna jest zmieniona.

Jeśli certyfikat był wystawiony dla oryginalnej nazwy DNS, nie będzie ważny dla adresu
IP. Dla testu można użyć `curl -k`, ale na produkcji użyj certyfikatu dla nowej nazwy
DNS i umieść go jako:

- `/root/CMDB/deploy/certs/fullchain.pem`,
- `/root/CMDB/deploy/certs/privkey.pem`.

Po zmianie certyfikatu lub konfiguracji nginx:

```bash
sudo docker compose -f /root/CMDB/deploy/docker-compose.yml up -d --force-recreate proxy
```

## 9. Zmiana hasła użytkownika po restore

Listę kont sprawdź przez bazę:

```bash
sudo docker exec deploy-db-1 psql -U cmdb -d cmdb \
  -c "SELECT id,email,role FROM portal_users ORDER BY email;"
```

Zresetuj hasło interaktywnie:

```bash
sudo docker exec -it deploy-server-1 python -m cmdb_server.cli \
  user-password --email adres@firma.pl
```

Jeśli wymagane jest również zdjęcie blokady logowania:

```bash
sudo docker exec deploy-server-1 python -m cmdb_server.cli \
  odblokuj --email adres@firma.pl
sudo docker exec deploy-server-1 python -m cmdb_server.cli \
  odblokuj --ip 203.0.113.10
```

Nazwę kontenera serwera sprawdź poleceniem `docker ps` i zastąp `deploy-server-1`.
Zastąp adres IP przykładowym rzeczywistym adresem publicznym użytkownika.

## 10. Kontrola po odtworzeniu

```bash
# Kontenery
sudo docker compose -f /root/CMDB/deploy/docker-compose.yml ps

# API
curl -kfsS https://127.0.0.1/api/v1/health

# Logi
sudo docker compose -f /root/CMDB/deploy/docker-compose.yml logs --tail=100 server

# Wolumeny
sudo docker volume ls | grep '^deploy_'

# Baza
sudo docker exec deploy-db-1 psql -U cmdb -d cmdb \
  -c "SELECT count(*) FROM portal_users;"
```

Po pełnym zalogowaniu sprawdź:

- listę maszyn i ostatnie raporty,
- załączniki helpdesku,
- artykuły i załączniki wiedzy,
- wydania agentów,
- logowanie użytkowników i reset 2FA,
- poprawność publicznego adresu w skryptach instalacyjnych agentów.

## 11. Najczęstsze problemy

### Brak Docker Compose

Zainstaluj ponownie wtyczkę:

```bash
sudo apt-get install -y docker-compose-v2
```

### Brak wolumenu po rozpakowaniu

Sprawdź archiwum i katalog Docker:

```bash
sudo tar -tf cmdb-files.tar | grep 'var/lib/docker/volumes'
sudo ls -la /var/lib/docker/volumes
```

Nie kopuj wolumenów za pomocą zwykłego `tar` do działającego Docker Engine. Najpierw
zatrzymaj kontenery i wykonaj kopię na poziomie katalogów wolumenów.

### Baza się nie inicjalizuje

Jeśli wolumen `deploy_pgdata` istnieje i zawiera dane z oryginalnego hosta, Docker nie
uruchomi ponownie inicjalizacji standardowego obrazu PostgreSQL. Wtedy przywróć dane
poleceniem `pg_restore` zamiast usuwania wolumenu.

### Logowanie nadal zwraca 429

Nastąpiła blokada IP. Zdejmij ją poleceniem `odblokuj --ip ADRES_IP` oraz blokadę
konta poleceniem `odblokuj --email EMAIL`. Przeładowanie strony nie wystarczy, jeśli
blokada jest nadal wpisana w bazie.

### Brak endpointu przez IP

Sprawdź natychmiast endpoint przez localhost i poprawny Host:

```bash
curl -kfsS -H 'Host: cmdb.newcenter.pl' https://127.0.0.1/api/v1/health
```

Następnie sprawdź certyfikat i DNS publiczny.
