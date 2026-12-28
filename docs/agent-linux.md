# Agent na Linuksie (Ubuntu, Debian, Raspberry Pi)

Agent jest napisany wyłącznie na bibliotece standardowej Pythona, więc na
Linuksie **nie trzeba go budować** — instaluje się go wprost ze źródeł. Ma to
znaczenie na Raspberry Pi: PyInstaller nie potrafi budować na inną
architekturę, więc plik zbudowany na maszynie x86 i tak by się tam nie
uruchomił.

Wymagania: Python 3.9+ (Ubuntu 22.04 ma 3.10, 24.04 ma 3.12), systemd, `sudo`.

## Instalacja

Jedno polecenie na maszynie docelowej — nic nie trzeba klonować ani budować:

```bash
curl -fsSL https://cmdb.firma.pl/download/install.sh \
  | sudo bash -s -- --token cmdb_ent_...
```

Skrypt pobiera z serwera źródła agenta, **sprawdza ich skrót SHA-256** i
uruchamia właściwy instalator. Adres serwera jest w skrypcie wpisany przez
sam serwer, więc nie podaje się go drugi raz. Gotowe polecenie z panelu:
zakładka **Instalacja agenta**.

Paczka wymaga tokenu firmowego — tego samego, którym maszyna się rejestruje.
Kto go nie ma, nie pobierze agenta.

Jeśli wolisz zrobić to ręcznie albo pracujesz na kopii repozytorium:

```bash
cd CMDB/agent/packaging
sudo ./install-agent.sh --server https://cmdb.firma.pl --token cmdb_ent_...
```

Skrypt kopiuje pakiet do `/opt/cmdb-agent`, zapisuje konfigurację w
`/etc/cmdb-agent/agent.conf` z prawami `0600` (jest w niej token firmowy),
rejestruje maszynę, zakłada usługę systemd i wysyła pierwszy raport.

Przydatne przełączniki:

| Przełącznik | Znaczenie |
|---|---|
| `--interval 4` | co ile godzin raportować (domyślnie 4) |
| `--ca-bundle /ścieżka/ca.pem` | własne PKI lub certyfikat self-signed zamiast systemowego magazynu |
| `--no-processes` | nie zbieraj listy procesów |

Certyfikat podany w `--ca-bundle` jest **kopiowany** do `/etc/cmdb-agent/ca.pem`, więc plik źródłowy (np. kopia w katalogu domowym albo w `/tmp`) można po instalacji skasować — agent go już nie potrzebuje.

## Cykl pracy

Agent **nie jest rezydentny** — zbiera dane, wysyła i kończy pracę, więc między
przebiegami nie zajmuje pamięci. Cykl zapewnia timer systemd, tak samo jak na
Windows robi to Harmonogram zadań:

```bash
systemctl list-timers cmdb-agent.timer     # kiedy następny przebieg
journalctl -u cmdb-agent.service           # dziennik przebiegów
cmdb-agent status                          # ostatnia poprawna synchronizacja
cmdb-agent doctor                          # diagnostyka połączenia etap po etapie
```

Timer jest **kalendarzowy** (`OnCalendar=*-*-* 00/4:00:00`), nie odstępowy.
To nie jest kosmetyka: `Persistent=true` systemd honoruje **wyłącznie** razem
z `OnCalendar=` — przy timerze monotonicznym (`OnUnitActiveSec=`) jest po cichu
ignorowane. Pi wyłączone na noc gubiło przez to pominięte przebiegi, mimo że
jednostka deklarowała `Persistent=true`.

Dochodzi `RandomizedDelaySec=10min`, żeby przy większej flocie maszyny nie
uderzały w serwer w tej samej sekundzie, oraz `OnBootSec=3min` na pierwszy
przebieg po starcie systemu.

Stan `inactive (dead)` w `systemctl status cmdb-agent.service` jest
**poprawny** — usługa jest typu `oneshot` i ma się kończyć między przebiegami.
Interesujący jest stan timera:

```bash
systemctl list-timers cmdb-agent.timer    # NEXT / LEFT / LAST / PASSED
```

Usługa działa z `ProtectSystem=strict` i `ProtectHome=true`: agent czyta dane
systemowe, ale zapisywać może wyłącznie do `/var/lib/cmdb-agent`.

### Druga jednostka: monitorowanie usług

Obok inwentaryzacji instalator zakłada `cmdb-agent-monitor.service` — usługę
**długo żyjącą** (`Type=simple`, `Restart=always`). Musi być osobna:
inwentaryzacja odpala się raz na kilka godzin i kończy, a sonda dostępności ma
chodzić co minutę — jedno w drugim zmieścić się nie da.

```bash
systemctl status cmdb-agent-monitor.service    # tu "active (running)" jest poprawne
journalctl -u cmdb-agent-monitor.service -f    # co i kiedy sonduje
```

Cele i ich odstępy przychodzą z serwera przy każdym pobraniu polityki, więc
zmiana w panelu działa bez wchodzenia na maszynę. Bez przypisanych celów
usługa tylko pyta o politykę i śpi — dlatego zakładamy ją zawsze.

Zatrzymanie **dokańcza raport**: agent łapie `SIGTERM` i wysyła ostatnie
podsumowanie (`TimeoutStopSec=30`), zanim zakończy pracę. Inaczej kwadrans
pomiarów przepadałby przy każdym restarcie. Otwarta przerwa i znane odciski
certyfikatów przeżywają restart — leżą w
`/var/lib/cmdb-agent/monitoring-state.json`.

Opis samego monitorowania:
[`monitorowanie-uslug.md`](monitorowanie-uslug.md).

## Czy monitorowanie usług działa

`cmdb-agent status` pokazuje osobną sekcję `monitorowanie uslug`: co ta maszyna
sprawdza, jak często i z jakim wynikiem ostatniej sondy. Gdy usługa
monitorowania nie wstała, agent mówi to wprost i podaje polecenie, które ją
uruchamia — sam panel tego nie rozróżni, bo cel bez wyników wygląda tam tak
samo jak cel nieprzypisany. Szczegóły: [monitorowanie usług](monitorowanie-uslug.md#sprawdzenie-z-poziomu-maszyny).

Uwaga przy aktualizacji w miejscu: podmienia ona program, ale **nie zakłada
jednostek systemowych**. Maszyna z agentem sprzed wydania z monitorowaniem
potrzebuje ponownego uruchomienia instalatora.

## Aktualizacja

Agent założony instalatorem aktualizuje się sam. Gdy w panelu wybrano dla niego
nowszą wersję, przy najbliższym przebiegu sprawdza podpis wydawcy, pobiera paczkę
źródeł, uruchamia ją próbnie i podmienia `/opt/cmdb-agent/cmdb_agent`. Gdy nowa
wersja nie wstaje, przywraca poprzednią.

Przyjmuje wyłącznie [podpisane wydania](automatyczne-wydania.md#podpis-sprawdza-też-agent)
nowsze od własnego. Paczki zbudowanej przez sam serwer, wgranej ręcznie albo
starszej nie zainstaluje. Wtedy — i zawsze, gdy agent zgłasza w panelu odmowę —
zostaje ponowne uruchomienie instalatora:

```bash
curl -fsSL https://cmdb.firma.pl/download/install.sh \
  | sudo bash -s -- --token cmdb_ent_...
```

Serwer wyda wtedy paczkę w wersji ustawionej w panelu, a instalator nadpisze
`/opt/cmdb-agent` i przeładuje usługę.

## Architektura procesora ma znaczenie

ELF dla x86-64 i ELF dla ARM64 to oba „linux”, ale plik zbudowany dla jednej
architektury nie uruchomi się na drugiej. Dlatego wydanie opisane jest parą
**system + architektura**, a serwer proponuje maszynie wyłącznie plik zgodny z
obiema. Architekturę odczytujemy z nagłówka pliku, nie z deklaracji
wgrywającego — nagłówek jest faktem, deklaracja bywa pomyłką.

Maszyna, która nie zaraportowała swojej architektury (agent starszy niż ta
zmiana), **nie dostaje żadnej propozycji aktualizacji**. Lepiej, żeby została
na swojej wersji, niż miała pobrać plik nie do uruchomienia.

Zbudowanie agenta dla Raspberry Pi wymaga uruchomienia skryptu budującego na
samym Pi — cross-kompilacja nie wchodzi w grę.

## Co agent zbiera na ARM

Raspberry Pi nie ma DMI/SMBIOS, z którego na maszynach x86 czytamy producenta,
model i numer seryjny. Agent sięga wtedy kolejno do:

1. `/sys/class/dmi/id/*` — maszyny x86 i część serwerów ARM,
2. `/proc/device-tree/model` — np. `Raspberry Pi 5 Model B Rev 1.0`,
3. `/proc/cpuinfo` — pola `Model`, `Hardware`, `Serial`, `Revision`.

Numer seryjny Pi pochodzi z `/proc/cpuinfo`, więc maszyna ma stabilny
identyfikator również bez DMI. Pozostałe sekcje — pakiety (dpkg/rpm), usługi
(systemd), konta lokalne, interfejsy sieciowe, dyski i pamięć — działają
tak samo jak na x86.

## Bez systemd

Gdy systemd nie jest dostępny (kontener, minimalny obraz), cykl można oprzeć
o cron:

```cron
17 */4 * * * root /usr/local/bin/cmdb-agent run >/dev/null 2>&1
```

Alternatywnie `cmdb-agent loop` działa w pętli z ustawionym interwałem —
wygodne w kontenerze, gdzie proces i tak ma żyć na pierwszym planie.

## Certyfikat self-signed

Przy certyfikacie wystawionym przez publiczny urząd certyfikacji (Let's Encrypt)
polecenia działają bez zmian. Certyfikatowi **self-signed** maszyna docelowa nie ma
powodu ufać i pobieranie się nie powiedzie.

Certyfikat trzeba wtedy dostarczyć **poza tym kanałem** — pobranie go z tego
samego serwera, któremu jeszcze nie ufamy, niczego nie dowodzi. Skopiuj plik
raz, np. przez `scp`, i wskaż go przy instalacji:

```bash
curl -fsSL --cacert /sciezka/ca.pem https://cmdb.firma.pl/download/install.sh \
  | sudo bash -s -- --token cmdb_ent_... --ca-bundle /sciezka/ca.pem
```

Instalator kopiuje certyfikat do `/etc/cmdb-agent/ca.pem`, więc plik źródłowy
można potem usunąć.

## Co serwer wydaje

| Adres | Dostęp | Zawartość |
|---|---|---|
| `GET /download/install.sh` | publiczny | skrypt startowy z wpisanym adresem serwera |
| `GET /download/agent-linux.tar.gz` | token firmowy | źródła agenta + instalator |
| `GET /download/agent-windows.exe` | token firmowy | wersja dla Windows obowiązująca tę firmę |

Skrypt startowy jest publiczny, bo nie ma w nim nic tajnego, a wymaganie tokenu
oznaczałoby podawanie go dwa razy w jednym poleceniu. Właściwe pliki agenta
wymagają tokenu.

Paczka jest **deterministyczna**: te same źródła dają bajt w bajt ten sam plik,
a więc i ten sam skrót. Buduje się ją po stronie serwera:

```bash
python -m cmdb_server.pakiet ../agent
```

W obrazie Dockera dzieje się to przy jego tworzeniu, bo katalog `server/` nie
zawiera źródeł agenta.
