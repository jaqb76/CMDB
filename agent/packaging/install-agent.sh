#!/usr/bin/env bash
# Instalacja agenta CMDB na Linuksie (Ubuntu, Debian, Raspberry Pi OS).
#
# Agent nie ma zależności poza biblioteką standardową Pythona, więc na
# Linuksie instalujemy go wprost ze źródeł - nie trzeba nic budować. Ma to
# znaczenie na Raspberry Pi: PyInstaller nie potrafi budować na inna
# architekturę, więc plik zbudowany na maszynie x86 i tak by się tam nie
# uruchomił.
#
# Cykliczne uruchamianie zapewnia timer systemd, tak samo jak na Windows
# robi to Harmonogram zadań - agent jest jednorazowy, a nie rezydentny.
#
#   sudo ./install-agent.sh --server https://cmdb.firma.pl --token cmdb_ent_...
#
set -euo pipefail

KATALOG_PROGRAMU="/opt/cmdb-agent"
KATALOG_KONFIGURACJI="/etc/cmdb-agent"
KATALOG_DANYCH="/var/lib/cmdb-agent"
NAZWA_USLUGI="cmdb-agent"
# Pełna ścieżka, a nie samo "cmdb-agent": sudo na RHEL/Rocky/Alma/CentOS
# ustawia secure_path bez /usr/local/bin, więc skrypt uruchomiony przez sudo
# nie znajdował właśnie założonego launchera ("command not found").
PROGRAM_AGENTA="/usr/local/bin/cmdb-agent"

SERWER=""
TOKEN=""
CA_BUNDLE=""
INTERWAL_GODZIN=4
ZBIERAJ_PROCESY="true"

blad() { echo "BŁĄD: $*" >&2; exit 1; }
krok() { echo "==> $*"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --server)        SERWER="$2"; shift 2 ;;
        --token)         TOKEN="$2"; shift 2 ;;
        --ca-bundle)     CA_BUNDLE="$2"; shift 2 ;;
        --interval)      INTERWAL_GODZIN="$2"; shift 2 ;;
        --no-processes)  ZBIERAJ_PROCESY="false"; shift ;;
        -h|--help)
            sed -n '2,20p' "$0"; exit 0 ;;
        *) blad "nieznany parametr: $1" ;;
    esac
done

# --- warunki wstępne --------------------------------------------------------
# Argumenty sprawdzamy przed uprawnieniami: na ich zweryfikowanie sudo nie jest
# potrzebne, a inaczej ktoś bez sudo i bez adresu poprawiałby błędy dwa razy.
[[ -n "$SERWER" ]] || blad "podaj --server https://..."
[[ -n "$TOKEN" ]] || blad "podaj --token cmdb_ent_..."
[[ "$SERWER" == https://* ]] || blad "adres serwera musi zaczynać się od https:// - agent nie wysyła danych po nieszyfrowanym połączeniu"
[[ "$TOKEN" == cmdb_ent_* ]] || blad "to nie wygląda na token rejestracyjny - powinien zaczynać się od 'cmdb_ent_'"
[[ -z "$CA_BUNDLE" || -f "$CA_BUNDLE" ]] || blad "nie znajduje pliku CA: $CA_BUNDLE"
# OnCalendar zapisuje godziny w zakresie 0-23, więc większy odstęp nie ma
# jak powstać - lepiej odmówić teraz niż założyć timer, który nigdy nie strzeli.
[[ "$INTERWAL_GODZIN" =~ ^[0-9]+$ ]] || blad "--interval musi być liczbą godzin"
[[ "$INTERWAL_GODZIN" -ge 1 && "$INTERWAL_GODZIN" -le 23 ]]     || blad "--interval musi mieścić się w zakresie 1-23 godzin (podano: $INTERWAL_GODZIN)"

[[ $EUID -eq 0 ]] || blad "skrypt wymaga uprawnień roota (użyj sudo) - agent czyta dane systemowe i zakłada usługę"

command -v systemctl >/dev/null || blad "brak systemd - uruchamiaj agenta z crona: cmdb-agent run"
PYTHON="$(command -v python3 || true)"
[[ -n "$PYTHON" ]] || blad "brak python3 - zainstaluj: apt install python3"

WERSJA_PYTHONA="$("$PYTHON" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
    || blad "wymagany Python 3.9 lub nowszy (jest $WERSJA_PYTHONA)"

ZRODLA="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -d "$ZRODLA/cmdb_agent" ]] || blad "nie znajduje pakietu cmdb_agent obok skryptu"

krok "Instalacja agenta CMDB (Python $WERSJA_PYTHONA, $(uname -m))"

# --- 1. pliki programu ------------------------------------------------------
systemctl stop "$NAZWA_USLUGI.timer" 2>/dev/null || true
install -d -m 0755 "$KATALOG_PROGRAMU"
rm -rf "${KATALOG_PROGRAMU:?}/cmdb_agent"
cp -r "$ZRODLA/cmdb_agent" "$KATALOG_PROGRAMU/"
find "$KATALOG_PROGRAMU" -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true

# Znacznik odróżniający instalację od czyjejś kopii repozytorium. Agent
# podmienia swój katalog przy aktualizacji tylko wtedy, gdy ten plik istnieje -
# bez tego uruchomienie ze źródeł w katalogu roboczym kończyłoby się
# nadpisaniem czyjejś pracy.
date -u +"%Y-%m-%dT%H:%M:%SZ" > "$KATALOG_PROGRAMU/.cmdb-instalacja"

echo "    program        : $KATALOG_PROGRAMU"

cat > "$PROGRAM_AGENTA" <<LAUNCHER
#!/usr/bin/env bash
# Uruchamia agenta CMDB zainstalowanego ze źródeł.
exec "$PYTHON" -m cmdb_agent.main "\$@"
LAUNCHER
chmod 0755 "$PROGRAM_AGENTA"
sed -i "1a export PYTHONPATH=\"$KATALOG_PROGRAMU\"" "$PROGRAM_AGENTA"

# --- 2. konfiguracja --------------------------------------------------------
install -d -m 0700 "$KATALOG_KONFIGURACJI"
install -d -m 0700 "$KATALOG_DANYCH"
# Status czyta zwykły użytkownik, więc trafia do osobnego podkatalogu -
# w konfiguracji jest token firmowy, którego nikt poza rootem widzieć nie ma.
install -d -m 0755 "$KATALOG_DANYCH/public"

# Certyfikat kopiujemy do siebie, zamiast zapisywać w konfiguracji ścieżkę
# do pliku podanego przy instalacji. Ten plik bywa kopia w katalogu domowym
# albo w /tmp - skasowanie go po instalacji zatrzymałoby agenta przy
# następnym przebiegu, i to błędem o brakującym pliku, a nie o certyfikacie.
if [[ -n "$CA_BUNDLE" ]]; then
    CEL_CA="$KATALOG_KONFIGURACJI/ca.pem"
    if [[ "$(readlink -f "$CA_BUNDLE")" != "$(readlink -f "$CEL_CA" 2>/dev/null || echo brak)" ]]; then
        install -m 0644 "$CA_BUNDLE" "$CEL_CA"
    fi
    CA_BUNDLE="$CEL_CA"
    echo "    certyfikat CA  : $CEL_CA"
fi

KONFIGURACJA="$KATALOG_KONFIGURACJI/agent.conf"
{
    echo "{"
    echo "  \"server_url\": \"${SERWER%/}\","
    echo "  \"enrollment_token\": \"$TOKEN\","
    echo "  \"report_interval_seconds\": $((INTERWAL_GODZIN * 3600)),"
    echo "  \"collect_processes\": $ZBIERAJ_PROCESY,"
    [[ -n "$CA_BUNDLE" ]] && echo "  \"ca_bundle\": \"$CA_BUNDLE\","
    echo "  \"data_dir\": \"$KATALOG_DANYCH\","
    echo "  \"log_level\": \"INFO\""
    echo "}"
} > "$KONFIGURACJA"
chmod 0600 "$KONFIGURACJA"
echo "    konfiguracja   : $KONFIGURACJA (dostęp: tylko root)"

# --- 3. rejestracja ---------------------------------------------------------
krok "Rejestruję maszynę na serwerze..."
if ! "$PROGRAM_AGENTA" --config "$KONFIGURACJA" enroll; then
    blad "rejestracja nie powiodła się - sprawdź adres, token i zaufanie do certyfikatu (cmdb-agent doctor)"
fi

# --- 4. usługa i timer ------------------------------------------------------
cat > "/etc/systemd/system/$NAZWA_USLUGI.service" <<UNIT
[Unit]
Description=Agent inwentaryzacyjny CMDB
Documentation=https://github.com/jaqb76/CMDB
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$PROGRAM_AGENTA --config $KONFIGURACJA run
# Agent jest jednorazowy - zbiera dane, wysyła i kończy pracę. Cykl zapewnia
# timer, dzięki czemu nic nie zajmuje pamięci między przebiegami.
TimeoutStartSec=1800

# Agent czyta dane systemowe, ale niczego nie modyfikuje poza własnymi
# katalogami. ProtectSystem=strict montuje całą resztę systemu tylko do
# odczytu, więc każdy katalog, do którego agent pisze, musi być wymieniony
# niżej. KATALOG_PROGRAMU jest wśród nich, bo agent aktualizuje sam siebie:
# podmienia własny pakiet na nową wersję. Bez tego wpisu katalog programu
# był w usłudze tylko do odczytu i KAŻDA aktualizacja kończyła się odmową -
# przy czym z zewnątrz, spod powłoki, wszystko wyglądało poprawnie.
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$KATALOG_DANYCH $KATALOG_PROGRAMU

[Install]
WantedBy=multi-user.target
UNIT

cat > "/etc/systemd/system/$NAZWA_USLUGI.timer" <<TIMER
[Unit]
Description=Cykliczna inwentaryzacja CMDB

[Timer]
# Pierwszy przebieg krótko po starcie systemu.
OnBootSec=3min

# Harmonogram kalendarzowy, a nie odstęp od poprzedniego przebiegu.
# Persistent= systemd honoruje WYŁĄCZNIE razem z OnCalendar= - przy timerze
# monotonicznym (OnUnitActiveSec) jest po cichu ignorowane, więc przebiegi
# pominięte, gdy maszyna była wyłączona, przepadały bezpowrotnie.
OnCalendar=*-*-* 00/${INTERWAL_GODZIN}:00:00
Persistent=true

# Losowe rozproszenie - przy większej flocie maszyny nie uderzają w serwer
# w tej samej sekundzie.
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target
TIMER

# Monitorowanie usług to OSOBNA usługa, długo żyjąca. Inwentaryzacja odpala
# się z timera raz na kilka godzin i kończy; sonda dostępności ma chodzić co
# minutę, więc musi żyć między jej przebiegami. Jedno w drugim zmieścić się
# nie da, a wspólny proces oznaczałby, że restart inwentaryzacji gubi pomiary.
cat > "/etc/systemd/system/$NAZWA_USLUGI-monitor.service" <<UNIT
[Unit]
Description=Monitorowanie dostepnosci uslug CMDB
Documentation=https://github.com/jaqb76/CMDB
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$PROGRAM_AGENTA --config $KONFIGURACJA monitor
# Zatrzymanie ma dokończyć raport, a nie uciąć go w połowie: agent łapie
# SIGTERM i wysyła ostatnie podsumowanie, zanim zakończy pracę.
KillSignal=SIGTERM
TimeoutStopSec=30
Restart=always
RestartSec=30

NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$KATALOG_DANYCH

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now "$NAZWA_USLUGI.timer" >/dev/null
# Usługa monitorowania startuje zawsze; bez przypisanych celów agent tylko
# pyta serwer o politykę i śpi, więc nic to nie kosztuje.
systemctl enable --now "$NAZWA_USLUGI-monitor.service" >/dev/null
echo "    usługa         : $NAZWA_USLUGI.timer (co ${INTERWAL_GODZIN} h, przy starcie + 3 min)"
echo "    monitorowanie  : $NAZWA_USLUGI-monitor.service (ciągle, cele z panelu CMDB)"

# --- 5. pierwszy przebieg ---------------------------------------------------
krok "Wysyłam pierwszy raport..."
if ! "$PROGRAM_AGENTA" --config "$KONFIGURACJA" run; then
    echo "    UWAGA: pierwszy raport się nie powiódł - timer spróbuje ponownie"
fi

echo
krok "Gotowe."
"$PROGRAM_AGENTA" --config "$KONFIGURACJA" status || true
echo
echo "Diagnostyka        : cmdb-agent doctor"
echo "Stan timera        : systemctl list-timers $NAZWA_USLUGI.timer"
echo "Dziennik przebiegów: journalctl -u $NAZWA_USLUGI.service"
