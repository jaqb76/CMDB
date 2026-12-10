#!/usr/bin/env bash
#
# Odinstalowuje agenta CMDB z maszyny linuksowej.
#
#   sudo ./uninstall-agent.sh              # zostawia konfiguracje i dane
#   sudo ./uninstall-agent.sh --wszystko   # kasuje także konfiguracje i dane
#
# Domyślnie zostawiamy konfiguracje i stan: najczęstszym powodem odinstalowania
# jest przeinstalowanie systemu albo naprawa, a nie pożegnanie z maszyną. Przy
# ponownej instalacji zachowana rejestracja oszczędza tokenu i nie tworzy
# drugiego wpisu w ewidencji.
#
# Odinstalowanie agenta NIE usuwa maszyny z panelu - to dwie różne rzeczy.
# W panelu maszynę wycofuje się osobno; jej historia raportów zostaje.
set -euo pipefail

KATALOG_PROGRAMU="/opt/cmdb-agent"
KATALOG_KONFIGURACJI="/etc/cmdb-agent"
KATALOG_DANYCH="/var/lib/cmdb-agent"
NAZWA_USLUGI="cmdb-agent"

WSZYSTKO=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --wszystko|--all) WSZYSTKO=1; shift ;;
        -h|--help) sed -n '3,13p' "$0"; exit 0 ;;
        *) echo "nieznany parametr: $1" >&2; exit 1 ;;
    esac
done

[[ $EUID -eq 0 ]] || { echo "uruchom przez sudo - usługa systemd należy do roota" >&2; exit 1; }

krok() { echo "==> $1"; }

krok "Zatrzymuję usługę"
# Timer przed usługą: zatrzymana usługa bez zatrzymanego timera wstaje
# z powrotem przy najbliższym wyzwoleniu.
for jednostka in "$NAZWA_USLUGI.timer" "$NAZWA_USLUGI.service" \
                 "$NAZWA_USLUGI-monitor.service"; do
    systemctl stop "$jednostka" 2>/dev/null || true
    systemctl disable "$jednostka" 2>/dev/null || true
done

krok "Usuwam jednostki systemd"
rm -f "/etc/systemd/system/$NAZWA_USLUGI.timer" \
      "/etc/systemd/system/$NAZWA_USLUGI.service" \
      "/etc/systemd/system/$NAZWA_USLUGI-monitor.service"
systemctl daemon-reload
systemctl reset-failed "$NAZWA_USLUGI.service" 2>/dev/null || true
systemctl reset-failed "$NAZWA_USLUGI-monitor.service" 2>/dev/null || true

krok "Usuwam program"
rm -rf "${KATALOG_PROGRAMU:?}"
rm -f /usr/local/bin/cmdb-agent

if [[ $WSZYSTKO -eq 1 ]]; then
    krok "Usuwam konfigurację i dane"
    # Konfiguracja zawiera token firmowy, a dane - poświadczenie tej maszyny.
    rm -rf "${KATALOG_KONFIGURACJI:?}" "${KATALOG_DANYCH:?}"
    echo
    echo "Agent usunięty w całości."
    echo "Ponowna instalacja będzie wymagała tokenu rejestracyjnego z panelu."
else
    echo
    echo "Agent usunięty. Zostawione:"
    echo "  konfiguracja : $KATALOG_KONFIGURACJI"
    echo "  dane         : $KATALOG_DANYCH"
    echo
    echo "Dzięki temu ponowna instalacja odtworzy tę samą rejestrację - bez"
    echo "tokenu i bez drugiego wpisu w ewidencji. Aby skasować także je:"
    echo "  sudo $0 --wszystko"
fi

echo
echo "Maszyna zostaje w panelu razem z historią raportów. Jeśli ma zniknąć"
echo "z list, wycofaj ją w panelu - to osobna decyzja."
