#!/usr/bin/env bash
# Instalacja agenta CMDB jednym poleceniem, bez klonowania repozytorium.
#
#   curl -fsSL https://serwer/download/install.sh | sudo bash -s -- --token cmdb_ent_...
#
# Skrypt pobiera z serwera paczkę źródeł agenta, sprawdza jej skrót i uruchamia
# właściwy instalator. Adres serwera jest wpisywany przez serwer w chwili
# wydania tego pliku, więc nie trzeba go podawać drugi raz.
#
set -euo pipefail

SERWER="@@ADRES_SERWERA@@"
TOKEN=""
CA_BUNDLE=""
POZOSTALE=()

blad() { echo "BŁĄD: $*" >&2; exit 1; }
krok() { echo "==> $*"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --token)     TOKEN="$2"; shift 2 ;;
        --server)    SERWER="$2"; shift 2 ;;
        --ca-bundle) CA_BUNDLE="$2"; POZOSTALE+=(--ca-bundle "$2"); shift 2 ;;
        # Resztę przekazujemy dalej, żeby --interval czy --no-processes
        # działały tak samo jak przy instalacji z repozytorium.
        *) POZOSTALE+=("$1"); shift ;;
    esac
done

[[ -n "$TOKEN" ]] || blad "podaj --token cmdb_ent_... (token firmowy z panelu)"
[[ "$TOKEN" == cmdb_ent_* ]] || blad "to nie wygląda na token rejestracyjny - powinien zaczynać się od 'cmdb_ent_'"
[[ "$SERWER" == https://* ]] || blad "adres serwera musi zaczynać się od https://"
[[ $EUID -eq 0 ]] || blad "uruchom przez sudo - instalator zakłada usługę systemd"
[[ -z "$CA_BUNDLE" || -f "$CA_BUNDLE" ]] || blad "nie znajduje pliku CA: $CA_BUNDLE"

SERWER="${SERWER%/}"
ADRES_PACZKI="$SERWER/download/agent-linux.tar.gz"

# --- narzędzie do pobierania -------------------------------------------------
# Raspberry Pi OS ma curl, minimalne obrazy Debiana bywają tylko z wget.
if command -v curl >/dev/null; then
    POBIERACZ="curl"
elif command -v wget >/dev/null; then
    POBIERACZ="wget"
else
    blad "brak curl i wget - zainstaluj jedno z nich: apt install curl"
fi

ROBOCZY="$(mktemp -d)"
trap 'rm -rf "$ROBOCZY"' EXIT

pobierz() {
    local adres="$1" cel="$2" naglowki="$3"
    if [[ "$POBIERACZ" == "curl" ]]; then
        local opcje=(-fsSL -H "Authorization: Bearer $TOKEN" -D "$naglowki" -o "$cel")
        [[ -n "$CA_BUNDLE" ]] && opcje+=(--cacert "$CA_BUNDLE")
        curl "${opcje[@]}" "$adres"
    else
        # Bez -q: ta opcja wycisza także --server-response, a stamtąd
        # bierzemy nagłówek ze skrótem.
        local opcje=(--header="Authorization: Bearer $TOKEN" --server-response -O "$cel")
        [[ -n "$CA_BUNDLE" ]] && opcje+=(--ca-certificate="$CA_BUNDLE")
        wget "${opcje[@]}" "$adres" 2>"$naglowki"
    fi
}

krok "Pobieram agenta z $SERWER"
PACZKA="$ROBOCZY/agent.tar.gz"
NAGLOWKI="$ROBOCZY/naglowki.txt"
if ! pobierz "$ADRES_PACZKI" "$PACZKA" "$NAGLOWKI"; then
    echo >&2
    echo "Nie udało się pobrać paczki. Najczęstsze przyczyny:" >&2
    echo "  - certyfikat serwera nie jest zaufany na tej maszynie" >&2
    echo "    (self-signed: dograj certyfikat i podaj --ca-bundle /sciezka/ca.pem)" >&2
    echo "  - token jest nieprawidłowy, wycofany albo wygasł" >&2
    echo "  - zapora po stronie serwera nie przepuszcza ruchu na ten port" >&2
    exit 1
fi

# --- weryfikacja skrótu ------------------------------------------------------
# Połączenie jest po TLS, więc to zabezpieczenie dodatkowe - wychwytuje
# uszkodzenie pliku w transporcie albo pomyłkę po stronie magazynu wydań.
OCZEKIWANY="$(grep -i '^x-cmdb-sha256:' "$NAGLOWKI" | tail -1 | tr -d '\r' | awk '{print $2}')"
if [[ -n "$OCZEKIWANY" ]] && command -v sha256sum >/dev/null; then
    FAKTYCZNY="$(sha256sum "$PACZKA" | awk '{print $1}')"
    [[ "$FAKTYCZNY" == "$OCZEKIWANY" ]] \
        || blad "skrót pobranej paczki się nie zgadza (oczekiwano $OCZEKIWANY, jest $FAKTYCZNY)"
    echo "    skrót SHA-256 zgodny"
else
    echo "    UWAGA: nie mogę sprawdzić skrótu paczki (brak nagłówka lub sha256sum)"
fi

krok "Rozpakowuję"
tar -xzf "$PACZKA" -C "$ROBOCZY"
INSTALATOR="$ROBOCZY/cmdb-agent/packaging/install-agent.sh"
[[ -f "$INSTALATOR" ]] || blad "paczka nie zawiera instalatora - zgłoś to administratorowi serwera"
chmod +x "$INSTALATOR"

exec "$INSTALATOR" --server "$SERWER" --token "$TOKEN" ${POZOSTALE[@]+"${POZOSTALE[@]}"}
