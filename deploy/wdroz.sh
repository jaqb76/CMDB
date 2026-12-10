#!/usr/bin/env bash
#
# Wdrożenie nowej wersji portalu na serwerze.
#
#   cd ~/CMDB && ./deploy/wdroz.sh
#
# Również "docker compose up -d --build" postawi nowy obraz, ale zbuduje go
# BEZ numeru wersji - a wtedy stopka mówi "nieznana" i wracamy do zgadywania,
# co właściwie chodzi. Ten skrypt wpisuje numer commita do obrazu i na końcu
# sprawdza, co serwer o sobie mówi.
set -euo pipefail

KORZEN="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$KORZEN"

# Produkcja tylko z main: to jedyna gałąź, z której CI publikuje podpisane
# wydania agenta i która serwer przyjmuje przy imporcie (CMDB_RELEASE_REF).
# Wdrożenie z gałęzi roboczej postawiłoby serwer z kodem, którego nie ma
# w żadnym wydaniu - i z wersją, której nie da się powiązać z main.
GALAZ_PRODUKCYJNA="main"
if [[ "$(git rev-parse --abbrev-ref HEAD)" != "$GALAZ_PRODUKCYJNA" ]]; then
    echo "==> BŁĄD: jesteś na gałęzi '$(git rev-parse --abbrev-ref HEAD)', a produkcja jest tylko z '$GALAZ_PRODUKCYJNA'." >&2
    echo "    Przejdź na nią: git checkout $GALAZ_PRODUKCYJNA" >&2
    exit 1
fi
if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
    echo "==> BŁĄD: w katalogu są niezacommitowane zmiany - wdrożenie z main musi być czyste." >&2
    git status --short --untracked-files=no >&2
    exit 1
fi

echo "==> Pobieram zmiany"
git pull --ff-only

# Numer bierzemy z repozytorium TERAZ, bo w obrazie katalogu .git nie ma.
CMDB_WERSJA="$(git log -1 --format='%h (%cs)')"
export CMDB_WERSJA
echo "==> Wersja do wpisania w obraz: $CMDB_WERSJA"

echo "==> Buduję i uruchamiam"
docker compose -f deploy/docker-compose.yml up -d --build

# Konfiguracja nginx jest zamontowana z repozytorium jako POJEDYNCZY PLIK.
# "git pull" nie nadpisuje pliku w miejscu, tylko tworzy nowy - a działający
# kontener widzi dalej stary. "nginx -s reload" czytał więc starą konfigurację
# (tak przetrwał błąd 413 przy wgrywaniu APK), a "up -d" kontenera nie rusza,
# bo jego definicja się nie zmieniła. Dlatego proxy odtwarzamy.
#
# Najpierw sprawdzamy nowy plik w osobnym, jednorazowym kontenerze: błąd
# w konfiguracji nie może położyć jedynego wejścia z zewnątrz. Nazwy
# zaplecza podmieniamy na localhost - nginx musi je rozwiązać przy starcie,
# a jednorazowy kontener nie stoi w ich sieci.
echo "==> Sprawdzam konfigurację nginx"
if docker run --rm \
        --add-host cmdb-prod:127.0.0.1 --add-host cmdb-dev:127.0.0.1 \
        -v "$PWD/deploy/nginx/cmdb.conf:/etc/nginx/conf.d/default.conf:ro" \
        -v "$PWD/deploy/certs:/etc/nginx/certs:ro" \
        nginx:1.27-alpine nginx -t -q; then
    echo "==> Odtwarzam proxy z nową konfiguracją"
    docker compose -f deploy/docker-compose.yml up -d --force-recreate --no-deps proxy
else
    echo "==> UWAGA: błędna konfiguracja nginx - proxy zostaje na poprzedniej." >&2
fi

echo "==> Sprawdzam, co serwer o sobie mówi"
# Pytamy pod adresem wewnętrznym: to samo, co widzi świat, ale bez zależności
# od DNS i certyfikatu.
for _ in $(seq 1 30); do
    odpowiedz="$(docker compose -f deploy/docker-compose.yml exec -T server \
        python -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health',timeout=4).read().decode())" \
        2>/dev/null || true)"
    if [[ -n "$odpowiedz" ]]; then
        echo "$odpowiedz"
        case "$odpowiedz" in
            *"$CMDB_WERSJA"*)
                echo "==> Wdrożone: serwer podaje tę wersję, którą zbudowaliśmy."
                exit 0 ;;
        esac
        echo "==> UWAGA: serwer podaje inną wersję niż zbudowana." >&2
        exit 1
    fi
    sleep 2
done

echo "==> Serwer nie odpowiedział w 60 s - sprawdź 'docker compose logs server'." >&2
exit 1
