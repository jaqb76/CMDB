# Obraz serwera CMDB.
#
# Wersja Debiana jest przypięta świadomie. Tag "python:3.12-slim" bez
# przyrostka wędruje na najnowszego stabilnego Debiana i tak właśnie
# wywróciło się budowanie: baza przeskoczyła na trixie (Debian 13), gdzie nie
# ma już biblioteki libldap-2.5-0, której zada libpq5 z repozytorium PGDG.
FROM python:3.12-slim-bookworm AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Klient PostgreSQL do kopii zapasowych i przywracania. Musi być w TEJ SAMEJ
# wersji głównej co serwer bazy (16): pg_dump nie rozmawia z serwerem nowszym
# od siebie, a Debian bookworm ma w swoich repozytoriach dopiero 15 - stąd
# repozytorium PGDG.
#
# Nazwę wydania Debiana bierzemy z /etc/os-release, a nie wpisujemy na sztywno:
# gdy kiedyś podniesiemy obraz bazowy, repozytorium PGDG pójdzie za nim samo,
# zamiast po cichu wskazywać na wydanie sprzed zmiany.
#
# Alternatywa byłoby wolanie "docker exec db pg_dump" z kontenera aplikacji,
# co wymaga podmontowania gniazda dockera - czyli dania aplikacji webowej
# roota na hoście. Kilkanaście megabajtów w obrazie jest tańszym rozwiązaniem.
RUN apt-get update \
    && apt-get install --no-install-recommends -y curl ca-certificates gnupg \
    && curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
        | gpg --dearmor -o /usr/share/keyrings/pgdg.gpg \
    && . /etc/os-release \
    && echo "deb [signed-by=/usr/share/keyrings/pgdg.gpg] https://apt.postgresql.org/pub/repos/apt ${VERSION_CODENAME}-pgdg main" \
        > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update \
    && apt-get install --no-install-recommends -y postgresql-client-16 \
    && apt-get purge -y curl gnupg \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

# Zależności osobna warstwa - zmiana kodu nie unieważnia cache pip.
COPY server/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY server/ /app/

# Paczka źródeł agenta dla Linuksa. Wbudowujemy ją w obraz, bo maszyny
# docelowe pobierają agenta z serwera - inaczej każda z nich musiałaby
# klonować repozytorium. Źródła agenta są potrzebne wyłącznie w tym kroku
# i nie zostają w obrazie.
# Katalog jest osobny od magazynu wydań: wydania wgrywa administrator i żyją
# w wolumenie, a paczka jest częścią obrazu i zmienia się razem z kodem.
# Wspólny katalog oznaczałby, że pusty wolumen przysłania paczkę z obrazu.
ENV CMDB_AGENT_BUNDLE_DIR=/app/agent-pakiet
COPY agent/ /tmp/agent/
# Skrypty, które serwer wydaje po HTTPS (instalacja dla Windows oraz
# odinstalowanie dla obu systemów), muszą zostać w obrazie - reszta źródeł
# agenta jest potrzebna wyłącznie do zbudowania paczki i po tym kroku znika.
# Deinstalator bywa potrzebny wtedy, gdy maszyna nie ma już nic poza
# adresem serwera.
RUN python -m cmdb_server.pakiet /tmp/agent --do "$CMDB_AGENT_BUNDLE_DIR"     && cp /tmp/agent/packaging/install.ps1 /tmp/agent/packaging/install-agent.ps1           /tmp/agent/packaging/uninstall-agent.ps1 /tmp/agent/packaging/uninstall-agent.sh           /app/cmdb_server/bootstrap/     && rm -rf /tmp/agent

# Która wersja portalu siedzi w tym obrazie. Katalog .git do obrazu nie
# trafia, więc serwer nie ma jak tego odczytać sam - numer musi zostać
# wpisany przy budowaniu. Argument stoi tuż przed uruchomieniem, żeby jego
# zmiana nie unieważniała warstw z zależnościami.
ARG CMDB_WERSJA=nieznana
ENV CMDB_WERSJA=$CMDB_WERSJA

# Serwer nie potrzebuje roota - uruchamiamy jako zwykły użytkownik.
# Katalogi wolumenów zakładamy TERAZ, przed chown: pusty wolumen dziedziczy
# właściciela po katalogu z obrazu, więc bez tego serwer nie mógłby zapisać
# ani załącznika, ani kopii.
RUN mkdir -p /app/releases /app/helpdesk /app/wiedza /app/kopie \
    && useradd --system --create-home --uid 10001 cmdb \
    && chown -R cmdb:cmdb /app
USER cmdb

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request,sys; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status == 200 else 1)"

# TLS kończy się na nginx - uvicorn słucha po HTTP wyłącznie w sieci wewnętrznej
# kontenerów. Nagłówki proxy są niezbędne, żeby serwer widział https i realne IP.
# Przywracanie kopii dzieje się TUTAJ, przed uruchomieniem uvicorna: w tym
# momencie żadne połączenie aplikacji jeszcze nie istnieje, więc pg_restore
# może usunąć tabele, których w innym razie pilnowaliby właśni workerzy.
ENTRYPOINT ["python", "-m", "cmdb_server.wejscie"]

CMD ["uvicorn", "cmdb_server.main:app", \
     "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", \
     "--workers", "4"]
