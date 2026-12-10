"""Czy usługa monitorowania w ogóle istnieje w tym systemie.

Sam brak pliku ``public/monitoring.json`` mówi tylko tyle, że pętla nigdy się
nie odezwała. Nie odpowiada natomiast na pytanie, które zadaje operator: czemu
nie wystartowała. Odpowiedzi są dwie i naprawia się je inaczej:

* **jednostki nie ma** - agent był aktualizowany w miejscu. Aktualizacja
  podmienia plik programu i nie zakłada jednostek systemowych, więc maszyna
  z agentem sprzed wydania z monitorowaniem nigdy tej usługi nie dostała.
  Naprawa: ponowne uruchomienie instalatora.
* **jednostka jest, ale nie chodzi** - ktoś ją zatrzymał, wyłączył albo proces
  padł i nie wstał. Naprawa: uruchomienie jej jednym poleceniem.

Pytamy system TYLKO na żądanie, z wiersza poleceń. Okno statusu odświeża się co
kilka sekund i uruchamianie tam procesu potomnego byłoby marnotrawstwem.

Nie udajemy wiedzy, której nie mamy: gdy zapytanie się nie uda (brak uprawnień,
brak systemd, przekroczony czas), zwracamy "nieznany", a nie "brak". Fałszywe
"nie zainstalowano" wysłałoby kogoś do instalatora bez powodu.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path

from . import proces

log = logging.getLogger(__name__)

USLUGA_LINUX = "cmdb-agent-monitor.service"
ZADANIE_WINDOWS = "CMDB Agent Monitor"

# Inwentaryzacja. Pytamy o nią tylko po to, żeby stwierdzić, że instalator
# w ogóle na tej maszynie był - jej obecność jest warunkiem założenia
# brakującej usługi monitorowania.
USLUGA_LINUX_INWENTARYZACJA = "cmdb-agent.service"
ZADANIE_WINDOWS_INWENTARYZACJA = "CMDB Agent"

# Ślad po jednorazowym założeniu usługi. Administrator, który ją potem usunie
# świadomie, ma mieć spokój - agent zakłada ją RAZ, a nie co godzinę.
ZNACZNIK_ZALOZENIA = ".monitor-usluga-zalozona"

# Zapytanie o stan usługi ma być szybkie albo żadne - to tylko ozdobnik do
# statusu, a nie powód, dla którego polecenie ma stać minutę.
LIMIT_SEKUND = 10


def _linux(nazwa: str = USLUGA_LINUX) -> dict:
    wynik = proces.uruchom(
        ["systemctl", "show", nazwa,
         "--property=LoadState", "--property=ActiveState", "--property=UnitFileState"],
        timeout=LIMIT_SEKUND,
    )
    if wynik.returncode != 0:
        return {"stan": "nieznany", "szczegol": "systemctl odmówił odpowiedzi"}
    pola = {}
    for linia in wynik.stdout.decode("utf-8", errors="replace").splitlines():
        klucz, _, wartosc = linia.partition("=")
        pola[klucz.strip()] = wartosc.strip()
    if pola.get("LoadState") == "not-found":
        return {"stan": "brak", "szczegol": f"{nazwa} nie jest zainstalowana"}
    if pola.get("ActiveState") == "active":
        return {"stan": "dziala", "szczegol": nazwa}
    szczegol = f"{nazwa}: {pola.get('ActiveState') or 'stan nieznany'}"
    if pola.get("UnitFileState") == "disabled":
        szczegol += ", nie wystartuje po restarcie (disabled)"
    return {"stan": "zatrzymana", "szczegol": szczegol}


def _windows(nazwa: str = ZADANIE_WINDOWS) -> dict:
    from .collectors.windows import powershell_executable

    # Get-ScheduledTask zwraca nazwę stanu z wyliczenia (Ready/Running/Disabled),
    # a nie tekst tłumaczony na język systemu - inaczej parsowalibyśmy polski
    # wydruk schtasks i psułoby się na każdej innej lokalizacji.
    skrypt = (
        "$ErrorActionPreference='SilentlyContinue'; "
        f"$z = Get-ScheduledTask -TaskName '{nazwa}'; "
        "if ($z) { $z.State.ToString() } else { 'BRAK' }"
    )
    wynik = proces.uruchom(
        [powershell_executable(), "-NoProfile", "-NonInteractive",
         "-OutputFormat", "Text", "-Command", skrypt],
        timeout=LIMIT_SEKUND,
    )
    if wynik.returncode != 0:
        return {"stan": "nieznany", "szczegol": "harmonogram zadań nie odpowiedział"}
    stan = wynik.stdout.decode("utf-8-sig", errors="replace").strip()
    if stan == "BRAK" or not stan:
        return {"stan": "brak", "szczegol": f'zadanie "{nazwa}" nie istnieje'}
    if stan == "Running":
        return {"stan": "dziala", "szczegol": f'zadanie "{nazwa}"'}
    # "Ready" znaczy: zarejestrowane i czekające na wyzwalacz. Wyzwalaczem jest
    # start systemu, więc po instalacji bez restartu zadanie potrafi tkwić
    # w tym stanie i nic nie sprawdzać.
    opis = {"Ready": "zarejestrowane, ale nie uruchomione",
            "Disabled": "wylaczone"}.get(stan, stan)
    return {"stan": "zatrzymana", "szczegol": f'zadanie "{nazwa}": {opis}'}


def _stan(nazwa_linux: str, nazwa_windows: str) -> dict:
    try:
        if sys.platform == "win32":
            return _windows(nazwa_windows)
        if sys.platform.startswith("linux") and os.path.isdir("/run/systemd/system"):
            return _linux(nazwa_linux)
        return {"stan": "nieznany", "szczegol": "nie wiem, jak zapytać ten system"}
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        # Status ma się wypisać także wtedy, gdy zapytanie się nie powiodło.
        log.debug("nie mogę sprawdzić usługi %s: %s", nazwa_linux, exc)
        return {"stan": "nieznany", "szczegol": "nie udało się zapytać systemu"}


def stan_uslugi_monitora() -> dict:
    """Zwraca {"stan": brak|zatrzymana|dziala|nieznany, "szczegol": tekst}."""
    return _stan(USLUGA_LINUX, ZADANIE_WINDOWS)


def stan_inwentaryzacji() -> dict:
    """To samo dla usługi inwentaryzacji - dowód, że instalator tu był."""
    return _stan(USLUGA_LINUX_INWENTARYZACJA, ZADANIE_WINDOWS_INWENTARYZACJA)


def podpowiedz(stan: str) -> list[str]:
    """Co konkretnie zrobić - polecenia dla systemu, na którym stoimy."""
    if sys.platform == "win32":
        wlacz = [f'schtasks /Run /TN "{ZADANIE_WINDOWS}"']
        instaluj = "Uruchom ponownie instalator agenta - założy zadanie obok inwentaryzacji."
    else:
        wlacz = ["systemctl enable --now cmdb-agent-monitor",
                 "systemctl status cmdb-agent-monitor"]
        instaluj = "Uruchom ponownie install-agent.sh - założy jednostkę obok inwentaryzacji."

    if stan == "brak":
        return [instaluj,
                "Aktualizacja w miejscu podmienia program, ale NIE zakłada usług,",
                "więc maszyna sprzed wydania z monitorowaniem nigdy jej nie dostała."]
    if stan == "zatrzymana":
        return ["Usługa jest zainstalowana, ale nie działa. Uruchom ją:", *wlacz]
    if stan == "nieznany":
        return ["Nie udało się zapytać systemu o stan usługi. Sprawdź ręcznie:", *wlacz]
    # "dziala" - usługa chodzi, a mimo to nie publikuje statusu.
    return ["Usługa działa, ale nie opublikowała statusu — zajrzyj do dziennika agenta."]


# --- naprawa: założenie brakującej usługi ------------------------------------
#
# Aktualizacja agenta podmienia plik programu i nie zakłada jednostek
# systemowych. Maszyna, która dostała monitorowanie przez samoaktualizacje,
# a nie przez instalator, nigdy tej usługi nie dostała - i nie ma jak z tego
# wyjść bez wizyty administratora. To domykamy tutaj.
#
# Warunki są celowo ostre. Agent zakłada TYLKO brakującą siostrzaną usługę
# istniejącej instalacji: gdy inwentaryzacja jest zarejestrowana (dowód, że
# instalator na tej maszynie był), monitorowania nie ma, a my mamy prawa
# zapisu. Na katalogu roboczym programisty nie stanie się nic.

# Odpowiednik tego, co pisze install-agent.sh. Rozjazd z instalatorem łapie
# test - jedno zachowanie opisane w dwóch językach musi być pilnowane.
JEDNOSTKA_LINUX = """[Unit]
Description=Monitorowanie dostępności usług CMDB
Documentation=https://github.com/jaqb76/CMDB
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/cmdb-agent --config {konfiguracja} monitor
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
ReadWritePaths={katalog_danych}

[Install]
WantedBy=multi-user.target
"""


def _zaloz_linux(konfiguracja, katalog_danych) -> str:
    jednostka = Path("/etc/systemd/system") / USLUGA_LINUX
    jednostka.write_text(
        JEDNOSTKA_LINUX.format(konfiguracja=konfiguracja, katalog_danych=katalog_danych),
        encoding="utf-8",
    )
    for polecenie in (["systemctl", "daemon-reload"],
                      ["systemctl", "enable", "--now", USLUGA_LINUX]):
        wynik = proces.uruchom(polecenie, timeout=30)
        if wynik.returncode != 0:
            blad = wynik.stderr.decode("utf-8", errors="replace").strip()
            raise OSError(f"{' '.join(polecenie)}: {blad or wynik.returncode}")
    return f"założyłem i uruchomiłem {USLUGA_LINUX}"


def _zaloz_windows(konfiguracja, katalog_programu, plik_programu) -> str:
    from .collectors.windows import powershell_executable

    # Te same ustawienia, co w install-agent.ps1. Start-ScheduledTask na końcu
    # jest istotny: wyzwalaczem zadania jest start systemu, więc bez tego
    # zadanie tkwiłoby w stanie Ready aż do restartu i nic nie sprawdzało.
    skrypt = (
        "$ErrorActionPreference='Stop'; "
        f"$a = New-ScheduledTaskAction -Execute '{plik_programu}' "
        f"-Argument '--config \"{konfiguracja}\" monitor' -WorkingDirectory '{katalog_programu}'; "
        "$t = New-ScheduledTaskTrigger -AtStartup; "
        "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; "
        "$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopIfGoingOnBatteries "
        "-AllowStartIfOnBatteries -MultipleInstances IgnoreNew "
        "-ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 "
        "-RestartInterval (New-TimeSpan -Minutes 1); "
        f"Register-ScheduledTask -TaskName '{ZADANIE_WINDOWS}' "
        "-Description 'Monitorowanie dostepnosci uslug CMDB - cele ustawia sie w panelu.' "
        "-Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null; "
        f"Start-ScheduledTask -TaskName '{ZADANIE_WINDOWS}'"
    )
    wynik = proces.uruchom(
        [powershell_executable(), "-NoProfile", "-NonInteractive",
         "-OutputFormat", "Text", "-Command", skrypt],
        timeout=60,
    )
    if wynik.returncode != 0:
        blad = wynik.stderr.decode("utf-8", errors="replace").strip()
        raise OSError(f"Register-ScheduledTask: {blad or wynik.returncode}")
    return f'założyłem i uruchomiłem zadanie "{ZADANIE_WINDOWS}"'


def zrestartuj_monitor() -> str | None:
    """Podnosi monitorowanie na świeżo zainstalowanej wersji programu.

    Aktualizacja podmienia PLIK, ale działający proces zostaje przy obrazie,
    z którego wystartował. Monitorowanie chodzi ciągle, więc bez tego kroku
    pracowałoby na starym kodzie aż do ponownego uruchomienia maszyny - a przy
    okazji trzymałoby odłożoną kopię, której nie da się wtedy skasować.

    Restartujemy TYLKO to, co faktycznie działa. Usługę zatrzymana albo
    wyłączona świadomie zostawiamy w spokoju - aktualizacja programu nie jest
    powodem, żeby cofać decyzje administratora.

    Błąd jest tu bez znaczenia dla wyniku aktualizacji: plik jest już podmieniony
    i sprawdzony, a monitorowanie wstanie samo - jednostka systemd ma
    Restart=always, a zadanie Windows RestartCount.
    """
    if stan_uslugi_monitora()["stan"] != "dziala":
        return None
    try:
        if sys.platform == "win32":
            from .collectors.windows import powershell_executable

            # Restart-ScheduledTask nie istnieje; Stop + Start to jedyna droga.
            polecenie = [
                powershell_executable(), "-NoProfile", "-NonInteractive", "-Command",
                f"$ErrorActionPreference='Stop'; Stop-ScheduledTask -TaskName '{ZADANIE_WINDOWS}'; "
                f"Start-ScheduledTask -TaskName '{ZADANIE_WINDOWS}'",
            ]
        else:
            # try-restart, a nie restart: nie podnosimy czegoś, co stoi.
            polecenie = ["systemctl", "try-restart", USLUGA_LINUX]
        wynik = proces.uruchom(polecenie, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("nie udało się zrestartować monitorowania: %s", exc)
        return None
    if wynik.returncode != 0:
        blad = wynik.stderr.decode("utf-8", errors="replace").strip()
        log.warning("nie udało się zrestartować monitorowania: %s", blad or wynik.returncode)
        return None
    log.info("monitorowanie wznowione na nowej wersji")
    return "zrestartowałem monitorowanie"


def zapewnij_usluge_monitora(config, sciezka_konfiguracji) -> str | None:
    """Zakłada brakującą usługę monitorowania. Zwraca opis zmiany albo None.

    Wołane raz na przebieg inwentaryzacji, więc maszyna naprawia się sama
    w ciągu godziny, bez czekania na kolejną aktualizację.

    Błąd nigdy nie przerywa inwentaryzacji: to naprawa poboczna, a nie powód,
    dla którego raport o sprzęcie miałby nie pójść.
    """
    znacznik = Path(config.data_dir) / ZNACZNIK_ZALOZENIA
    if znacznik.exists():
        # Zakładamy RAZ. Jeśli administrator usunął usługę po tym, jak ją
        # założyliśmy, to była jego decyzja - status i tak o niej powie.
        return None
    try:
        if stan_uslugi_monitora()["stan"] != "brak":
            return None
        # Warunek, który pilnuje, żeby nie tworzyć usług na cudzej maszynie:
        # dokładamy siostrzaną usługę do INSTALACJI, a nie stawiamy pierwszej.
        if stan_inwentaryzacji()["stan"] == "brak":
            log.debug("nie zakładam monitorowania: brak śladu instalatora na tej maszynie")
            return None

        if sys.platform == "win32":
            from .upgrade import wlasny_plik

            plik = wlasny_plik()
            if plik is None:
                log.debug("nie zakładam zadania: agent nie działa z pliku wykonywalnego")
                return None
            opis = _zaloz_windows(sciezka_konfiguracji, plik.parent, plik)
        else:
            opis = _zaloz_linux(sciezka_konfiguracji, config.data_dir)

        znacznik.parent.mkdir(parents=True, exist_ok=True)
        znacznik.write_text("założona przez agenta po aktualizacji\n", encoding="utf-8")
        log.info("monitorowanie usług: %s", opis)
        return opis
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        log.warning("nie udało się założyć usługi monitorowania: %s", exc)
        return None
