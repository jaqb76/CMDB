# Instalacja agenta CMDB na Windows jednym poleceniem.
#
#   iwr -useb https://serwer/download/install.ps1 | iex     - nie tak, patrz niżej
#
# PowerShell nie przyjmuje argumentów przy przekazaniu potokiem do iex, więc
# skrypt zapisuje się do pliku i uruchamia z parametrami:
#
#   iwr https://serwer/download/install.ps1 -OutFile install.ps1
#   .\install.ps1 -Token cmdb_ent_...
#
# Skrypt pobiera z serwera agenta oraz właściwy instalator, sprawdza skrót
# SHA-256 pobranego pliku i przekazuje mu sterowanie. Adres serwera jest
# wpisywany przez serwer w chwili wydania tego pliku.
#
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Token,
    [string] $Server = "@@ADRES_SERWERA@@",
    [string] $CaBundle,
    [int]    $IntervalHours = 4,
    [switch] $NoProcessList,
    [switch] $NoTray,
    [switch] $Silent
)

$ErrorActionPreference = "Stop"

function Blad($komunikat) {
    Write-Host "BŁĄD: $komunikat" -ForegroundColor Red
    exit 1
}
function Krok($komunikat) { Write-Host "==> $komunikat" -ForegroundColor Cyan }

# --- warunki wstępne --------------------------------------------------------
if (-not $Token.StartsWith("cmdb_ent_")) {
    Blad "to nie wygląda na token rejestracyjny - powinien zaczynać się od 'cmdb_ent_'"
}
$Server = $Server.TrimEnd("/")
if (-not $Server.StartsWith("https://")) {
    Blad "adres serwera musi zaczynać się od https:// - agent nie wysyła danych po nieszyfrowanym połączeniu"
}

$tozsamosc = [Security.Principal.WindowsIdentity]::GetCurrent()
$rola = New-Object Security.Principal.WindowsPrincipal($tozsamosc)
if (-not $rola.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Blad "uruchom PowerShell jako administrator - instalator zakłada zadanie harmonogramu działające jako SYSTEM"
}

# PowerShell 5.1 domyślnie negocjuje TLS 1.0, którego współczesne serwery
# nie przyjmują - bez tego pobieranie kończy się błędem o zerwanym połączeniu.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$roboczy = Join-Path $env:TEMP ("cmdb-agent-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $roboczy | Out-Null

try {
    # --- agent --------------------------------------------------------------
    Krok "Pobieram agenta z $Server"
    $agent = Join-Path $roboczy "cmdb-agent.exe"
    try {
        $odpowiedz = Invoke-WebRequest -Uri "$Server/download/agent-windows.exe" `
            -Headers @{ Authorization = "Bearer $Token" } `
            -OutFile $agent -PassThru -UseBasicParsing
    } catch {
        Write-Host ""
        Write-Host "Nie udało się pobrać agenta. Najczęstsze przyczyny:" -ForegroundColor Yellow
        Write-Host "  - dla tej firmy nie ustawiono jeszcze wersji agenta dla Windows" -ForegroundColor Yellow
        Write-Host "    (superadmin: Wersje agentów -> Wgraj nową wersję -> Ustaw jako aktywną)" -ForegroundColor Yellow
        Write-Host "  - token jest nieprawidłowy, wycofany albo wygasł" -ForegroundColor Yellow
        Write-Host "  - certyfikat serwera nie jest zaufany na tej maszynie" -ForegroundColor Yellow
        Blad $_.Exception.Message
    }

    # Skrót jest zabezpieczeniem dodatkowym - połączenie idzie po TLS, ale to
    # wychwytuje uszkodzenie pliku w transporcie albo pomyłkę w magazynie wydań.
    $oczekiwany = $odpowiedz.Headers["X-CMDB-SHA256"]
    if ($oczekiwany) {
        $faktyczny = (Get-FileHash -Path $agent -Algorithm SHA256).Hash.ToLower()
        if ($faktyczny -ne $oczekiwany.ToLower()) {
            Blad "skrót pobranego agenta się nie zgadza (oczekiwano $oczekiwany, jest $faktyczny)"
        }
        Write-Host "    skrót SHA-256 zgodny"
        Write-Host ("    wersja: " + $odpowiedz.Headers["X-CMDB-Version"])
    } else {
        Write-Host "    UWAGA: serwer nie podał skrótu - nie mogę sprawdzić pliku" -ForegroundColor Yellow
    }

    # Od 0.5.9 worker i tray znajdują się w tym samym pliku.
    # Instalator sprawdzi deklarację unified przed zmianą instalacji.

    # --- właściwy instalator ------------------------------------------------
    Krok "Pobieram instalator"
    $instalator = Join-Path $roboczy "install-agent.ps1"
    Invoke-WebRequest -Uri "$Server/download/install-agent.ps1" `
        -OutFile $instalator -UseBasicParsing

    $argumenty = @{
        ServerUrl     = $Server
        Token         = $Token
        AgentExe      = $agent
        IntervalHours = $IntervalHours
    }
    if ($CaBundle)      { $argumenty.CaBundle = $CaBundle }
    if ($NoProcessList) { $argumenty.NoProcessList = $true }
    if ($NoTray)        { $argumenty.NoTray = $true }
    if ($Silent)        { $argumenty.Silent = $true }

    Krok "Instaluję"
    & $instalator @argumenty
} finally {
    Remove-Item -Path $roboczy -Recurse -Force -ErrorAction SilentlyContinue
}
