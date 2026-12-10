<#
.SYNOPSIS
    Usuwa agenta CMDB z maszyny.

.DESCRIPTION
    Kasuje zadanie harmonogramu, autostart ikony w zasobniku i pliki programu.
    Katalog danych z poświadczeniem usuwany jest tylko z parametrem -RemoveData
    - bez niego ponowna instalacja odtworzy istniejącą rejestrację zamiast
    tworzyć duplikat maszyny w bazie.

    Odinstalowanie agenta nie kasuje maszyny w CMDB - zasób zostaje w bazie
    z datą ostatniego kontaktu. Jest to zamierzone: historia inwentarza nie
    powinna znikać razem z agentem.

.EXAMPLE
    .\uninstall-agent.ps1
    .\uninstall-agent.ps1 -RemoveData
#>
[CmdletBinding()]
param(
    [string] $InstallDir = "$env:ProgramFiles\CMDB Agent",
    [string] $DataDir    = "$env:ProgramData\CMDB",
    [string] $TaskName   = "CMDB Agent",
    [string] $MonitorTaskName = "CMDB Agent Monitor",
    [switch] $RemoveData,
    # Wywoływane z instalatora, który sam usuwa swoje pliki.
    [switch] $KeepFiles
)

$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Skrypt wymaga uprawnień administratora."
}

# --- zadanie harmonogramu ---------------------------------------------------
foreach ($zadanie in @($TaskName, $MonitorTaskName)) {
    if (Get-ScheduledTask -TaskName $zadanie -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $zadanie -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $zadanie -Confirm:$false
        Write-Host "Usunięto zadanie: $zadanie"
    }
}

# --- ikona w zasobniku ------------------------------------------------------
Remove-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" `
                    -Name "CMDB Agent Tray" -ErrorAction SilentlyContinue

# Ikona trzyma otwarty plik exe - bez zamknięcia usuwanie katalogu się nie uda.
Get-Process -Name "cmdb-agent", "cmdb-agent-tray" -ErrorAction SilentlyContinue |
Where-Object { $_.Path -and ($_.Path -eq (Join-Path $InstallDir "cmdb-agent.exe") -or
                            $_.Path -eq (Join-Path $InstallDir "cmdb-agent-tray.exe")) } | ForEach-Object {
    $_ | Stop-Process -Force -ErrorAction SilentlyContinue
    Write-Host "Zatrzymano ikonę agenta (PID $($_.Id))"
}
Start-Sleep -Milliseconds 500

# --- pliki programu ---------------------------------------------------------
if (-not $KeepFiles -and (Test-Path $InstallDir)) {
    Remove-Item $InstallDir -Recurse -Force
    Write-Host "Usunięto katalog programu: $InstallDir"
}

# --- dane -------------------------------------------------------------------
if ($RemoveData) {
    if (Test-Path $DataDir) {
        Remove-Item $DataDir -Recurse -Force
        Write-Host "Usunięto katalog danych wraz z poświadczeniem: $DataDir"
    }
    Write-Host "Uwaga: ponowna instalacja zarejestruje maszynę od nowa." -ForegroundColor Yellow
}
else {
    Write-Host "Zachowano $DataDir (poświadczenie agenta). Użyj -RemoveData, aby je skasować."
}

Write-Host "Agent odinstalowany." -ForegroundColor Green
