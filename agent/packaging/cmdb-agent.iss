; Instalator agenta CMDB (Inno Setup 6).
;
; Budowanie:  ISCC.exe cmdb-agent.iss
; Wymaga wcześniejszego zbudowania plików exe skryptem build-agent.ps1.
;
; Kreator pyta o adres serwera i token rejestracyjny, po czym całą logikę
; instalacji wykonuje install-agent.ps1 - ten sam skrypt, którego używa
; wdrożenie masowe przez GPO. Dzięki temu jest jedno źródło prawdy zamiast
; dwóch rozjeżdżających się ścieżek instalacji.

; Nazwa widoczna (kreator, Programy i funkcje, menu Start). Katalog
; instalacji, zadanie harmonogramu, AppId i AppUserModelID zostają "CMDB" -
; zmiana któregokolwiek z nich zerwałaby aktualizacje już zainstalowanych agentów.
#define AppName        "Nexassert Agent"
#ifndef AppVersion
#define AppVersion     "0.5.10"
#endif
#ifndef BuildDir
#define BuildDir       "..\dist"
#endif
#define AppPublisher   "Dział IT"
#define AgentExe       "cmdb-agent.exe"

[Setup]
AppId={{7B3A9C42-5E1D-4F8B-9A67-CMDBAGENT0001}
AppName={#AppName}
AppVersion={#AppVersion}
#ifdef NumericVersion
VersionInfoVersion={#NumericVersion}
#endif
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\CMDB Agent
DefaultGroupName=Nexassert Agent
DisableProgramGroupPage=yes
OutputDir={#BuildDir}
OutputBaseFilename=CMDB-Agent-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile={#BuildDir}\build\cmdb-agent.ico
; Agent zbiera dane systemowe i zakłada zadanie działające jako SYSTEM.
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#AgentExe}
SetupLogging=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "polski"; MessagesFile: "compiler:Languages\Polish.isl"

[Files]
Source: "{#BuildDir}\{#AgentExe}";        DestDir: "{app}"; Flags: ignoreversion
Source: "install-agent.ps1";          DestDir: "{app}"; Flags: ignoreversion
Source: "uninstall-agent.ps1";        DestDir: "{app}"; Flags: ignoreversion

[Icons]
; AppUserModelID musi być taki sam jak w gui/appearance.py - inaczej
; przypięty skrót i działające okno to dla paska zadań dwa różne programy.
Name: "{group}\Status agenta Nexassert"; Filename: "{app}\{#AgentExe}"; Parameters: "gui"; AppUserModelID: "CMDB.Agent.Tray"
Name: "{group}\Odinstaluj agenta Nexassert"; Filename: "{uninstallexe}"

[InstallDelete]
; Skróty sprzed zmiany nazwy - bez tego aktualizacja zostawiłaby w menu Start
; obie pary obok siebie.
Type: files; Name: "{group}\Status agenta CMDB.lnk"
Type: files; Name: "{group}\Odinstaluj agenta CMDB.lnk"

[Code]
var
  ServerPage: TInputQueryWizardPage;
  OptionsPage: TInputOptionWizardPage;
  CaPage: TInputFileWizardPage;

procedure InitializeWizard;
begin
  ServerPage := CreateInputQueryPage(wpSelectDir,
    'Połączenie z serwerem Nexassert',
    'Podaj dane otrzymane od administratora',
    'Agent będzie wysyłał informacje o tej maszynie na wskazany serwer.' + #13#10 +
    'Token służy tylko do pierwszej rejestracji - potem maszyna posługuje się' + #13#10 +
    'własnym poświadczeniem.');
  ServerPage.Add('Adres serwera (wymagane https):', False);
  ServerPage.Add('Token (pozostaw pusty przy aktualizacji tej samej rejestracji):', True);
  ServerPage.Values[0] := 'https://';

  OptionsPage := CreateInputOptionPage(ServerPage.ID,
    'Opcje agenta', 'Zakres zbieranych danych i częstotliwość',
    'Ustawienia można zmienić później z ikony agenta w zasobniku.',
    False, False);
  OptionsPage.Add('Raportuj co 4 godziny (odznacz, aby raportować co 8 godzin)');
  OptionsPage.Add('Zbieraj listę uruchomionych procesów');
  OptionsPage.Add('Pokazuj ikonę agenta w zasobniku systemowym');
  OptionsPage.Values[0] := True;
  OptionsPage.Values[1] := True;
  OptionsPage.Values[2] := True;

  CaPage := CreateInputFilePage(OptionsPage.ID,
    'Certyfikat CA (opcjonalnie)',
    'Tylko gdy serwer używa certyfikatu wewnętrznego CA firmy',
    'Jeśli serwer ma certyfikat publicznego urzędu (np. Let''s Encrypt),' + #13#10 +
    'pozostaw to pole puste.');
  CaPage.Add('Plik certyfikatu CA:', 'Certyfikaty|*.pem;*.crt;*.cer|Wszystkie pliki|*.*', '.pem');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Server, Token: String;
begin
  Result := True;
  if CurPageID = ServerPage.ID then
  begin
    Server := Trim(ServerPage.Values[0]);
    Token := Trim(ServerPage.Values[1]);

    if Pos('https://', LowerCase(Server)) <> 1 then
    begin
      MsgBox('Adres serwera musi zaczynać się od https://' + #13#10 + #13#10 +
             'Agent nie wysyła danych ani tokenu po nieszyfrowanym połączeniu.',
             mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if Length(Server) <= 8 then
    begin
      MsgBox('Podaj pełny adres serwera, np. https://cmdb.twojafirma.pl', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if (Token <> '') and (Pos('cmdb_ent_', Token) <> 1) then
    begin
      MsgBox('To nie wygląda na token rejestracyjny.' + #13#10 + #13#10 +
             'Token wydany przez administratora zaczyna się od "cmdb_ent_".',
             mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end;
end;

function BuildInstallArguments(): String;
var
  Args, CaFile: String;
begin
  Args := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\install-agent.ps1') + '"' +
          ' -ServerUrl "' + Trim(ServerPage.Values[0]) + '"' +
          ' -Token "' + Trim(ServerPage.Values[1]) + '"' +
          ' -AgentExe "' + ExpandConstant('{app}\{#AgentExe}') + '"' +
          ' -InstallDir "' + ExpandConstant('{app}') + '"' +
          ' -Silent';

  if OptionsPage.Values[0] then
    Args := Args + ' -IntervalHours 4'
  else
    Args := Args + ' -IntervalHours 8';

  if not OptionsPage.Values[1] then
    Args := Args + ' -NoProcessList';
  if not OptionsPage.Values[2] then
    Args := Args + ' -NoTray';

  CaFile := Trim(CaPage.Values[0]);
  if CaFile <> '' then
    Args := Args + ' -CaBundle "' + CaFile + '"';

  Result := Args;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    WizardForm.StatusLabel.Caption := 'Rejestruję maszynę na serwerze Nexassert...';
    if not Exec('powershell.exe', BuildInstallArguments(), '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    begin
      MsgBox('Nie udało się uruchomić skryptu instalacyjnego (kod ' + IntToStr(ResultCode) + ').',
             mbError, MB_OK);
      Exit;
    end;
    if ResultCode <> 0 then
      MsgBox('Agent został zainstalowany, ale rejestracja na serwerze nie powiodła się.' + #13#10 + #13#10 +
             'Sprawdź adres serwera, token i połączenie sieciowe, a następnie' + #13#10 +
             'popraw ustawienia z ikony agenta w zasobniku (Ustawienia...).',
             mbInformation, MB_OK);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
    Exec('powershell.exe',
         '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\uninstall-agent.ps1') + '"' +
         ' -InstallDir "' + ExpandConstant('{app}') + '" -KeepFiles',
         '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

[Run]
Filename: "{app}\{#AgentExe}"; Parameters: "gui"; Description: "Uruchom ikonę agenta w zasobniku"; \
    Flags: postinstall nowait skipifsilent skipifdoesntexist
