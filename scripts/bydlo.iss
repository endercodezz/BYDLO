; Windows installer for BYDLO 0.9 (#576). Built by .github/workflows/offline.yml from the
; unpacked release archive; never run by agents. The archive and this installer carry the same
; files (ADR-0013): the app, the helper, every component archive with its lock file, licenses and sources.
;
; iscc -DAppVersion=0.9.0-beta.1 -DSource=<unpacked archive> -DOutput=<dir> -DArch=x64 scripts\bydlo.iss

#ifndef AppVersion
  #error AppVersion is required
#endif
#ifndef Source
  #error Source is required
#endif
#ifndef Output
  #define Output "."
#endif
#ifndef Arch
  #define Arch "x64"
#endif
#if Arch == "x64"
  ; Not "x64compatible": the drivers of this build do not load on ARM64, which has its own installer.
  #define ArchAllowed "x64os"
  #define ArchName "x86_64"
#elif Arch == "arm64"
  #define ArchAllowed "arm64"
  #define ArchName "aarch64"
#else
  #error Arch must be x64 or arm64
#endif

[Setup]
AppId={{6F1B2D7E-6A0C-4E55-9C1B-0B7D9A3E4F21}
AppName=BYDLO
AppVersion={#AppVersion}
AppVerName=BYDLO {#AppVersion}
AppPublisher=BYDLO
AppPublisherURL=https://github.com/endercodezz/BYDLO
AppSupportURL=https://github.com/endercodezz/BYDLO/issues
; The helper refuses to run from a directory ordinary users can modify, so the
; installation is per machine under Program Files.
PrivilegesRequired=admin
DefaultDirName={autopf}\BYDLO
DisableDirPage=yes
DefaultGroupName=BYDLO
DisableProgramGroupPage=yes
ArchitecturesAllowed={#ArchAllowed}
ArchitecturesInstallIn64BitMode={#ArchAllowed}
MinVersion=10.0.17763
LicenseFile={#Source}\LICENSE
SetupIconFile=..\ui\assets\bydlo.ico
UninstallDisplayIcon={app}\bydlo.exe
OutputDir={#Output}
OutputBaseFilename=bydlo-{#AppVersion}-windows-{#ArchName}-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
ru.HelperTask=Установить службу BYDLO Helper (режим «Всё устройство», AmneziaWG, OpenVPN, Zapret)
en.HelperTask=Install the BYDLO Helper service (device mode, AmneziaWG, OpenVPN, Zapret)
ru.HelperFailed=Не удалось установить службу BYDLO Helper. BYDLO работает в режиме «Прокси»; службу можно установить позже командой из docs/TESTING.md.
en.HelperFailed=Could not install the BYDLO Helper service. BYDLO works in proxy mode; the service can be installed later with the command from docs/TESTING.md.
ru.HelperBusy=Не удалось остановить службу BYDLO Helper. Отключитесь в BYDLO и повторите. Если не поможет, перезагрузите компьютер.
en.HelperBusy=Could not stop the BYDLO Helper service. Disconnect in BYDLO and try again. If that does not help, restart the computer.
ru.Launch=Запустить BYDLO
en.Launch=Start BYDLO

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "helper"; Description: "{cm:HelperTask}"

[Files]
Source: "{#Source}\bydlo.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Source}\bydlo-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Source}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Source}\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Source}\components\*"; DestDir: "{app}\components"; Flags: ignoreversion
Source: "{#Source}\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion
; Corresponding sources of the GPL components, as in the archive.
Source: "{#Source}\sources\*"; DestDir: "{app}\sources"; Flags: ignoreversion recursesubdirs createallsubdirs

[InstallDelete]
; Component archives of an older version are replaced, not kept next to the new ones.
Type: files; Name: "{app}\components\*"
Type: filesandordirs; Name: "{app}\sources"

[Icons]
Name: "{autoprograms}\BYDLO"; Filename: "{app}\bydlo.exe"; AppUserModelID: "org.bydlo.desktop"
Name: "{autodesktop}\BYDLO"; Filename: "{app}\bydlo.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\bydlo.exe"; Description: "{cm:Launch}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
// The helper rolls back its network changes, stops and removes its service (ADR-0004).
function RemoveHelper(const Parameters: String): Boolean;
var
  Helper: String;
  Code: Integer;
begin
  Helper := ExpandConstant('{app}\bydlo-helper.exe');
  Result := True;
  if FileExists(Helper) then
    Result := Exec(Helper, Parameters, '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

// Remove an earlier helper service so its executable can be replaced.
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if not RemoveHelper('uninstall') then
    Result := CustomMessage('HelperBusy');
end;

// Before any file is removed. The journal stays if some changes could not be undone.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usUninstall) and not RemoveHelper('uninstall --purge') then
  begin
    SuppressibleMsgBox(CustomMessage('HelperBusy'), mbError, MB_OK, IDOK);
    Abort;
  end;
end;

// The helper accepts only its owner: the user who started Setup, not the administrator
// account that elevation may have switched to. `whoami /user` runs as that original user and
// writes into a directory with an unpredictable name inside Setup's own temporary folder.
function OwnerSid(): String;
var
  Dir, OutFile, Line: String;
  Lines: TArrayOfString;
  Code, P: Integer;
begin
  Result := '';
  Dir := ExpandConstant('{tmp}\owner');
  OutFile := Dir + '\sid.csv';
  if not CreateDir(Dir) then
    exit;
  // INTERACTIVE (S-1-5-4) may create the file; nothing else is granted.
  if not Exec(ExpandConstant('{sys}\icacls.exe'), '"' + Dir + '" /grant *S-1-5-4:(OI)(CI)M', '',
    SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
    exit;
  if not ExecAsOriginalUser(ExpandConstant('{cmd}'),
    '/c ""' + ExpandConstant('{sys}\whoami.exe') + '" /user /fo csv /nh > "' + OutFile + '""', '',
    SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
    exit;
  if not LoadStringsFromFile(OutFile, Lines) or (GetArrayLength(Lines) = 0) then
    exit;
  Line := Trim(Lines[0]);
  P := Pos('","S-1-', Line);
  if P = 0 then
    exit;
  Line := Copy(Line, P + 3, Length(Line));
  if (Length(Line) < 2) or (Line[Length(Line)] <> '"') then
    exit;
  Line := Copy(Line, 1, Length(Line) - 1);
  // Only digits and dashes may reach the command line.
  for P := 1 to Length(Line) do
    if not (((Line[P] >= '0') and (Line[P] <= '9')) or (Line[P] = '-') or (Line[P] = 'S')) then
      exit;
  Result := Line;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Sid: String;
  Code: Integer;
begin
  if (CurStep <> ssPostInstall) or not WizardIsTaskSelected('helper') then
    exit;
  Sid := OwnerSid();
  if (Sid = '') or not Exec(ExpandConstant('{app}\bydlo-helper.exe'), 'install --owner ' + Sid, '',
    SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
    SuppressibleMsgBox(CustomMessage('HelperFailed'), mbError, MB_OK, IDOK);
end;
