; Procella Windows Installer (Inno Setup 6/7)
; Build via: windows\build-installer.ps1  (or: iscc windows\installer\procella.iss)

#define MyAppName "Procella"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "Procella"
#define MyAppURL "https://github.com/ahmedcelik/procella-anemo"
#define MyAppExeName "procella.exe"

[Setup]
AppId={{7B6F5E3A-9C2E-4D7E-8A41-3C1E7F0B82D4}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\..\COPYING
OutputDir=..\..\dist
OutputBaseFilename=Procella-Setup-{#MyAppVersion}-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addtopath"; Description: "Add Procella CLI to PATH"; GroupDescription: "System Integration:"

[Files]
Source: "..\..\target\release\procella-windows.exe"; DestDir: "{app}"; DestName: "{#MyAppExeName}"; Flags: ignoreversion
Source: "..\..\COPYING"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"

[Code]
const
  EnvironmentKey = 'Environment';
  SystemEnvKey   = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

function IsWinFspInstalled(): Boolean;
begin
  Result :=
    RegKeyExists(HKLM, 'SOFTWARE\WOW6432Node\WinFsp') or
    RegKeyExists(HKLM, 'SOFTWARE\WinFsp') or
    FileExists('C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll') or
    FileExists('C:\Program Files\WinFsp\bin\winfsp-x64.dll');
end;

function EnvRootKey(): Integer;
begin
  if IsAdminInstallMode then
    Result := HKLM
  else
    Result := HKCU;
end;

function EnvSubKey(): String;
begin
  if IsAdminInstallMode then
    Result := SystemEnvKey
  else
    Result := EnvironmentKey;
end;

procedure EnvAddPath(Path: String);
var
  Paths: String;
begin
  if not RegQueryStringValue(EnvRootKey(), EnvSubKey(), 'Path', Paths) then
    Paths := '';

  if Pos(';' + Uppercase(Path) + ';', ';' + Uppercase(Paths) + ';') > 0 then
    exit;

  if (Paths <> '') and (Paths[Length(Paths)] <> ';') then
    Paths := Paths + ';';
  Paths := Paths + Path;

  RegWriteExpandStringValue(EnvRootKey(), EnvSubKey(), 'Path', Paths);
end;

procedure EnvRemovePath(Path: String);
var
  Paths: String;
  P: Integer;
begin
  if not RegQueryStringValue(EnvRootKey(), EnvSubKey(), 'Path', Paths) then
    exit;

  P := Pos(';' + Uppercase(Path) + ';', ';' + Uppercase(Paths) + ';');
  if P = 0 then
    exit;

  Delete(Paths, P, Length(Path) + 1);
  if (Paths <> '') and (Paths[Length(Paths)] = ';') then
    Delete(Paths, Length(Paths), 1);

  RegWriteExpandStringValue(EnvRootKey(), EnvSubKey(), 'Path', Paths);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    EnvAddPath(ExpandConstant('{app}'));

  if (CurStep = ssPostInstall) and (not IsWinFspInstalled()) then
  begin
    MsgBox(
      'WinFsp was not detected on this PC.' + #13#10 + #13#10 +
      'Procella CLI commands (init, ls, put, get) work immediately, ' +
      'but mounting vaults as a Windows Explorer drive (e.g. Z:) requires WinFsp.' + #13#10 + #13#10 +
      'Install it anytime via: winget install WinFsp.WinFsp',
      mbInformation, MB_OK
    );
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    EnvRemovePath(ExpandConstant('{app}'));
end;
