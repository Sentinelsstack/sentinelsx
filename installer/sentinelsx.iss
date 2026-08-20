; Inno Setup script for SentinelsX standalone CLI.
;
; Build with ISCC (Inno Setup 6):
;   iscc installer\sentinelsx.iss
; Output: installer\output\SentinelsX-Setup-0.1.0.exe
;
; Note: requires dist\sentinelsx.exe (run PyInstaller first).

#define MyAppName "SentinelsX"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "SentinelsX contributors"
#define MyAppExeName "sentinelsx.exe"
#define MyAppExePath "..\dist\" + MyAppExeName
#define MyAppUrl "https://example.com/sentinelsx"

[Setup]
AppId={{8E4C7B1F-3F4A-4B10-9D62-4A1C7E0B5F20}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppUrl}
AppSupportURL={#MyAppUrl}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
OutputDir=output
OutputBaseFilename=SentinelsX-Setup-{#MyAppVersion}
SetupIconFile=..\sentinelsx\data\profiles\sentinelsx.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "path"; Description: "Add SentinelsX to system PATH"; GroupDescription: "Additional options:"; Flags: checkedonce

[Files]
Source: "{#MyAppExePath}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\sentinelsx\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName} (terminal)"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: ; Flags: checkablealone

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Uninstall\{#MyAppName}"; ValueType: string; ValueName: "DisplayIcon"; ValueData: "{app}\{#MyAppExeName}"; Flags: uninsdeletekey

[Code]
const
  ModPathName = 'additivePath';
  ModPathType = 'user';

procedure ModPath(Path: string);
var
  Paths: string;
begin
  { Ensure the target directory is on PATH. Uses additive user PATH to avoid
    clobbering system entries. }
  Paths := ExpandConstant('{userenv}');
  if Pos(';' + LowerCase(Path) + ';', LowerCase(';' + Paths + ';')) = 0 then
  begin
    Paths := Paths + ';' + Path;
    RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Paths);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    if WizardIsTaskSelected('path') then
      ModPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Paths: string;
  AppDir: string;
begin
  if CurUninstallStep = usUninstall then
  begin
    AppDir := ExpandConstant('{app}');
    Paths := ExpandConstant('{userenv}');
    StringChangeEx(Paths, ';' + AppDir, '', True);
    RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Paths);
  end;
end;