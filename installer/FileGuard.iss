; Built by CI with Inno Setup 6, the last series checked to run on Windows 7 SP1.
#define Build "..\src\FileGuard\bin\Release\net35"
#define Version RemoveFileExt(GetVersionNumbersString(Build + "\FileGuard.exe"))

[Setup]
AppId={{6C0F7A52-3B0E-4B7C-9A0D-5E2C8D1F4A97}
AppName=FileGuard
AppVersion={#Version}
AppPublisher=Ahmad
AppPublisherURL=https://github.com/ahmxad/FileGuard
DefaultDirName={commonpf}\FileGuard
DisableDirPage=yes
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
MinVersion=6.1sp1
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=FileGuard-{#Version}-setup
SetupIconFile=..\src\FileGuard\FileGuard.ico
UninstallDisplayIcon={app}\FileGuard.exe
WizardStyle=modern

[Files]
Source: "{#Build}\FileGuard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Build}\FileGuard.exe.config"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\FileGuard"; Filename: "{app}\FileGuard.exe"
Name: "{autodesktop}\FileGuard"; Filename: "{app}\FileGuard.exe"

[Registry]
; One right-click entry for single files and folders. Several files at once are dragged onto the window.
Root: HKLM; Subkey: "Software\Classes\*\shell\FileGuard"; ValueType: string; ValueData: "FileGuard..."; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\*\shell\FileGuard"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\FileGuard.exe"
Root: HKLM; Subkey: "Software\Classes\*\shell\FileGuard"; ValueType: string; ValueName: "MultiSelectModel"; ValueData: "Single"
Root: HKLM; Subkey: "Software\Classes\*\shell\FileGuard\command"; ValueType: string; ValueData: """{app}\FileGuard.exe"" --action ""%1"""
Root: HKLM; Subkey: "Software\Classes\Directory\shell\FileGuard"; ValueType: string; ValueData: "FileGuard..."; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\Directory\shell\FileGuard"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\FileGuard.exe"
Root: HKLM; Subkey: "Software\Classes\Directory\shell\FileGuard"; ValueType: string; ValueName: "MultiSelectModel"; ValueData: "Single"
Root: HKLM; Subkey: "Software\Classes\Directory\shell\FileGuard\command"; ValueType: string; ValueData: """{app}\FileGuard.exe"" --action ""%1"""

[Run]
; "sc create" fails harmlessly when updating, because the service is already there.
Filename: "{sys}\sc.exe"; Parameters: "create FileGuard binPath= ""\""{app}\FileGuard.exe\"" --service"" start= auto DisplayName= FileGuard"; Flags: runhidden
Filename: "{sys}\sc.exe"; Parameters: "description FileGuard ""Carries out password-approved changes to protected files. Files stay protected while it is stopped."""; Flags: runhidden
Filename: "{sys}\sc.exe"; Parameters: "failure FileGuard reset= 86400 actions= restart/5000/restart/5000/restart/60000"; Flags: runhidden
Filename: "{sys}\net.exe"; Parameters: "start FileGuard"; Flags: runhidden; StatusMsg: "Starting protection..."
Filename: "{app}\FileGuard.exe"; Description: "Open FileGuard and set a password"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\net.exe"; Parameters: "stop FileGuard"; Flags: runhidden; RunOnceId: "Stop"
Filename: "{sys}\sc.exe"; Parameters: "delete FileGuard"; Flags: runhidden; RunOnceId: "Delete"
; The settings folder is open to SYSTEM only, so it needs normal permissions before it can be removed.
Filename: "{sys}\icacls.exe"; Parameters: """{app}\Data"" /reset /t /c /q"; Flags: runhidden; RunOnceId: "Data"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\Data"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  { Updating: the program file is in use while the service runs. Files stay protected meanwhile. }
  Exec(ExpandConstant('{sys}\net.exe'), 'stop FileGuard', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

function InitializeUninstall(): Boolean;
var
  Code: Integer;
begin
  { Protection is removed first, with the password. Without that, files would stay locked with no program to unlock them. }
  Exec(ExpandConstant('{sys}\net.exe'), 'start FileGuard', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := Exec(ExpandConstant('{app}\FileGuard.exe'), '--unprotect-all', '', SW_SHOW, ewWaitUntilTerminated, Code) and (Code = 0);
  if not Result then
    SuppressibleMsgBox('FileGuard was not uninstalled, because its protection is still on.', mbInformation, MB_OK, IDOK);
end;
