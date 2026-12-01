; CipherDNS installer. Build with installer\build-installer.ps1 (publishes the app, then runs ISCC on this file).
; Inno Setup 6 (free): https://jrsoftware.org/isinfo.php

#define AppName "CipherDNS"
#define AppExe "CipherDNS.exe"
#define PublishDir "..\bin\publish\win-x64"
#define AppVersion GetVersionNumbersString(AddBackslash(SourcePath) + PublishDir + "\" + AppExe)

[Setup]
AppId={{6B1D2F0E-4C7A-4E58-9A53-C1F0D5A7E2B4}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=AzzureSkyy
AppPublisherURL=https://github.com/AzzureSkyy/CipherDNS
AppSupportURL=https://github.com/AzzureSkyy/CipherDNS/issues
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
; The install location page is always shown, so the install path can be changed.
DisableDirPage=no
UsePreviousAppDir=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\bin\installer
OutputBaseFilename=CipherDNS-Setup-{#AppVersion}
SetupIconFile=..\CipherDNS.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
WizardSizePercent=125,110
CloseApplications=no

[Tasks]
Name: "rootca"; Description: "Install a local root certificate (HTTPS scrubbing)"
Name: "desktopicon"; Description: "Create a &desktop shortcut"; Flags: unchecked
Name: "startup"; Description: "Start with Windows and connect automatically"; Flags: unchecked

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; Firefox keeps its own certificate store; this documented policy makes it also trust Windows' (so it trusts the local root).
; Only written if no value exists yet, and removed again on uninstall.
Root: HKLM; Subkey: "SOFTWARE\Policies\Mozilla\Firefox\Certificates"; ValueType: dword; ValueName: "ImportEnterpriseRoots"; ValueData: 1; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: rootca; Check: NoFirefoxCertPolicy

[Run]
Filename: "{app}\{#AppExe}"; Parameters: "--enable-startup"; Flags: runhidden; Tasks: startup; StatusMsg: "Setting up start at sign-in..."
Filename: "{app}\{#AppExe}"; Description: "Start {#AppName}"; Flags: nowait postinstall skipifsilent runascurrentuser

[Code]
// Task checkboxes can't wrap, so their labels stay short and the details sit in a wrapping note under the list.
var
  TaskNote: TNewStaticText;

procedure InitializeWizard;
var
  NoteHeight: Integer;
begin
  NoteHeight := ScaleY(64);
  WizardForm.TasksList.Height := WizardForm.TasksList.Height - NoteHeight - ScaleY(8);
  TaskNote := TNewStaticText.Create(WizardForm);
  TaskNote.Parent := WizardForm.TasksList.Parent;
  TaskNote.AutoSize := False;
  TaskNote.WordWrap := True;
  TaskNote.SetBounds(WizardForm.TasksList.Left, WizardForm.TasksList.Top + WizardForm.TasksList.Height + ScaleY(8),
    WizardForm.TasksList.Width, NoteHeight);
  TaskNote.Caption := 'Local root certificate: created on this PC (never shipped or sent anywhere) so CipherDNS can scrub HTTPS headers. ' +
    'The uninstaller removes it. Firefox is set to trust it as well.';
  TaskNote.Visible := False;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  TaskNote.Visible := CurPageID = wpSelectTasks;
end;

function NoFirefoxCertPolicy: Boolean;
begin
  Result := not RegValueExists(HKLM, 'SOFTWARE\Policies\Mozilla\Firefox\Certificates', 'ImportEnterpriseRoots');
end;
// The app changes DNS, proxy and TCP settings while it runs. Before its files are replaced or removed, the app's own
// cleanup mode stops it and puts Windows back, so an upgrade or uninstall can never leave the network pointed at a dead proxy.
procedure RunCleanup(const Extra: String);
var
  Exe: String;
  Code: Integer;
begin
  Exe := ExpandConstant('{app}\{#AppExe}');
  if FileExists(Exe) then
	Exec(Exe, '--cleanup ' + Extra, '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  RunCleanup('');
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('rootca') then
  begin
	// The certificate is generated here, on this PC, so no two installs share a key. The app proves it validates before we finish.
	if not Exec(ExpandConstant('{app}\{#AppExe}'), '--install-ca', '', SW_HIDE, ewWaitUntilTerminated, Code) then
	  Code := 10;
	if (Code <> 0) and (not WizardSilent) then
	  MsgBox('The local root certificate could not be set up (code ' + IntToStr(Code) + '). CipherDNS still works; HTTPS scrubbing will use a temporary certificate instead.', mbInformation, MB_OK);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
	RunCleanup('--remove-startup');
	Exec(ExpandConstant('{app}\{#AppExe}'), '--remove-ca', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
end;
