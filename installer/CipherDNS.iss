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
; Dark look to match the app (Theme.Back = RGB 32,34,37; Inno colors are BGR).
WizardStyle=modern dark hidebevels includetitlebar
WizardBackColor=$252220
WizardImageBackColor=$252220
WizardSmallImageBackColor=$252220
WizardSizePercent=125,110
CloseApplications=no

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Check: WantDesktopIcon

[Registry]
; Firefox keeps its own certificate store; this documented policy makes it also trust Windows' (so it trusts the local root).
; Only written if no value exists yet, and removed again on uninstall.
Root: HKLM; Subkey: "SOFTWARE\Policies\Mozilla\Firefox\Certificates"; ValueType: dword; ValueName: "ImportEnterpriseRoots"; ValueData: 1; Flags: uninsdeletevalue uninsdeletekeyifempty; Check: WantFirefoxPolicy
; The app-exceptions list the user builds inside CipherDNS; removed on uninstall (upgrades keep it).
Root: HKCU; Subkey: "Software\CipherDNS"; Flags: uninsdeletekey dontcreatekey
; The one-shot proxy-restore safety net; --cleanup normally removes it, this is a fallback.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\RunOnce"; ValueType: none; ValueName: "CipherDNS-ProxyRestore"; Flags: uninsdeletevalue dontcreatekey

[UninstallDelete]
Type: filesandordirs; Name: "{localappdata}\CipherDNS"

[Run]
Filename: "{app}\{#AppExe}"; Parameters: "--enable-startup"; Flags: runhidden; Check: WantStartup; StatusMsg: "Setting up start at sign-in..."
Filename: "{app}\{#AppExe}"; Description: "Start {#AppName}"; Flags: nowait postinstall skipifsilent runascurrentuser

[Code]
// Options live on a custom page of standard checkboxes (Inno's built-in task list is owner-drawn and clips its boxes at high DPI).
// Silent installs keep the defaults; override with /rootca=0, /desktopicon=1, /startup=1.
var
  CbRootCa, CbDesktop, CbStartup: TNewCheckBox;

procedure AddNote(Page: TWizardPage; Box: TNewCheckBox; const Text: String; var NextTop: Integer);
var
  Note: TNewStaticText;
begin
  Note := TNewStaticText.Create(Page);
  Note.Parent := Page.Surface;
  Note.AutoSize := False;
  Note.WordWrap := True;
  Note.Left := Box.Left + ScaleX(20);
  Note.Width := Page.SurfaceWidth - Note.Left;
  Note.Top := Box.Top + Box.Height + ScaleY(2);
  Note.Height := ScaleY(48);
  Note.Caption := Text;
  NextTop := Note.Top + Note.Height + ScaleY(10);
end;

function AddOption(Page: TWizardPage; const Caption: String; Checked: Boolean; var Top: Integer): TNewCheckBox;
begin
  Result := TNewCheckBox.Create(Page);
  Result.Parent := Page.Surface;
  Result.Left := 0;
  Result.Top := Top;
  Result.Width := Page.SurfaceWidth;
  Result.Height := ScaleY(20);
  Result.Caption := Caption;
  Result.Checked := Checked;
end;

procedure InitializeWizard;
var
  Page: TWizardPage;
  Top: Integer;
begin
  Page := CreateCustomPage(wpSelectDir, 'Additional Options', 'Choose what Setup should do besides copying files.');
  Top := 0;
  CbRootCa := AddOption(Page, 'Install a local root certificate (HTTPS scrubbing)', ExpandConstant('{param:rootca|1}') <> '0', Top);
  AddNote(Page, CbRootCa, 'Created on this PC (never shipped or sent anywhere) so CipherDNS can scrub HTTPS headers. The uninstaller removes it, and Firefox is set to trust it too.', Top);
  CbDesktop := AddOption(Page, 'Create a desktop shortcut', ExpandConstant('{param:desktopicon|0}') = '1', Top);
  AddNote(Page, CbDesktop, 'Adds a CipherDNS shortcut to your desktop.', Top);
  CbStartup := AddOption(Page, 'Start with Windows and connect automatically', ExpandConstant('{param:startup|0}') = '1', Top);
  AddNote(Page, CbStartup, 'Runs CipherDNS in the tray at sign-in and connects without asking.', Top);
end;

function WantDesktopIcon: Boolean;
begin
  Result := CbDesktop.Checked;
end;

function WantStartup: Boolean;
begin
  Result := CbStartup.Checked;
end;

function NoFirefoxCertPolicy: Boolean;
begin
  Result := not RegValueExists(HKLM, 'SOFTWARE\Policies\Mozilla\Firefox\Certificates', 'ImportEnterpriseRoots');
end;

function WantFirefoxPolicy: Boolean;
begin
  Result := CbRootCa.Checked and NoFirefoxCertPolicy;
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
  if (CurStep = ssPostInstall) and CbRootCa.Checked then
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
