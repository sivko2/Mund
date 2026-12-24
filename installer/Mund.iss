; Mund - Inno Setup script.
; Built by the CMake "installer" target (cmake/MakeInstaller.cmake), which
; passes AppVersion, AppVersionText, SourceDir, ResourceDir and OutputDir, and
; SignInstaller with the sign tool "mundsign" when signing is configured.

#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif
#ifndef AppVersionText
  #define AppVersionText "v0.2-b0"
#endif
#ifndef SourceDir
  #define SourceDir "..\build\deploy"
#endif
#ifndef ResourceDir
  #define ResourceDir "..\resources\icons"
#endif
#ifndef OutputDir
  #define OutputDir "..\build\installer"
#endif

#define AppName "Mund"
#define AppExe  "Mund.exe"

; Full product name shown in the wizard and in Settings > Apps
#define AppFullName "Mund - Windows Protector"

; Application GUID: AppId without the brace that escapes it in [Setup]
#define AppGuid "8C3B1F5E-7E1D-4C2A-9D0B-6A1F2E3D4C5B"

; Firewall rule group of the rules Mund creates (RULE_GROUP in src/firewall.cpp)
#define FirewallGroup "Mund"

; Organization part of Mund's registry key HKCU\Software\Mund\Mund (QSettings)
#define RegistryCompany "Mund"

[Setup]
AppId={{{#AppGuid}}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppFullName} {#AppVersionText}
AppPublisher=Pronic Apps
AppCopyright=Copyright © 2026 Pronic Apps, Roman Verhovšek s.p.
VersionInfoCompany=Pronic Apps
VersionInfoVersion={#AppVersion}
VersionInfoDescription={#AppFullName} Setup
VersionInfoProductName={#AppFullName}
DefaultDirName={autopf}\{#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.22000
OutputDir={#OutputDir}
OutputBaseFilename=MundSetup-{#AppVersionText}
SetupIconFile={#ResourceDir}\mund.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppFullName}
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
#ifdef SignInstaller
; Authenticode signing of setup and uninstaller; the sign tool "mundsign" is
; passed by cmake/MakeInstaller.cmake (/S) when MUND_SIGN_ARGS is set.
SignTool=mundsign
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Run {#AppName} in the system tray with administrator rights when a user signs in"; GroupDescription: "Background protection:"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; Logon task template, used by CreateLogonTask() only (not installed)
Source: "{#SourcePath}\MundTask.xml"; Flags: dontcopy

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autoprograms}\Uninstall {#AppName}"; Filename: "{uninstallexe}"

[Run]
; Offer a "Run Mund" checkbox (checked by default) on the final wizard page.
; runascurrentuser keeps the installer's administrator rights (postinstall
; would otherwise run it as the original, non-elevated user), so no extra
; UAC prompt is shown. Silent installs start Mund as well.
Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; Description: "Run {#AppName}"; Flags: nowait postinstall runascurrentuser

[Code]
const
  // Registry key used for autostart before Mund required administrator rights
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';

  // Name of the logon task in Task Scheduler
  LogonTaskName = '{#AppName}';

  // Uninstall key Inno Setup writes for this AppId (holds DisplayVersion)
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{' + '{#AppGuid}' + '}_is1';

  // Files in {tmp} that keep the user's settings and firewall rules while the
  // previous version is uninstalled
  SettingsBackup = 'MundSettings.reg';
  FirewallBackup = 'MundFirewall.xml';

  // Win32 constants used to raise windows above all others
  HWND_TOPMOST     = -1;
  HWND_NOTOPMOST   = -2;
  SWP_NOSIZE       = $0001;
  SWP_NOMOVE       = $0002;
  SWP_SHOWWINDOW   = $0040;
  WIN_ICONWARNING  = $0030;
  WIN_TOPMOST      = $00040000;

  // Height of the wizard window in percent of its original (default) height
  WizardHeightPercent = 75;

var
  // True once the wizard has been raised to the top on its first page
  WizardRaised: Boolean;

function SetWindowPos(hWnd: HWND; hWndInsertAfter: HWND; X, Y, cx, cy: Integer;
                      uFlags: UINT): BOOL;
  external 'SetWindowPos@user32.dll stdcall';

function SetForegroundWindow(hWnd: HWND): BOOL;
  external 'SetForegroundWindow@user32.dll stdcall';

function MessageBox(hWnd: HWND; lpText, lpCaption: String; uType: UINT): Integer;
  external 'MessageBoxW@user32.dll stdcall';

// Returns the next dot-separated number of Version and removes it from Version.
function NextVersionPart(var Version: String): Integer;
var
  DotPos: Integer;
begin
  DotPos := Pos('.', Version);

  if DotPos = 0 then
  begin
    Result := StrToIntDef(Version, 0);
    Version := '';
  end
  else
  begin
    Result := StrToIntDef(Copy(Version, 1, DotPos - 1), 0);
    Delete(Version, 1, DotPos);
  end;
end;

// Compares two MAJOR.MINOR.BUILDRUN versions; returns <0, 0 or >0.
function CompareVersions(A, B: String): Integer;
begin
  Result := 0;

  while (Result = 0) and ((A <> '') or (B <> '')) do
  begin
    Result := NextVersionPart(A) - NextVersionPart(B);
  end;
end;

// Refuses to overwrite a newer installed Mund with this older installer,
// unless the user explicitly confirms the downgrade.
function InitializeSetup(): Boolean;
var
  Installed: String;
begin
  Result := True;

  if not RegQueryStringValue(HKLM, UninstallKey, 'DisplayVersion', Installed) then
  begin
    Exit;
  end;

  if CompareVersions(Installed, '{#AppVersion}') > 0 then
  begin
    if WizardSilent() then
    begin
      Log('Newer version ' + Installed + ' is installed; downgrade refused.');
      Result := False;
    end
    else
    begin
      Result := MessageBox(0, 'A newer version of {#AppName} (' + Installed +
                           ') is already installed.' + #13#10#13#10 +
                           'Do you really want to replace it with the older version {#AppVersion}?',
                           '{#AppName} Setup',
                           MB_YESNO or WIN_ICONWARNING or MB_DEFBUTTON2 or
                           MB_SETFOREGROUND or WIN_TOPMOST) = IDYES;
    end;
  end;
end;

// Reduces the height of the wizard window to WizardHeightPercent of its
// original height. Setup centers the window itself.
procedure InitializeWizard();
begin
  WizardForm.Height := WizardForm.Height * WizardHeightPercent div 100;
end;

// Brings the wizard above all other windows when its first page appears
// (after a UAC prompt it would otherwise often open behind other windows).
procedure CurPageChanged(CurPageID: Integer);
begin
  if not WizardRaised then
  begin
    WizardRaised := True;
    SetWindowPos(WizardForm.Handle, HWND_TOPMOST, 0, 0, 0, 0,
                 SWP_NOMOVE or SWP_NOSIZE or SWP_SHOWWINDOW);
    SetWindowPos(WizardForm.Handle, HWND_NOTOPMOST, 0, 0, 0, 0,
                 SWP_NOMOVE or SWP_NOSIZE or SWP_SHOWWINDOW);
    SetForegroundWindow(WizardForm.Handle);
  end;
end;

// Runs schtasks.exe; returns True when it succeeded.
function RunSchTasks(const Params: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\schtasks.exe'), Params, '', SW_HIDE,
                 ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

// Creates (or replaces) the logon task that starts Mund elevated at sign-in.
// The task XML is passed to the Task Scheduler COM API as a string, which
// avoids the UTF-16 file that schtasks.exe /XML would need.
procedure CreateLogonTask();
var
  RawXml: AnsiString;
  Xml, ExePath: String;
  Service, Folder: Variant;
  EmptyArg: Variant;  // Left unassigned: passed as an empty (omitted) argument
begin
  ExtractTemporaryFile('MundTask.xml');

  if not LoadStringFromFile(ExpandConstant('{tmp}\MundTask.xml'), RawXml) then
  begin
    SuppressibleMsgBox('Cannot read the logon task template.', mbError, MB_OK, IDOK);
    Exit;
  end;

  ExePath := ExpandConstant('{app}\{#AppExe}');
  StringChangeEx(ExePath, '&', '&amp;', True);
  Xml := String(RawXml);
  StringChangeEx(Xml, 'encoding="UTF-8"', 'encoding="UTF-16"', True);
  StringChangeEx(Xml, '__MUND_EXE__', ExePath, True);

  try
    Service := CreateOleObject('Schedule.Service');
    Service.Connect();
    Folder := Service.GetFolder('\');
    // 6 = TASK_CREATE_OR_UPDATE, 4 = TASK_LOGON_GROUP
    Folder.RegisterTask(LogonTaskName, Xml, 6, EmptyArg, EmptyArg, 4, EmptyArg);
  except
    SuppressibleMsgBox('{#AppName} could not be set up to start at sign-in:' + #13#10 +
                       GetExceptionMessage() + #13#10#13#10 +
                       'You can start it from the Start menu.', mbError, MB_OK, IDOK);
  end;
end;

// Removes the logon task and the old Run-key autostart.
procedure RemoveAutostart();
begin
  RunSchTasks('/Delete /TN "' + LogonTaskName + '" /F');
  RegDeleteValue(HKLM, RunKey, '{#AppName}');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    RemoveAutostart();

    if WizardIsTaskSelected('autostart') then
    begin
      CreateLogonTask();
    end;
  end;
end;

// Removes the Windows Firewall rules Mund created ("Mund - Block ...", all
// in the rule group "Mund"), so no program stays blocked after uninstall.
procedure RemoveFirewallRules();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
       '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ' +
       '"Get-NetFirewallRule -Group ''{#FirewallGroup}'' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"',
       '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

// Removes the settings, trust list and first run records Mund stored in the
// registry (HKCU\Software\Mund).
procedure RemoveUserData();
begin
  RegDeleteKeyIncludingSubkeys(HKCU, 'Software\{#RegistryCompany}\{#AppName}');
  RegDeleteKeyIfEmpty(HKCU, 'Software\{#RegistryCompany}');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    RemoveAutostart();
    RemoveFirewallRules();
    RemoveUserData();
  end;
end;

procedure StopMund();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /T /IM {#AppExe}', '', SW_HIDE,
       ewWaitUntilTerminated, ResultCode);
end;

// Runs Windows PowerShell with Command (which must not contain double quotes);
// returns True when it succeeded.
function RunPowerShell(const Command: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
                 '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + Command + '"',
                 '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

// Returns the full path of the temporary file Name, quoted as a PowerShell
// single-quoted string.
// Parameters:
// - Name: file name inside the installer's temporary folder
function PowerShellTempPath(const Name: String): String;
begin
  Result := ExpandConstant('{tmp}\') + Name;
  StringChangeEx(Result, '''', '''''', True);
  Result := '''' + Result + '''';
end;

// Saves the user's data (registry key HKCU\Software\Mund\Mund and the
// firewall rules of the group "Mund") into the installer's temporary folder,
// because uninstalling the previous version deletes them.
procedure BackupUserData();
var
  ResultCode: Integer;
begin
  DeleteFile(ExpandConstant('{tmp}\' + SettingsBackup));
  DeleteFile(ExpandConstant('{tmp}\' + FirewallBackup));

  if not Exec(ExpandConstant('{sys}\reg.exe'),
              'export "HKCU\Software\{#RegistryCompany}\{#AppName}" "' +
              ExpandConstant('{tmp}\' + SettingsBackup) + '" /y',
              '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    Log('No settings saved (reg export: ' + IntToStr(ResultCode) + ').');
  end;

  if not RunPowerShell(
    '$r = @(Get-NetFirewallRule -Group ''{#FirewallGroup}'' -ErrorAction SilentlyContinue | ForEach-Object { ' +
    '[pscustomobject]@{ DisplayName = $_.DisplayName; Description = $_.Description; ' +
    'Direction = [string]$_.Direction; Enabled = [string]$_.Enabled; ' +
    'Program = ($_ | Get-NetFirewallApplicationFilter).Program; ' +
    'Service = ($_ | Get-NetFirewallServiceFilter).Service } }); ' +
    'if ($r.Count -gt 0) { $r | Export-Clixml -LiteralPath ' + PowerShellTempPath(FirewallBackup) + ' }') then
  begin
    Log('Firewall rules could not be saved.');
  end;
end;

// Puts back the user's data saved by BackupUserData().
procedure RestoreUserData();
var
  ResultCode: Integer;
begin
  if FileExists(ExpandConstant('{tmp}\' + SettingsBackup)) then
  begin
    if not Exec(ExpandConstant('{sys}\reg.exe'),
                'import "' + ExpandConstant('{tmp}\' + SettingsBackup) + '"',
                '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
    begin
      Log('Settings could not be restored (reg import: ' + IntToStr(ResultCode) + ').');
    end;
  end;

  if FileExists(ExpandConstant('{tmp}\' + FirewallBackup)) then
  begin
    if not RunPowerShell(
      'Import-Clixml -LiteralPath ' + PowerShellTempPath(FirewallBackup) + ' | ForEach-Object { ' +
      '$p = @{ DisplayName = $_.DisplayName; Group = ''{#FirewallGroup}''; Direction = $_.Direction; ' +
      'Action = ''Block''; Profile = ''Any''; Enabled = $_.Enabled; Program = $_.Program }; ' +
      'if ($_.Description) { $p.Description = $_.Description }; ' +
      'if ($_.Service -and $_.Service -ne ''Any'') { $p.Service = $_.Service }; ' +
      'New-NetFirewallRule @p | Out-Null }') then
    begin
      Log('Firewall rules could not be restored.');
    end;
  end;
end;

// Uninstalls the already installed Mund (an older version, or the same or a
// newer one the user agreed to replace) before this version is installed.
// Its settings, trust list and firewall rules are kept.
// Returns an empty string on success, otherwise the error shown by Setup.
function UninstallPreviousVersion(): String;
var
  UninstallExe: String;
  ResultCode: Integer;
begin
  Result := '';

  if not RegQueryStringValue(HKLM, UninstallKey, 'UninstallString', UninstallExe) then
  begin
    Exit;
  end;

  UninstallExe := RemoveQuotes(UninstallExe);

  if not FileExists(UninstallExe) then
  begin
    Log('Uninstaller ' + UninstallExe + ' is missing; installing over the previous version.');
    Exit;
  end;

  Log('Uninstalling the previous version: ' + UninstallExe);
  BackupUserData();

  if not Exec(UninstallExe, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', '', SW_HIDE,
              ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    Result := 'The previous version of {#AppName} could not be uninstalled (error ' +
              IntToStr(ResultCode) + ').';
  end;

  RestoreUserData();
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopMund();
  Result := UninstallPreviousVersion();
end;

function InitializeUninstall(): Boolean;
begin
  StopMund();
  Result := True;
end;
