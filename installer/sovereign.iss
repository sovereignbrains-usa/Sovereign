; Sovereign's installer (Inno Setup 6), built by .github/workflows/release.yml:
;
;   ISCC /DAppVersion=0.2.0 /DSourceDir=<staged files> /DOutputDir=<out> installer\sovereign.iss
;
; UTF-8 with a BOM: Inno Setup reads the Russian strings right only then.
;
; Installs into Program Files, registers the service (sovereign-core.exe
; --install: auto start, restart on failure, the ETW recorder) and starts it,
; puts the tray in the Start menu and starts it for the user. The same file
; updates an installed Sovereign - the tray's updater runs it with /SILENT
; (UAC), or the service does, /VERYSILENT /SESSION=<id> (no UAC: SelfUpdate,
; once the tray finds the computer quiet): the tray and the service are
; stopped first (they hold the files), started again after. Uninstalling stops and removes both; the user's settings in
; %LOCALAPPDATA%\Sovereign and the logs in %ProgramData%\Sovereign stay.

#ifndef AppVersion
  #error Pass /DAppVersion=MAJOR.MINOR.PATCH
#endif
#ifndef SourceDir
  #error Pass /DSourceDir=<the staged files>
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif

[Setup]
; Never change AppId: it is how an update finds the installed Sovereign.
AppId={{6A4E1C3B-5D2F-4B8E-9C7A-1F0E3D2B4A61}
AppName=Sovereign
AppVersion={#AppVersion}
AppVerName=Sovereign {#AppVersion}
AppPublisher=sovereignbrains
AppPublisherURL=https://github.com/sovereignbrains-usa/Sovereign
AppSupportURL=https://github.com/sovereignbrains-usa/Sovereign/issues
AppUpdatesURL=https://github.com/sovereignbrains-usa/Sovereign/releases
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\Sovereign
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir={#OutputDir}
OutputBaseFilename=Sovereign-Setup-{#AppVersion}
SetupIconFile=..\assets\sovereign.ico
UninstallDisplayIcon={app}\sovereign-tray.exe
UninstallDisplayName=Sovereign
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
RestartApplications=no

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{autoprograms}\Sovereign"; Filename: "{app}\sovereign-tray.exe"
Name: "{autodesktop}\Sovereign"; Filename: "{app}\sovereign-tray.exe"; Tasks: desktopicon

[Run]
; The service runs from here as SYSTEM and loads its DLLs from here: whoever
; can write into this folder runs code as SYSTEM. Program Files already keeps
; users out; a folder picked elsewhere (C:\Sovereign inherits "users may
; write") would not, so the folder gets its own list - SYSTEM and
; administrators full, users read and run (the tray runs from here as them) -
; before the service is registered. Not on the root of a drive.
Filename: "{sys}\icacls.exe"; Parameters: """{app}"" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX"; Flags: runhidden waituntilterminated; StatusMsg: "Права на папку программы…"; Check: CanLockAppDir
Filename: "{app}\sovereign-core.exe"; Parameters: "--install"; Flags: runhidden waituntilterminated; StatusMsg: "Регистрация службы…"
Filename: "{sys}\sc.exe"; Parameters: "start SovereignCore"; Flags: runhidden waituntilterminated; StatusMsg: "Запуск службы…"
; Runs in silent mode too (no skipifsilent): an update brings the tray back.
; Through explorer.exe, so the tray runs at the shell's level, not elevated -
; the updater starts this setup elevated directly, and runasoriginaluser has
; no original user to fall back to then.
Filename: "{win}\explorer.exe"; Parameters: """{app}\sovereign-tray.exe"""; Description: "Запустить Sovereign"; Flags: postinstall nowait; Check: not FromService
; Run by the service (SelfUpdate, /SESSION=<id>): this setup is SYSTEM's,
; explorer.exe would start the tray in no one's session - the core puts it
; back in the user's, as the user.
Filename: "{app}\sovereign-core.exe"; Parameters: "--launch-tray {param:SESSION}"; Flags: runhidden nowait; Check: FromService

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM sovereign-tray.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "StopTray"
Filename: "{app}\sovereign-core.exe"; Parameters: "--uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"
Filename: "{sys}\reg.exe"; Parameters: "delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Sovereign /f"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAutostart"

[InstallDelete]
; 0.6.66 shipped XTLS's RealiTLScanner beside the tray; the tray scans by itself since 0.6.67.
Type: files; Name: "{app}\realitlscanner.exe"
Type: files; Name: "{app}\LICENSE-RealiTLScanner.txt"

[UninstallDelete]
; Whatever else turned up in the program's folder.
Type: filesandordirs; Name: "{app}"

[Code]
// Not a drive's root (C:\): taking the inherited rights off a root is not
// something a program's installer does.
function CanLockAppDir(): Boolean;
begin
  Result := Length(RemoveBackslash(ExpandConstant('{app}'))) > 3;
end;

// The service runs this setup for an update while nobody is at the computer
// (src/service/self_update_win.cpp), with the session to bring the tray back to.
function FromService(): Boolean;
var
  Session: String;
  I: Integer;
begin
  Session := ExpandConstant('{param:SESSION|}');
  Result := Session <> '';
  for I := 1 to Length(Session) do
    if (Session[I] < '0') or (Session[I] > '9') then
      Result := False;
end;

// Before any file is replaced: the tray (in the user's session) and the
// service hold sovereign-*.exe and the DLLs. The tray first gets a normal
// close (its window quits and takes the icon away), then a forced one.
procedure StopRunning();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM sovereign-tray.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM sovereign-tray.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  // net stop waits until the service has stopped (or says it isn't running).
  Exec(ExpandConstant('{sys}\net.exe'), 'stop SovereignCore', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunning();
  Result := '';
end;

// Nothing left behind, as Revo Uninstaller's leftover scan would find it
// (16.10.2026): the logs, the box's cache, the lists, the updates downloaded,
// Task Manager's autostart mark - always; the subscriptions and configs (the
// servers' keys) when the user says so, yes by default - "no" keeps them for
// a reinstall. Silent: all of it. An update never runs the uninstaller.
var
  KeepSettings: Boolean;

// Every user's autostart, not only this one's (11.11.2026, review): HKCU here
// is one user's - the other users of the computer kept a Run value pointing
// at the deleted sovereign-tray.exe. Only the users whose registry is loaded
// (signed in, or a service running as them): the others' NTUSER.DAT stays
// as it is - loading the files of profiles nobody uses isn't the
// uninstaller's business. A Run value of the same name that isn't ours stays.
procedure DeleteAutostarts();
var
  Users: TArrayOfString;
  I: Integer;
  Run, Command: String;
begin
  if not RegGetSubkeyNames(HKEY_USERS, '', Users) then
    Exit;
  for I := 0 to GetArrayLength(Users) - 1 do
    if Pos('_classes', Lowercase(Users[I])) = 0 then
    begin
      Run := Users[I] + '\Software\Microsoft\Windows\CurrentVersion\Run';
      if not RegQueryStringValue(HKEY_USERS, Run, 'Sovereign', Command) then
        Command := 'sovereign-tray.exe';  // none: Task Manager's mark alone, left over
      if Pos('sovereign-tray.exe', Lowercase(Command)) > 0 then
      begin
        RegDeleteValue(HKEY_USERS, Run, 'Sovereign');
        RegDeleteValue(HKEY_USERS, Users[I] + '\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run', 'Sovereign');
      end;
    end;
end;

procedure DeleteLeftovers();
begin
  // After --uninstall: the ETW session is stopped, its .etl files free.
  DelTree(ExpandConstant('{commonappdata}\Sovereign'), True, True, True);
  DelTree(AddBackslash(GetTempDir()) + 'Sovereign-Update', True, True, True);
  RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run', 'Sovereign');
  DeleteAutostarts();
  if not KeepSettings then
    DelTree(ExpandConstant('{localappdata}\Sovereign'), True, True, True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  // Asked before anything goes, not after: the answer is all that's waited for.
  if CurUninstallStep = usUninstall then
  begin
    // Silent: no question - and no MsgBox evaluated for it.
    if UninstallSilent then
      KeepSettings := False
    else
      KeepSettings := (MsgBox('Удалить также подписки, конфигурации и настройки Sovereign?' + #13#10#13#10 +
                      'Нет — оставить их на случай переустановки.', mbConfirmation, MB_YESNO) = IDNO);
    // The "Свой сервер" ssh key is in Windows' key storage (the TPM), not a file in the settings:
    // taken out by the tray while it's still here. Kept with the settings - the servers know it.
    if not KeepSettings then
      Exec(ExpandConstant('{app}\sovereign-tray.exe'), '--forget-ssh-key', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
  if CurUninstallStep = usPostUninstall then
    DeleteLeftovers();
end;
