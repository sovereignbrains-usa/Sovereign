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
; once the tray finds the computer quiet): the new files are tried first, then
; the tray and the service are stopped (they hold the files) and started again
; after, whether the setup was done or failed. Uninstalling stops and removes
; both, with the logs in %ProgramData%\Sovereign and, unless the user says to
; keep them, the settings in %LOCALAPPDATA%\Sovereign.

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
; One at a time on the computer: the service's update and one run by hand would
; stop, replace and start the same files over each other.
SetupMutex=Global\SovereignSetup

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; The tray is the last: its version is what the updater goes by, and a setup cut
; short leaves the old one with the old number - which updates again - and never
; a new tray over an old core.
Source: "{#SourceDir}\*"; Excludes: "sovereign-tray.exe"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs
Source: "{#SourceDir}\sovereign-tray.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Sovereign"; Filename: "{app}\sovereign-tray.exe"
Name: "{autodesktop}\Sovereign"; Filename: "{app}\sovereign-tray.exe"; Tasks: desktopicon

[Run]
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
; The service's copy of the last update. Whatever else is in the folder isn't
; ours: a folder picked by hand went whole here, with all the user had in it.
Type: filesandordirs; Name: "{app}\Update"
Type: dirifempty; Name: "{app}"

[Code]
var
  // The tray and the service are stopped by this setup: done or failed, it
  // brings them back.
  StoppedRunning, TrayWasRunning, Installed: Boolean;

function RunHidden(FileName, Parameters: String): Integer;
var
  Code: Integer;
begin
  if not Exec(FileName, Parameters, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Log(FileName + ': ' + SysErrorMessage(Code));
  Log(Format('%s %s: %d', [FileName, Parameters, Code]));
  Result := Code;
end;

// A folder with something of the user's in it, or a drive's root. Not the usual
// one, nor one Sovereign is in already.
function HasOthersFiles(Folder: String): Boolean;
var
  Dir: String;
  Found: TFindRec;
begin
  Result := False;
  Dir := RemoveBackslash(Folder);
  if (Length(Dir) >= 2) and (CompareText(Dir, ExpandConstant('{autopf}\Sovereign')) <> 0) and
     not FileExists(Dir + '\sovereign-core.exe') and not FileExists(Dir + '\unins000.exe') then
  begin
    if Length(Dir) = 2 then
      Result := True
    else if FindFirst(Dir + '\*', Found) then
      try
        repeat
          if (Found.Name <> '.') and (Found.Name <> '..') then
            Result := True;
        until Result or not FindNext(Found);
      finally
        FindClose(Found);
      end;
  end;
end;

// Sovereign's folder is closed to the users' writing (LockAppDir), and the
// service loads its DLLs from there: neither goes with someone's own files.
function OwnFolder(Folder: String): String;
begin
  Result := Folder;
  while HasOthersFiles(Result) do
    Result := AddBackslash(Result) + 'Sovereign';
end;

procedure InitializeWizard();
begin
  // /DIR= with nobody to ask.
  if WizardSilent then
    WizardForm.DirEdit.Text := OwnFolder(WizardDirValue);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Own: String;
begin
  Result := True;
  if (CurPageID = wpSelectDir) and not WizardSilent then
  begin
    Own := OwnFolder(WizardDirValue);
    if Own <> WizardDirValue then
    begin
      WizardForm.DirEdit.Text := Own;
      MsgBox('В этой папке лежат другие файлы, а Sovereign нужна своя:' + #13#10 + Own, mbInformation, MB_OK);
      Result := False;
    end;
  end;
end;

// The service runs from here as SYSTEM and loads its DLLs from here: whoever
// can write into this folder runs code as SYSTEM. Program Files already keeps
// users out; a folder picked elsewhere (C:\Sovereign inherits "users may
// write") would not, so the folder gets its own list - SYSTEM and
// administrators full, users read and run (the tray runs from here as them).
// Before the first file is there, not after the last: what is made in it then
// has the list from the start. And whoever made the folder beforehand is
// neither its owner - an owner may change the list - nor in it by name: /grant
// replaces only the ones it names. Not a drive's root, where an old version
// may be: its rights are not something a program's installer takes away.
procedure LockAppDir();
var
  Dir, Icacls: String;
begin
  Dir := RemoveBackslash(ExpandConstant('{app}'));
  if Length(Dir) <= 3 then
    Exit;
  Icacls := ExpandConstant('{sys}\icacls.exe');
  ForceDirectories(Dir);
  RunHidden(Icacls, '"' + Dir + '" /setowner *S-1-5-32-544');
  if FileExists(Dir + '\sovereign-core.exe') then
    // An update: Everyone, Authenticated Users, INTERACTIVE, CREATOR OWNER, if an
    // older version left them there.
    RunHidden(Icacls, '"' + Dir + '" /remove:g *S-1-1-0 *S-1-5-11 *S-1-5-4 *S-1-3-0')
  else
    RunHidden(Icacls, '"' + Dir + '" /reset');
  RunHidden(Icacls, '"' + Dir + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX');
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

// The new program, tried while the old one still runs. Windows Defender asks its
// cloud about an exe it hasn't seen when it's first run, and waits for the answer
// about ten seconds: after the stop there is no VPN - with the kill switch on, no
// internet at all - and it waited all of them out, on each file (28.12.2026). It
// remembers what it was told, so it's asked now. Whatever goes wrong here - no
// room on the disk, a core that doesn't load on this computer - goes wrong with
// nothing touched: the installed version stays, running.
function TryNewFiles(): String;
var
  Code: Integer;
begin
  Result := '';
  try
    // In the order they are packed in: one pass over the archive.
    ExtractTemporaryFile('sovereign-core.exe');
    ExtractTemporaryFile('sovereign-gocore.dll');
    ExtractTemporaryFile('sovereign-tray.exe');
  except
    Result := GetExceptionMessage;
  end;
  if Result = '' then
  begin
    Code := RunHidden(ExpandConstant('{tmp}\sovereign-core.exe'), '--check');
    if (Code <> 0) and FileExists(ExpandConstant('{app}\sovereign-core.exe')) then
      Result := Format('Новая версия Sovereign на этом компьютере не запускается (код %d). Прежняя осталась как была.', [Code])
    else
      RunHidden(ExpandConstant('{tmp}\sovereign-tray.exe'), '--check');
  end;
end;

// Before any file is replaced: the tray (in the user's session) and the
// service hold sovereign-*.exe and the DLLs. The tray first gets a normal
// close (its window quits and takes the icon away), then a forced one.
procedure StopRunning();
var
  Taskkill: String;
begin
  StoppedRunning := True;
  Taskkill := ExpandConstant('{sys}\taskkill.exe');
  TrayWasRunning := RunHidden(Taskkill, '/IM sovereign-tray.exe') = 0;
  Sleep(1500);
  RunHidden(Taskkill, '/IM sovereign-tray.exe /F');
  // net stop waits until the service has stopped (or says it isn't running).
  RunHidden(ExpandConstant('{sys}\net.exe'), 'stop SovereignCore');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := TryNewFiles();
  if Result = '' then
    StopRunning();
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    LockAppDir();
  // After the [Run] entries: they have started the service.
  if CurStep = ssPostInstall then
    Installed := True;
end;

// A setup that stopped them and didn't finish - a file held by another program,
// a full disk, "Cancel" - left the computer without its VPN till the next
// sign-in: the service comes back, and the tray, whichever version is there.
procedure DeinitializeSetup();
var
  App: String;
  Code: Integer;
begin
  if StoppedRunning and not Installed then
  begin
    App := RemoveBackslash(ExpandConstant('{app}'));
    RemoveDir(App);  // an empty one only: the first install's
    RunHidden(ExpandConstant('{sys}\sc.exe'), 'start SovereignCore');
    // explorer.exe opens the Documents for a file that isn't there.
    if FileExists(App + '\sovereign-tray.exe') then
    begin
      if FromService then
        RunHidden(App + '\sovereign-core.exe', '--launch-tray ' + ExpandConstant('{param:SESSION}'))
      else if TrayWasRunning or WizardSilent then
        Exec(ExpandConstant('{win}\explorer.exe'), '"' + App + '\sovereign-tray.exe"', '', SW_SHOWNORMAL, ewNoWait, Code);
    end;
  end;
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
