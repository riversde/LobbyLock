; =============================================================================
;  LobbyLock - Inno Setup 7 script (English + Spanish)
;
;  Built by .github/workflows/installer.yml (driven by tools/installer-release.sh):
;    ISCC /DMyAppVersion=x.y.z /DExePath=<released LobbyLock.exe> /DOutputDir=<dir> installer\LobbyLock.iss
;  The installer carries the RELEASED LobbyLock.exe byte for byte (the workflow checks its sha256 against
;  BUILD-MANIFEST before compiling and again after a real install); nothing is rebuilt here.
;
;  What it does
;  - Installs LobbyLock.exe to Program Files\LobbyLock ONLY (admin-only folder: the app runs elevated and the
;    elevated uninstaller runs it again). Any other destination (/DIR=, a remembered folder) is refused.
;  - Refuses to run while any LobbyLock.exe runs, in ANY Windows session (AppMutex for this session + a process
;    check across sessions, fail closed). Setup never closes or kills LobbyLock: its own exit behaviour must run.
;  - Refuses a downgrade over a newer installed version, and refuses when the installed version cannot be read
;    (an older build may not recognise newer rule sets).
;  - Uninstall first runs "LobbyLock.exe --cleanup --quiet" (removes or turns off every LobbyLock firewall rule)
;    and checks again that no LobbyLock started meanwhile. If anything fails, the uninstall stops and LobbyLock's
;    files stay installed (the cleanup may already have changed some rules).
;  - Settings and logs (%LOCALAPPDATA%\LobbyLock of the account the uninstaller runs as) are kept unless the user
;    chooses to delete them.
;  Residual (needs an app change, see docs/issues/014): the released app holds no machine-wide lock, so a LobbyLock
;  started in the seconds between the last process check and the end of the uninstall is not prevented.
; =============================================================================

#ifndef MyAppVersion
  #error Define MyAppVersion (x.y.z), e.g. ISCC /DMyAppVersion=0.2.8
#endif
#ifndef ExePath
  #error Define ExePath: the released LobbyLock.exe to package
#endif
#ifndef OutputDir
  #define OutputDir "..\dist\installer"
#endif

#define MyAppName    "LobbyLock"
#define MyAppExeName "LobbyLock.exe"
; Never change the AppId: it identifies LobbyLock for upgrades and uninstall.
#define MyAppIdGuid  "F5FD34A0-95B7-4A12-B3E6-48FE81DBD9F9"

[Setup]
AppId={{{#MyAppIdGuid}}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppName}
AppCopyright=Copyright (c) 2026 {#MyAppName}
VersionInfoVersion={#MyAppVersion}
VersionInfoCompany={#MyAppName}
VersionInfoDescription={#MyAppName} Setup
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}

; Fixed, protected destination (review I-03): no directory page; /DIR= and remembered folders are refused in [Code].
DefaultDirName={autopf}\{#MyAppName}
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
UsePreviousTasks=yes

PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0

; LobbyLock holds this mutex while it runs (Program.cs: Local\LobbyLock.main / .demo) - this session only; other
; sessions are covered by the process check in [Code]. Restart Manager is off: Setup must never close LobbyLock.
AppMutex=Local\LobbyLock.main,Local\LobbyLock.demo
CloseApplications=no
RestartApplications=no

OutputDir={#OutputDir}
OutputBaseFilename=LobbyLock-v{#MyAppVersion}-setup
SetupIconFile=..\src\LobbyLock\Assets\app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
WizardStyle=modern
Compression=lzma2/ultra64
SolidCompression=yes
ShowLanguageDialog=auto
; The only user-area path used is the optional settings/logs deletion at uninstall (see [Code]).
UsedUserAreasWarning=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[CustomMessages]
english.DesktopIcon=Create a desktop shortcut
spanish.DesktopIcon=Crear un acceso directo en el escritorio
english.Shortcuts=Shortcuts:
spanish.Shortcuts=Accesos directos:
english.LaunchApp=Open LobbyLock now
spanish.LaunchApp=Abrir LobbyLock ahora
english.ShortcutComment=Keeps Call of Duty on low-ping servers
spanish.ShortcutComment=Mantiene Call of Duty en servidores con ping bajo
english.NewerInstalled=A newer LobbyLock (%1) is already installed. This setup is version %2.%n%nTo go back to an older version, first uninstall LobbyLock (Settings > Apps): the uninstaller removes its firewall rules. Then run this setup again.
spanish.NewerInstalled=Ya hay una versión más nueva de LobbyLock instalada (%1). Este instalador es la versión %2.%n%nPara volver a una versión anterior, primero desinstala LobbyLock (Configuración > Aplicaciones): el desinstalador quita sus reglas del firewall. Luego vuelve a correr este instalador.
english.BadInstalledVersion=An installed LobbyLock was found, but its version could not be read ("%1"), so this setup cannot tell whether it would install an older version over a newer one.%n%nUninstall LobbyLock first (Settings > Apps), then run this setup again.
spanish.BadInstalledVersion=Se encontró un LobbyLock instalado, pero no se pudo leer su versión ("%1"), así que este instalador no puede saber si instalaría una versión más vieja encima de una más nueva.%n%nPrimero desinstala LobbyLock (Configuración > Aplicaciones) y luego vuelve a correr este instalador.
english.WrongFolder=LobbyLock can only be installed to %1 (a folder only administrators can change, because LobbyLock runs as administrator).
spanish.WrongFolder=LobbyLock solo se puede instalar en %1 (una carpeta que solo los administradores pueden cambiar, porque LobbyLock corre como administrador).
english.UninstallWrongFolder=This LobbyLock is installed in %1, not in %2. The uninstaller will not run a program from that folder as administrator, so it stopped without changing anything.%n%nDon't delete that folder or run programs from it as administrator. Ask whoever shared LobbyLock with you for help.
spanish.UninstallWrongFolder=Este LobbyLock está instalado en %1, no en %2. El desinstalador no corre como administrador un programa de esa carpeta, así que se detuvo sin cambiar nada.%n%nNo borres esa carpeta ni corras programas de ella como administrador. Pide ayuda a la persona que te compartió LobbyLock.
english.AppRunning=LobbyLock is running (possibly in another Windows account on this PC). Exit it there from its tray icon, then try again.
spanish.AppRunning=LobbyLock está abierto (quizás en otra cuenta de Windows de esta PC). Sal desde su icono de la bandeja allí y vuelve a intentar.
english.ProcessCheckFailed=Could not check whether LobbyLock is running (%1), so nothing was changed. Try again; if it keeps happening, restart the PC first.
spanish.ProcessCheckFailed=No se pudo comprobar si LobbyLock está abierto (%1), así que no se cambió nada. Vuelve a intentar; si sigue pasando, reinicia la PC primero.
english.ProcessCheckFailedAfter=LobbyLock removed or turned off its firewall rules, but then could not check whether another LobbyLock was started meanwhile (%1).%n%nThe uninstall was stopped and LobbyLock's files stay installed. Restart the PC, then uninstall again.
spanish.ProcessCheckFailedAfter=LobbyLock quitó o apagó sus reglas del firewall, pero luego no pudo comprobar si se abrió otro LobbyLock mientras tanto (%1).%n%nLa desinstalación se detuvo y los archivos de LobbyLock siguen instalados. Reinicia la PC y vuelve a desinstalar.
english.StartedDuringCleanup=LobbyLock was started while its firewall rules were being removed, so it may have turned some of them back on.%n%nThe uninstall was stopped and LobbyLock's files stay installed. Exit LobbyLock from its tray icon, then uninstall again.
spanish.StartedDuringCleanup=LobbyLock se abrió mientras se quitaban sus reglas del firewall, así que pudo volver a activar algunas.%n%nLa desinstalación se detuvo y los archivos de LobbyLock siguen instalados. Sal de LobbyLock desde el icono de la bandeja y vuelve a desinstalar.
english.CleanupPartial=LobbyLock removed its firewall rules, except that some could only be turned off, or could not be confirmed as LobbyLock's and were left unchanged.%n%nYou can see them in Windows Defender Firewall (Inbound and Outbound Rules, group "LobbyLock"). If Call of Duty has trouble finding matches after this, tell whoever shared LobbyLock with you.
spanish.CleanupPartial=LobbyLock quitó sus reglas del firewall, salvo algunas que solo se pudieron apagar o que no se pudieron confirmar como suyas y no se tocaron.%n%nPuedes verlas en el Firewall de Windows Defender (Reglas de entrada y de salida, grupo "LobbyLock"). Si después Call of Duty tiene problemas para encontrar partidas, avisa a la persona que te compartió LobbyLock.
english.CleanupFailed=LobbyLock could not turn off all of its firewall rules, so Call of Duty could still be blocked from some servers.%n%nThe uninstall was stopped and LobbyLock's files stay installed (some rules may already have been changed). Open LobbyLock, turn the filter OFF, exit it from the tray icon, then uninstall again.
spanish.CleanupFailed=LobbyLock no pudo apagar todas sus reglas del firewall, así que Call of Duty todavía podría tener bloqueados algunos servidores.%n%nLa desinstalación se detuvo y los archivos de LobbyLock siguen instalados (puede que algunas reglas ya hayan cambiado). Abre LobbyLock, pon el filtro en APAGADO, sal desde el icono de la bandeja y vuelve a desinstalar.
english.CleanupNoExe=LobbyLock.exe is missing from %1, so its firewall rules cannot be removed.%n%nRecommended: choose No, run the LobbyLock setup again to repair it, then uninstall.%n%nUninstall anyway? Any LobbyLock rules would stay in Windows Defender Firewall (group "LobbyLock").
spanish.CleanupNoExe=Falta LobbyLock.exe en %1, así que no se pueden quitar sus reglas del firewall.%n%nRecomendado: elige No, vuelve a correr el instalador de LobbyLock para repararlo y luego desinstala.%n%n¿Desinstalar de todas formas? Las reglas de LobbyLock que haya quedarían en el Firewall de Windows Defender (grupo "LobbyLock").
english.DeleteData=Also delete the LobbyLock settings, match history and logs of this Windows account?%n%n%1%n%nChoose No to keep them for a future reinstall (the standalone LobbyLock.exe uses the same folder).
spanish.DeleteData=¿Borrar también la configuración, el historial de partidas y los registros de LobbyLock de esta cuenta de Windows?%n%n%1%n%nElige No para conservarlos si lo vuelves a instalar (el LobbyLock.exe suelto usa la misma carpeta).

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopIcon}"; GroupDescription: "{cm:Shortcuts}"; Flags: unchecked

[Files]
Source: "{#ExePath}"; DestDir: "{app}"; DestName: "{#MyAppExeName}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "{cm:ShortcutComment}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "{cm:ShortcutComment}"; Tasks: desktopicon

[Run]
; LobbyLock requires admin. postinstall entries default to the non-elevated original user (CreateProcess
; error 740 for a requireAdministrator exe); runascurrentuser reuses Setup's elevated token: no second UAC prompt.
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchApp}"; Flags: nowait postinstall skipifsilent runascurrentuser

[Code]
const
  // Inno's own uninstall key for this AppId: {GUID}_is1 (64-bit registry view in 64-bit install mode).
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{{#MyAppIdGuid}}_is1';

function ProtectedDir: String;
begin
  Result := ExpandConstant('{autopf}\{#MyAppName}');
end;

function SamePath(A, B: String): Boolean;
begin
  Result := CompareText(RemoveBackslashUnlessRoot(A), RemoveBackslashUnlessRoot(B)) = 0;
end;

// Number of LobbyLock.exe processes in ALL sessions (review I-02). False = the check itself failed (fail closed).
// Runs elevated, so WMI lists other users' processes too. A copy renamed to something else is not seen.
// ExcludeParent <> 0: ignore LobbyLock.exe processes started by that process id (our own --cleanup child, which can
// linger in the process list for a moment after it exited). Everything else counts.
function GetCurrentProcessId: Cardinal;
  external 'GetCurrentProcessId@kernel32.dll stdcall';

function CountLobbyLock(ExcludeParent: Cardinal; var Count: Integer; var Err: String): Boolean;
var
  Locator, Service, Items: Variant;
  Query: String;
begin
  Result := False;
  Count := -1;
  Err := '';
  Query := 'SELECT ProcessId FROM Win32_Process WHERE Name = ''LobbyLock.exe''';
  if ExcludeParent <> 0 then
    Query := Query + ' AND ParentProcessId <> ' + IntToStr(ExcludeParent);
  try
    Locator := CreateOleObject('WbemScripting.SWbemLocator');
    Service := Locator.ConnectServer('.', 'root\CIMV2');
    Items := Service.ExecQuery(Query);
    Count := Items.Count;
    Result := True;
  except
    Err := GetExceptionMessage;
  end;
  Log(Format('LobbyLock process check (exclude parent %d): ok=%d count=%d %s', [ExcludeParent, Ord(Result), Count, Err]));
end;

// '' = no LobbyLock running anywhere (before any change); otherwise the message to show.
function RunningProblem: String;
var
  Count: Integer;
  Err: String;
begin
  if not CountLobbyLock(0, Count, Err) then
    Result := FmtMessage(CustomMessage('ProcessCheckFailed'), [Err])
  else if Count > 0 then
    Result := CustomMessage('AppRunning')
  else
    Result := '';
end;

// After the cleanup: the FIRST sighting of any other LobbyLock stops the uninstall (review round 2: it may have
// turned rules back on and exited again, so a later "gone" proves nothing). A failed check stops it too.
function RunningAfterCleanup: String;
var
  Count: Integer;
  Err: String;
begin
  if not CountLobbyLock(GetCurrentProcessId, Count, Err) then
    Result := FmtMessage(CustomMessage('ProcessCheckFailedAfter'), [Err])
  else if Count > 0 then
    Result := CustomMessage('StartedDuringCleanup')
  else
    Result := '';
end;

// ---------------------------------------------------------------- install
function InitializeSetup: Boolean;
var
  Installed: String;
  InstalledV, ThisV: Int64;
begin
  Result := True;
  if not StrToVersion('{#MyAppVersion}', ThisV) then
  begin
    Log('Invalid setup version {#MyAppVersion}');
    Result := False;
    Exit;
  end;
  // Review I-04: an existing install whose version cannot be read is refused, not treated as "no install".
  if RegKeyExists(HKLM64, UninstallKey) then
  begin
    if not RegQueryStringValue(HKLM64, UninstallKey, 'DisplayVersion', Installed) then
      Installed := '';
    Log('Installed LobbyLock version: "' + Installed + '"');
    // Empty is checked on its own: on Inno 7.1.1 StrToVersion('') does not fail (seen in the Windows test).
    if (Trim(Installed) = '') or (not StrToVersion(Installed, InstalledV)) then
    begin
      SuppressibleMsgBox(FmtMessage(CustomMessage('BadInstalledVersion'), [Installed]), mbError, MB_OK, IDOK);
      Result := False;
    end
    else if ComparePackedVersion(InstalledV, ThisV) > 0 then
    begin
      Log('Refusing downgrade from ' + Installed + ' to {#MyAppVersion}');
      SuppressibleMsgBox(FmtMessage(CustomMessage('NewerInstalled'), [Installed, '{#MyAppVersion}']), mbError, MB_OK, IDOK);
      Result := False;
    end;
  end;
end;

// Right before files are copied: protected destination only (also /DIR=), and no LobbyLock in any session.
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  if not SamePath(WizardDirValue, ProtectedDir) then
  begin
    Log('Refusing destination ' + WizardDirValue);
    Result := FmtMessage(CustomMessage('WrongFolder'), [ProtectedDir]);
    Exit;
  end;
  Result := RunningProblem;
end;

// ---------------------------------------------------------------- uninstall: firewall cleanup first
procedure StopUninstall(Msg: String);
begin
  Log('Uninstall stopped: ' + Msg);
  if not UninstallSilent then
    MsgBox(Msg, mbError, MB_OK);
  Abort;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Exe, DataDir, Problem: String;
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    // After the AppMutex check and before any file is removed. Abort here stops the uninstall.
    if not SamePath(ExpandConstant('{app}'), ProtectedDir) then
      StopUninstall(FmtMessage(CustomMessage('UninstallWrongFolder'), [ExpandConstant('{app}'), ProtectedDir]));
    Problem := RunningProblem;
    if Problem <> '' then
      StopUninstall(Problem);
    Exe := ExpandConstant('{app}\{#MyAppExeName}');
    if not FileExists(Exe) then
    begin
      // Review I-01: silent uninstall never continues without the cleanup; interactive asks, default No.
      Log('Firewall cleanup: ' + Exe + ' is missing');
      if UninstallSilent then
        Abort;
      if MsgBox(FmtMessage(CustomMessage('CleanupNoExe'), [ExpandConstant('{app}')]),
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then
        Abort;
      Log('Missing exe: user chose to uninstall without cleanup');
      Exit;
    end;
    if not Exec(Exe, '--cleanup --quiet', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    begin
      Log('Firewall cleanup could not be started: ' + SysErrorMessage(ResultCode));
      StopUninstall(CustomMessage('CleanupFailed'));
    end;
    Log('Firewall cleanup exit code: ' + IntToStr(ResultCode));
    if (ResultCode <> 0) and (ResultCode <> 2) then
      StopUninstall(CustomMessage('CleanupFailed'));   // 1 or unexpected: some rule may still be blocking
    // Review round 2 N-03: the information dialog comes first, so the process check below runs after the user
    // closed it and the unchecked window stays a few seconds, not as long as a dialog is open.
    if (ResultCode = 2) and (not UninstallSilent) then
      MsgBox(CustomMessage('CleanupPartial'), mbInformation, MB_OK);
    // A LobbyLock started during the cleanup may have turned rules back on (review I-02): first sighting stops.
    Problem := RunningAfterCleanup;
    if Problem <> '' then
      StopUninstall(Problem);
  end
  else if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
  begin
    // The account the uninstaller runs as: normally the signed-in user; with another administrator's
    // credentials (over-the-shoulder UAC) it is that administrator's folder. The dialog shows the path.
    DataDir := ExpandConstant('{localappdata}\{#MyAppName}');
    if DirExists(DataDir) and
       (MsgBox(FmtMessage(CustomMessage('DeleteData'), [DataDir]), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES) then
    begin
      Log('Deleting ' + DataDir);
      if not DelTree(DataDir, True, True, True) then
        Log('Could not delete everything in ' + DataDir);
    end;
  end;
end;
