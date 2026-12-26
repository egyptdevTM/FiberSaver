; FiberSaver Inno Setup 7.1.1 installer script.
; Never name OutputBaseFilename literally "setup".
; Sign bin\FiberSaver.exe BEFORE invoking ISCC so Smart App Control trusts the extracted EXE.

#ifndef MyAppVersion
  #define MyAppVersion "0.15.8"
#endif

[Setup]
#ifdef SignUninstaller
  #ifndef SignedUninstallerDir
    #error "SignedUninstallerDir must be defined when SignUninstaller is set"
  #endif
  SignedUninstaller=yes
  SignedUninstallerDir={#SignedUninstallerDir}
#endif
AppId={{8D6B4E21-7C3F-4A9E-B2D1-6E8F0A1B2C3D}
AppName=FiberSaver
AppVersion={#MyAppVersion}
AppPublisher=FiberSaver Contributors
DefaultDirName={autopf}\FiberSaver
DefaultGroupName=FiberSaver
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=FiberSaver-{#MyAppVersion}-win-x64-installer
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
CloseApplications=yes
RestartApplications=yes
SetupIconFile=..\assets\fibersaver.ico
UninstallDisplayIcon={app}\FiberSaver.exe

[Files]
Source: "..\bin\FiberSaver.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
Name: "{commonappdata}\FiberSaver"; Permissions: admins-full system-full
Name: "{commonappdata}\FiberSaver\backups"; Permissions: admins-full system-full
Name: "{commonappdata}\FiberSaver\lists"; Permissions: admins-full system-full

[Icons]
Name: "{group}\FiberSaver"; Filename: "{app}\FiberSaver.exe"
Name: "{autodesktop}\FiberSaver"; Filename: "{app}\FiberSaver.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\FiberSaver.exe"; Parameters: "-install -data-dir ""{commonappdata}\FiberSaver"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start FiberSaver"; Flags: runhidden waituntilterminated
Filename: "{app}\FiberSaver.exe"; Parameters: "-show"; Description: "Launch FiberSaver"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\FiberSaver.exe"; Parameters: "-recover -data-dir ""{commonappdata}\FiberSaver"" -revert-policies"; Flags: runhidden waituntilterminated; RunOnceId: "RecoverPolicies"
Filename: "{app}\FiberSaver.exe"; Parameters: "-uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallService"

[Code]
const
  SC_MANAGER_CONNECT = $0001;
  SERVICE_STOP = $0020;
  SERVICE_QUERY_STATUS = $0004;
  SERVICE_CONTROL_STOP = $00000001;
  SERVICE_STOPPED = $00000001;

type
  TServiceStatus = record
    dwServiceType: Cardinal;
    dwCurrentState: Cardinal;
    dwControlsAccepted: Cardinal;
    dwWin32ExitCode: Cardinal;
    dwServiceSpecificExitCode: Cardinal;
    dwCheckPoint: Cardinal;
    dwWaitHint: Cardinal;
  end;

function OpenSCManagerW(lpMachineName, lpDatabaseName: string; dwDesiredAccess: Cardinal): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenServiceW(hSCManager: THandle; lpServiceName: string; dwDesiredAccess: Cardinal): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function ControlService(hService: THandle; dwControl: Cardinal; var lpServiceStatus: TServiceStatus): LongBool;
  external 'ControlService@advapi32.dll stdcall';
function QueryServiceStatus(hService: THandle; var lpServiceStatus: TServiceStatus): LongBool;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function CloseServiceHandle(hSCObject: THandle): LongBool;
  external 'CloseServiceHandle@advapi32.dll stdcall';

procedure StopServiceAndWait(const ServiceName: string; TimeoutMs: Integer);
var
  scm, svc: THandle;
  st: TServiceStatus;
  elapsed: Integer;
begin
  scm := OpenSCManagerW('', '', SC_MANAGER_CONNECT);
  if scm = 0 then Exit;
  try
    svc := OpenServiceW(scm, ServiceName, SERVICE_STOP or SERVICE_QUERY_STATUS);
    if svc = 0 then Exit;
    try
      ControlService(svc, SERVICE_CONTROL_STOP, st);
      elapsed := 0;
      while elapsed < TimeoutMs do
      begin
        if not QueryServiceStatus(svc, st) then Break;
        if st.dwCurrentState = SERVICE_STOPPED then Break;
        Sleep(250);
        elapsed := elapsed + 250;
      end;
    finally
      CloseServiceHandle(svc);
    end;
  finally
    CloseServiceHandle(scm);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
  begin
    StopServiceAndWait('FiberSaver', 15000);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    StopServiceAndWait('FiberSaver', 15000);
  end;
end;
