; Inno Setup 6 script for the FastACME Collector Windows installer.
; build.ps1 passes the version, the published win-x64 directory and the output location.

#define AppName "FastACME Collector"
#define ServiceName "FastACMECollector"
#define UpdateServiceName "FastACMECollectorUpdate"
#define ServiceAccountSid "S-1-5-80-656665903-180194403-3653058898-1163553725-1066151320"
#define FirewallRule "FastACME Collector reports"
#define ServiceFailedExitCode "10"
#define Repository "https://github.com/michaelf-coding/FastACME-Collector"

#ifndef AppVersion
  #error Define AppVersion, for example /DAppVersion=1.3.0
#endif
#ifndef FileVersion
  #error Define FileVersion, for example /DFileVersion=1.3.0.0
#endif
#ifndef SourceDir
  #error Define SourceDir as the published win-x64 directory
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif
#ifndef OutputName
  #define OutputName "FastACME-Collector.v" + AppVersion + ".win-x64-setup"
#endif

[Setup]
AppId={{B1C9A3D4-5E7F-4A26-9D30-6F2C8E41A7B5}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=FastACME
AppPublisherURL={#Repository}
AppSupportURL={#Repository}#documentation
AppUpdatesURL={#Repository}/releases
VersionInfoVersion={#FileVersion}
VersionInfoProductTextVersion={#AppVersion}
DefaultDirName={autopf}\FastACME-Collector
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.14393
WizardStyle=modern
SetupIconFile=collector.ico
UninstallDisplayIcon={app}\collector.ico
UninstallDisplayName={#AppName}
OutputDir={#OutputDir}
OutputBaseFilename={#OutputName}
Compression=lzma2/max
SolidCompression=yes
ChangesEnvironment=yes
CloseApplications=no
SetupLogging=yes

[Messages]
FinishedLabel=Setup has installed [name]. The collector runs as a Windows service and starts with Windows. Use the tray icon to open the dashboard and to create pairing keys for your hosts.
FinishedLabelNoIcons=Setup has installed [name]. The collector runs as a Windows service and starts with Windows. Use the tray icon to open the dashboard and to create pairing keys for your hosts.

[Tasks]
Name: "tray"; Description: "Show the tray icon when I sign in"
Name: "firewall"; Description: "Allow reports from FastACME hosts through Windows Firewall (UDP, domain and private networks)"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; Tells the program that it can be updated with this installer.
Source: "install-kind"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\FastACME.Collector.Tray.exe"; Parameters: "--open"; IconFilename: "{app}\collector.ico"
Name: "{group}\{#AppName} command prompt"; Filename: "{app}\FastACME.Collector.Tray.exe"; Parameters: "--prompt"; IconFilename: "{app}\collector.ico"

[Registry]
; Commands in a new elevated prompt use the service data directory without --data.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; ValueType: string; ValueName: "FASTACME_COLLECTOR_DATA"; ValueData: "{code:DataDirectory}"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#AppName}"; ValueData: """{app}\FastACME.Collector.Tray.exe"""; Tasks: tray; Flags: uninsdeletevalue

[Run]
Filename: "{app}\FastACME.Collector.Tray.exe"; Flags: nowait runasoriginaluser skipifsilent; Tasks: tray
Filename: "{app}\FastACME.Collector.Tray.exe"; Parameters: "--open"; Description: "Open the dashboard"; Flags: postinstall nowait runasoriginaluser skipifsilent

[UninstallDelete]
; Downloaded packages and a copy of the program.
Type: filesandordirs; Name: "{app}\updates"
Type: dirifempty; Name: "{app}"

[Code]
const
  ServiceName = '{#ServiceName}';
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\{#ServiceName}';
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';

var
  UninstallData: String;
  DeleteData: Boolean;
  ServiceFailed: Boolean;

// The data directory of an installed service is kept. A new installation uses the common application data folder.
function DataDirectory(Param: String): String;
var
  ImagePath: String;
  Start, Finish: Integer;
begin
  Result := ExpandConstant('{commonappdata}\FastACME-Collector');
  if RegQueryStringValue(HKLM, ServiceKey, 'ImagePath', ImagePath) then
  begin
    Start := Pos('--data "', ImagePath);
    if Start > 0 then
    begin
      Delete(ImagePath, 1, Start + 7);
      Finish := Pos('"', ImagePath);
      if Finish > 1 then
        Result := Copy(ImagePath, 1, Finish - 1);
    end;
  end;
end;

function ServiceExists: Boolean;
begin
  Result := RegKeyExists(HKLM, ServiceKey);
end;

// Runs a program without a window, writes its output to the setup log and returns its exit code.
function RunTool(const Filename, Parameters: String): Integer;
begin
  Log('Running ' + Filename + ' ' + Parameters);
  if not ExecAndLogOutput(Filename, Parameters, '', SW_HIDE, ewWaitUntilTerminated, Result, nil) then
    Result := -1;
  Log('Exit code ' + IntToStr(Result));
end;

function System32(const Name: String): String;
begin
  Result := ExpandConstant('{sys}\') + Name;
end;

procedure Require(ExitCode: Integer; const Step: String);
begin
  if ExitCode <> 0 then
  begin
    ServiceFailed := True;
    SuppressibleMsgBox('Setup could not ' + Step + '. The setup log in your temporary folder has the details.',
      mbError, MB_OK, IDOK);
  end;
end;

// Reports a service that could not be configured to unattended installations.
function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if ServiceFailed then
    Result := {#ServiceFailedExitCode};
end;

procedure CloseTray(const Directory: String);
var
  Tray: String;
begin
  Tray := AddBackslash(Directory) + 'FastACME.Collector.Tray.exe';
  if FileExists(Tray) then
    RunTool(Tray, '--exit');
  // Icons in other sessions do not receive the request.
  RunTool(System32('taskkill.exe'), '/f /im FastACME.Collector.Tray.exe');
end;

procedure StopService;
begin
  if ServiceExists then
    RunTool(System32('net.exe'), 'stop ' + ServiceName);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  CloseTray(WizardDirValue);
  StopService;
end;

procedure ConfigureFirewall(const Collector: String);
var
  Netsh: String;
begin
  Netsh := System32('netsh.exe');
  if not WizardIsTaskSelected('firewall') then
    RunTool(Netsh, 'advfirewall firewall delete rule name="{#FirewallRule}"')
  // An existing rule is kept, so that a remote address restriction survives an upgrade.
  else if RunTool(Netsh, 'advfirewall firewall show rule name="{#FirewallRule}"') <> 0 then
    Require(RunTool(Netsh, 'advfirewall firewall add rule name="{#FirewallRule}" dir=in action=allow ' +
      'protocol=UDP profile=domain,private program="' + Collector + '"'), 'add the firewall rule');
end;

// The update service installs signed releases as SYSTEM. It runs only on request. Besides administrators,
// the collector service may start it, which is the only right that the collector service has over it.
procedure ConfigureUpdateService(const Collector: String);
var
  Sc, Access: String;
begin
  Sc := System32('sc.exe');
  if not RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\{#UpdateServiceName}') then
    Require(RunTool(Sc, 'create {#UpdateServiceName} binPath= "\"' + Collector +
      '\" update --run --windows-service" start= demand obj= LocalSystem DisplayName= "{#AppName} Update"'),
      'register the update service');
  RunTool(Sc, 'description {#UpdateServiceName} "Installs an update of FastACME Collector when an administrator requests it."');
  Access := 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;LCRP;;;{#ServiceAccountSid})';
  Require(RunTool(Sc, 'sdset {#UpdateServiceName} ' + Access), 'configure the update service');
end;

procedure ConfigureService;
var
  Collector, Data, Sc: String;
begin
  Collector := ExpandConstant('{app}\FastACME.Collector.exe');
  Data := DataDirectory('');
  Sc := System32('sc.exe');

  // Access comes first, so that existing keys are found and kept. The command refuses data that
  // another account owns, because any user can create the directory before the installation.
  if RunTool(Collector, 'service-access --data "' + Data + '"') <> 0 then
  begin
    ServiceFailed := True;
    SuppressibleMsgBox('Setup could not prepare the data directory ' + Data + '. ' +
      'It may contain data of another account. The deployment guide describes how to move a manual ' +
      'installation to the service. The service was not started.', mbError, MB_OK, IDOK);
    Exit;
  end;
  if not FileExists(AddBackslash(Data) + 'state\identity.json') then
    Require(RunTool(Collector, 'init --data "' + Data + '"'), 'create the collector keys');

  // The command line of an existing service is kept, so that changed listener options survive an upgrade.
  if not ServiceExists then
    Require(RunTool(Sc, 'create ' + ServiceName + ' binPath= "\"' + Collector + '\" serve --data \"' + Data +
      '\" --windows-service" start= auto depend= Tcpip obj= "NT SERVICE\' + ServiceName +
      '" DisplayName= "{#AppName}"'), 'register the service');
  RunTool(Sc, 'description ' + ServiceName +
    ' "Receives certificate reports from FastACME hosts and serves the local dashboard."');
  RunTool(Sc, 'failure ' + ServiceName + ' reset= 3600 actions= restart/5000/restart/5000/restart/60000');
  RunTool(Sc, 'failureflag ' + ServiceName + ' 1');
  RunTool(Sc, 'privs ' + ServiceName + ' SeChangeNotifyPrivilege');

  ConfigureUpdateService(Collector);
  ConfigureFirewall(Collector);
  Require(RunTool(System32('net.exe'), 'start ' + ServiceName), 'start the service');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    if not WizardIsTaskSelected('tray') then
      RegDeleteValue(HKLM, RunKey, '{#AppName}');
    ConfigureService;
  end;
end;

function InitializeUninstall: Boolean;
begin
  Result := True;
  UninstallData := DataDirectory('');
  DeleteData := DirExists(UninstallData) and (SuppressibleMsgBox(
    'Also delete the collector data in ' + UninstallData + '?' + #13#10#13#10 +
    'This removes the reporting identity, the pairings and the dashboard certificate. ' +
    'Every host must be paired again after a later installation.',
    mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    CloseTray(ExpandConstant('{app}'));
    StopService;
    if ServiceExists then
      RunTool(System32('sc.exe'), 'delete ' + ServiceName);
    RunTool(System32('sc.exe'), 'delete {#UpdateServiceName}');
    RunTool(System32('netsh.exe'), 'advfirewall firewall delete rule name="{#FirewallRule}"');
  end;
  if (CurUninstallStep = usPostUninstall) and DeleteData then
    DelTree(UninstallData, True, True, True);
end;
