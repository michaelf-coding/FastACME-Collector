; Inno Setup 6 script for the FastACME Collector Windows installer.
; build.ps1 passes the version, the published win-x64 directory and the output location.

#define AppName "FastACME Collector"
#define ServiceName "FastACMECollector"
#define UpdateServiceName "FastACMECollectorUpdate"
#define ServiceAccountSid "S-1-5-80-656665903-180194403-3653058898-1163553725-1066151320"
#define FirewallRule "FastACME Collector reports"
; Owner Administrators, full control for SYSTEM and Administrators, read access for Users, nothing inherited.
#define ProgramFolderAccess "O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
#define ServiceFailedExitCode "10"
#define SetupNeededExitCode "3"
#define FolderRefusedExitCode "4"
#define AppGuid "{B1C9A3D4-5E7F-4A26-9D30-6F2C8E41A7B5}"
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
AppId={{#AppGuid}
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
#ifdef SignedUninstallerDir
SignedUninstaller=yes
SignedUninstallerDir={#SignedUninstallerDir}
#endif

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
Filename: "{app}\FastACME.Collector.Tray.exe"; Flags: nowait runasoriginaluser skipifsilent; Tasks: tray; Check: InstallSucceeded
Filename: "{app}\FastACME.Collector.Tray.exe"; Parameters: "--open"; Description: "Open the dashboard"; Flags: postinstall nowait runasoriginaluser skipifsilent; Check: DashboardReady

[UninstallDelete]
; Downloaded packages and a copy of the program.
Type: filesandordirs; Name: "{app}\updates"
Type: dirifempty; Name: "{app}"

[Code]
const
  ServiceName = '{#ServiceName}';
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\{#ServiceName}';
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
  TrayKey = 'Software\FastACME\Collector';
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{#AppGuid}_is1';

type
  // SECURITY_ATTRIBUTES in a 32-bit process
  TSecurityAttributes = record
    nLength: LongWord;
    lpSecurityDescriptor: LongWord;
    bInheritHandle: Integer;
  end;

var
  InstallData: String;
  UninstallData: String;
  DeleteData: Boolean;
  ServiceFailed: Boolean;
  InstalledVersion: String;
  DetectedPage: TOutputMsgWizardPage;

#include "installer-state.iss"

function ConvertSecurityDescriptor(Text: String; Revision: LongWord; var Descriptor: LongWord; Size: LongWord): Integer;
  external 'ConvertStringSecurityDescriptorToSecurityDescriptorW@advapi32.dll stdcall';
function CreateDirectory(Path: String; var Attributes: TSecurityAttributes): Integer;
  external 'CreateDirectoryW@kernel32.dll stdcall';

function InitializeSetup: Boolean;
begin
  Result := True;
  if not RegQueryStringValue(HKLM, UninstallKey, 'DisplayVersion', InstalledVersion) then
    InstalledVersion := '';
end;

// Compares this version with the installed one. Text that is not a version number counts as an update.
function CompareInstalled: Integer;
var
  Installed, Current: Int64;
begin
  if InstalledVersion = '{#AppVersion}' then
    Result := 0
  else if StrToVersion(InstalledVersion, Installed) and StrToVersion('{#AppVersion}', Current) then
    Result := ComparePackedVersion(Current, Installed)
  else
    Result := 1;
end;

function DetectedText: String;
begin
  Result := 'Detected {#AppName} v' + InstalledVersion;
  if CompareInstalled > 0 then
    Result := Result + ', updating to v{#AppVersion}'
  else if CompareInstalled = 0 then
    Result := Result + ', installing it again'
  else
    Result := Result + ', replacing it with v{#AppVersion}';
end;

procedure InitializeWizard;
begin
  DetectedPage := CreateOutputMsgPage(wpWelcome, 'Existing installation', DetectedText,
    'Your pairings, settings, certificates and accounts are kept.' + #13#10#13#10 +
    'The collector stops while its files are replaced and starts again afterwards. Hosts do not need any change.');
  CreateAccountBox;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = DetectedPage.ID) and (InstalledVersion = '');
end;

// The machine variable, service preparation and both setup actions must agree.
function DataDirectory(Param: String): String;
begin
  Result := InstallData;
end;

function ServiceExists: Boolean;
begin
  Result := RegKeyExists(HKLM, ServiceKey);
end;

function ServiceDirectory: String;
var
  ImagePath: String;
begin
  Result := '';
  if RegQueryStringValue(HKLM, ServiceKey, 'ImagePath', ImagePath) then
    Result := ServiceDataDirectory(ImagePath);
end;

function ResolveDataDirectory: String;
begin
  if ServiceExists then
    Result := ServiceDirectory
  else
    Result := ExpandConstant('{commonappdata}\FastACME-Collector');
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
  if not InstallSucceeded then
    Result := {#ServiceFailedExitCode};
end;

function Contains(const Parent, Folder: String): Boolean;
begin
  Result := Pos(Uppercase(AddBackslash(Parent)), Uppercase(AddBackslash(Folder))) = 1;
end;

// Creates a folder that administrators own and can change and that users can read. Windows applies the owner
// and the permissions when it creates the folder. An existing folder is an error.
function CreateProgramFolder(const Folder: String): Boolean;
var
  Attributes: TSecurityAttributes;
begin
  Result := False;
  Attributes.nLength := 12;
  Attributes.bInheritHandle := 0;
  if ConvertSecurityDescriptor('{#ProgramFolderAccess}', 1, Attributes.lpSecurityDescriptor, 0) = 0 then
  begin
    Log('Security descriptor: ' + SysErrorMessage(DLLGetLastError));
    Exit;
  end;
  Result := CreateDirectory(Folder, Attributes) <> 0;
  if not Result then
    Log('Create ' + Folder + ': ' + SysErrorMessage(DLLGetLastError));
  LocalFree(Attributes.lpSecurityDescriptor);
end;

// Windows protects Program Files. Anywhere else a new folder would inherit the access of its drive, so Setup
// creates it with its own permissions. An existing installation keeps its access, which the service-access
// command checks. Returns an error message or nothing.
function ProtectFolder(const Folder: String): String;
var
  Installed: String;
begin
  Result := '';
  if Contains(ExpandConstant('{commonpf64}'), Folder) or Contains(ExpandConstant('{commonpf32}'), Folder) then
    Exit;
  if RegQueryStringValue(HKLM, UninstallKey, 'Inno Setup: App Path', Installed) and
     (CompareText(AddBackslash(Installed), AddBackslash(Folder)) = 0) then
    Exit;
  if DirExists(Folder) and not RemoveDir(Folder) then
  begin
    Result := 'The folder ' + Folder + ' is not empty. Choose a new folder or one inside ' +
      ExpandConstant('{commonpf64}') + '.';
    Exit;
  end;
  if not ForceDirectories(ExtractFileDir(Folder)) or not CreateProgramFolder(Folder) then
    Result := 'Setup could not limit the folder ' + Folder + ' to administrators. Choose a folder inside ' +
      ExpandConstant('{commonpf64}') + '.';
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
  InstallData := ResolveDataDirectory;
  Result := 'Setup could not determine the data directory of the existing service. ' +
    'Set --data to one absolute local directory in its command line and quote paths containing spaces.';
  if InstallData = '' then
    Exit;
  Result := ProtectFolder(RemoveBackslashUnlessRoot(ExpandFileName(WizardDirValue)));
  if Result <> '' then
    Exit;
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
  AccessCode, CheckCode: Integer;
begin
  InstallResult := irFailed;
  Collector := ExpandConstant('{app}\FastACME.Collector.exe');
  Data := InstallData;
  Sc := System32('sc.exe');

  // Access comes first, so that existing keys are found and kept. The command refuses data that
  // another account owns, because any user can create the directory before the installation. It also
  // refuses a program folder that other accounts can change, because the update service runs from it.
  AccessCode := RunTool(Collector, 'service-access --data "' + Data + '"');
  if AccessCode = {#FolderRefusedExitCode} then
  begin
    ServiceFailed := True;
    SuppressibleMsgBox('Accounts other than administrators can change ' + ExpandConstant('{app}') +
      ' or a folder above it. The service was not started. The deployment guide describes how to protect ' +
      'the installation folder.', mbError, MB_OK, IDOK);
    Exit;
  end;
  if AccessCode <> 0 then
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
  if ServiceFailed then
    Exit;
  CheckCode := RunTool(Collector, 'setup --check --data "' + Data + '"');
  InstallResult := CheckResult(CheckCode);
  if not InstallSucceeded then
    Require(CheckCode, 'check the administrator account');
end;

function UpdatedText: String;
begin
  Result := '';
  if InstalledVersion <> '' then
  begin
    Result := 'Setup has updated {#AppName} from v' + InstalledVersion + ' to v{#AppVersion}. The collector is running again.';
    if CompareInstalled <= 0 then
      Result := 'Setup has installed {#AppName} v{#AppVersion} again and the collector is running.';
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if WizardSilent then
    Exit;
  if (CurPageID = wpInstalling) and (InstalledVersion <> '') then
    WizardForm.PageDescriptionLabel.Caption := DetectedText + '.';
  if CurPageID = wpFinished then
    ShowFinishedPage(UpdatedText);
end;

// Turns on the dashboard sign-in and opens the link that creates the first administrator. The link is
// a secret, so it is not written to the setup log.
procedure OpenSetupLink;
var
  Output: TExecOutput;
  ExitCode: Integer;
  Link: String;
begin
  Link := '';
  try
    if ExecAndCaptureOutput(ExpandConstant('{app}\FastACME.Collector.exe'), 'setup --data "' + InstallData + '"',
      '', SW_HIDE, ewWaitUntilTerminated, ExitCode, Output) and (ExitCode = 0) and (GetArrayLength(Output.StdOut) > 0) then
      Link := Trim(Output.StdOut[0]);
  except
    Log(GetExceptionMessage);
  end;
  if (Pos('https://', Link) <> 1) or not ShellExecAsOriginalUser('open', Link, '', '', SW_SHOWNORMAL, ewNoWait, ExitCode) then
    MsgBox('Setup could not open the page that creates the administrator account. ' +
      'Choose Set up sign-in in the menu of the tray icon.', mbError, MB_OK);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = wpFinished) and not WizardSilent and (InstallResult = irSetupNeeded) and CreateAccount.Checked then
    OpenSetupLink;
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
  // With no readable service configuration, leave all data alone.
  UninstallData := ServiceDirectory;
  DeleteData := (UninstallData <> '') and DirExists(UninstallData) and (SuppressibleMsgBox(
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
    RegDeleteValue(HKLM64, TrayKey, 'DashboardOrigin');
    RegDeleteKeyIfEmpty(HKLM64, TrayKey);
  end;
  if (CurUninstallStep = usPostUninstall) and DeleteData then
    DelTree(UninstallData, True, True, True);
end;
