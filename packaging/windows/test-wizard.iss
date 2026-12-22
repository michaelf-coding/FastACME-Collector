; Disposable CI fixture. No application files, registry entries, service or launch actions.
#define AppName "Collector wizard tests"
#define SetupNeededExitCode "3"

[Setup]
AppName={#AppName}
AppVersion=1.0
CreateAppDir=no
Uninstallable=no
PrivilegesRequired=lowest
CloseApplications=no
OutputBaseFilename=test-wizard

[Code]
var
  Failed: Boolean;

#include "installer-state.iss"

procedure Verify(Condition: Boolean; const Name: String);
begin
  if Condition then
    Log('PASS ' + Name)
  else
  begin
    Log('FAIL ' + Name);
    Failed := True;
  end;
end;

procedure InitializeWizard;
var
  Command: String;
begin
  CreateAccountBox;
  Command := '"C:\Program Files\FastACME-Collector\FastACME.Collector.exe" serve ';
  Verify(ServiceDataDirectory(Command + '--data D:\Collector --windows-service') = 'D:\Collector', 'unquoted');
  Verify(ServiceDataDirectory(Command + '--web-port 9443 --data "D:\Collector One"') = 'D:\Collector One', 'quoted');
  Verify(ServiceDataDirectory(Command + '--data' + #9 + 'D:\Collector\') = 'D:\Collector', 'tab and final separator');
  Verify(ServiceDataDirectory(Command + '--windows-service') = '', 'no path');
  Verify(ServiceDataDirectory(Command + '--data') = '', 'missing value');
  Verify(ServiceDataDirectory(Command + '--data ""') = '', 'empty value');
  Verify(ServiceDataDirectory(Command + '--data --windows-service') = '', 'option as value');
  Verify(ServiceDataDirectory(Command + '--data D:\One --data D:\Two') = '', 'two values');
  Verify(ServiceDataDirectory(Command + '--data D:\One --data=D:\Two') = '', 'mixed forms');
  Verify(ServiceDataDirectory(Command + '--data D:\One Two') = '', 'unquoted space');
  Verify(ServiceDataDirectory(Command + '--data "D:\One Two') = '', 'missing quote');
  Verify(ServiceDataDirectory(Command + '--data .\Collector') = '', 'relative');
  Verify(ServiceDataDirectory(Command + '--data D:\') = '', 'drive root');
  Verify(ServiceDataDirectory(Command + '--data \\server\folder') = '', 'network share');
  Verify(ServiceDataDirectory(Command + '--data D:\%USERNAME%') = '', 'environment expansion');

  // Render the real controls even though the test runs unattended.
  InstallResult := irFailed;
  ShowFinishedPage('');
  Verify(not InstallSucceeded and not DashboardReady and not CreateAccount.Visible and
    (Pos('could not finish', WizardForm.FinishedLabel.Caption) > 0), 'failed first installation');
  InstallResult := CheckResult(1);
  ShowFinishedPage('Running again');
  Verify(not InstallSucceeded and not DashboardReady and not CreateAccount.Visible and
    (Pos('could not finish', WizardForm.FinishedLabel.Caption) > 0), 'failed check during upgrade');
  InstallResult := CheckResult(3);
  ShowFinishedPage('Installed');
  Verify(InstallSucceeded and not DashboardReady and CreateAccount.Visible, 'account setup');
  InstallResult := CheckResult(0);
  ShowFinishedPage('Running again');
  Verify(InstallSucceeded and DashboardReady and not CreateAccount.Visible and
    (WizardForm.FinishedLabel.Caption = 'Running again'), 'ready');
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if Failed then
    Result := 1;
end;
