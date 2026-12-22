// Shared with the no-payload wizard test. Inno Setup 6 runs a 32-bit process,
// including when installing a 64-bit application.
type
  TInstallResult = (irFailed, irSetupNeeded, irReady);

var
  InstallResult: TInstallResult;
  CreateAccount: TNewCheckBox;

function CommandLineToArgvW(CommandLine: String; var Count: Integer): LongWord;
  external 'CommandLineToArgvW@shell32.dll stdcall';
function LocalFree(Address: LongWord): LongWord;
  external 'LocalFree@kernel32.dll stdcall';
procedure ReadPointer(var Address: LongWord; Source: LongWord; Size: Integer);
  external 'RtlMoveMemory@kernel32.dll stdcall';
function StringLength(Address: LongWord): Integer;
  external 'lstrlenW@kernel32.dll stdcall';
function CopyArgument(Destination: String; Address: LongWord; Capacity: Integer): LongWord;
  external 'lstrcpynW@kernel32.dll stdcall';

function Argument(Arguments: LongWord; Index: Integer): String;
var
  Address: LongWord;
  Len: Integer;
begin
  ReadPointer(Address, Arguments + Index * 4, 4);
  Len := StringLength(Address);
  SetLength(Result, Len);
  if Len > 0 then
    CopyArgument(Result, Address, Len + 1);
end;

// Use the same Windows argument boundaries as the tray. With an existing
// service, never guess a directory from the installer account's environment.
function ServiceDataDirectory(ImagePath: String): String;
var
  Arguments: LongWord;
  Count, I: Integer;
  Data, Arg, Unquoted: String;
begin
  Result := '';
  Unquoted := ImagePath;
  if (Trim(ImagePath) = '') or (StringChangeEx(Unquoted, '"', '', True) mod 2 <> 0) then
    Exit;
  Arguments := CommandLineToArgvW(ImagePath, Count);
  if Arguments = 0 then
    Exit;
  try
    Data := '';
    for I := 1 to Count - 1 do
    begin
      Arg := Argument(Arguments, I);
      if Arg = '--data' then
      begin
        if (Data <> '') or (I + 1 >= Count) then
          Exit;
        Data := Argument(Arguments, I + 1);
        if (Length(Data) < 4) or (Trim(Data) <> Data) or (Pos('"', Data) > 0) or
           (Pos('%', Data) > 0) or (Pos(Uppercase(Copy(Data, 1, 1)), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ') = 0) or
           ((Copy(Data, 2, 2) <> ':\') and (Copy(Data, 2, 2) <> ':/')) then
          Exit;
        // An unquoted path containing spaces is split into several arguments.
        if I + 2 < Count then
        begin
          Arg := Argument(Arguments, I + 2);
          if (Copy(Arg, 1, 2) <> '--') and (Arg <> 'serve') then
            Exit;
        end;
      end
      else if Copy(Arg, 1, 7) = '--data=' then
        Exit;
    end;
    if Data <> '' then
    begin
      Data := RemoveBackslashUnlessRoot(ExpandFileName(Data));
      if Length(Data) > 3 then
        Result := Data;
    end;
  finally
    LocalFree(Arguments);
  end;
end;

function CheckResult(ExitCode: Integer): TInstallResult;
begin
  case ExitCode of
    0: Result := irReady;
    {#SetupNeededExitCode}: Result := irSetupNeeded;
  else
    Result := irFailed;
  end;
end;

function InstallSucceeded: Boolean;
begin
  Result := InstallResult <> irFailed;
end;

function DashboardReady: Boolean;
begin
  Result := InstallResult = irReady;
end;

procedure CreateAccountBox;
begin
  CreateAccount := TNewCheckBox.Create(WizardForm);
  CreateAccount.Parent := WizardForm.FinishedPage;
  CreateAccount.Caption := 'Create the administrator account in the browser';
  CreateAccount.Checked := True;
  CreateAccount.Visible := False;
end;

procedure ShowFinishedPage(const UpdatedText: String);
var
  Text: TNewStaticText;
begin
  Text := WizardForm.FinishedLabel;
  if not InstallSucceeded then
    Text.Caption := 'Setup installed the program files, but could not finish configuring {#AppName}. ' +
      'The setup log in your temporary folder has the details.'
  else if UpdatedText <> '' then
    Text.Caption := UpdatedText;
  CreateAccount.Visible := InstallResult = irSetupNeeded;
  if CreateAccount.Visible then
    Text.Caption := Text.Caption + #13#10#13#10 +
      'The dashboard has no administrator yet. Create the account in your browser to finish.';
  WizardForm.RunList.Top := WizardForm.RunList.Top + Text.AdjustHeight;
  if CreateAccount.Visible then
    CreateAccount.SetBounds(Text.Left, Text.Top + Text.Height + ScaleY(12), Text.Width, ScaleY(17));
end;
