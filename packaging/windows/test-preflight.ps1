# Isolated packaging checks. No service, registry, package or account operations.
param(
    [string] $Scratch = [IO.Path]::GetTempPath(),
    [string] $SmokeSource = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'test.ps1') -Raw -ErrorAction Stop)
)
$ErrorActionPreference = 'Stop'

$setup = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'collector.iss') -Raw
$state = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'installer-state.iss') -Raw
$failures = [Collections.Generic.List[string]]::new()
function Assert-Check([bool] $condition, [string] $name) {
    if ($condition) { Write-Host "PASS $name" }
    else { $failures.Add($name); Write-Host "FAIL $name" }
}

$prepare = [regex]::Match($setup, '(?s)function PrepareToInstall.*?end;').Value
Assert-Check ($prepare -match '(?s)ResolveDataDirectory.*ProtectFolder.*CloseTray.*StopService') 'resolve the data path and protect the program folder before stopping the service'
$protect = [regex]::Match($setup, '(?s)function ProtectFolder.*?\nend;').Value
Assert-Check ($protect -match 'not CreateProgramFolder\(Folder\)' -and $protect -notmatch '(?i)\bCreateDir\(|icacls') 'create the program folder with its final permissions'
Assert-Check ($setup -match 'Tasks: tray; Check: InstallSucceeded' -and $setup -match 'postinstall .*Check: DashboardReady') 'gate both launch actions'
Assert-Check ([regex]::Matches($setup, 'setup --check --data').Count -eq 1 -and $setup -notmatch 'not SetupNeeded') 'probe once and distinguish failure from readiness'
Assert-Check ($state -match 'CommandLineToArgvW\(ImagePath, Count\)' -and $setup -match 'Result := ServiceDataDirectory\(ImagePath\)') 'use Windows argument boundaries'
Assert-Check ($setup.Contains('ValueName: "FASTACME_COLLECTOR_DATA"; ValueData: "{code:DataDirectory}"') -and
    $setup.Contains('Result := InstallData;') -and $setup.Contains('Data := InstallData;') -and
    $setup.Contains('setup --check --data "'' + Data') -and $setup.Contains('setup --data "'' + InstallData')) 'use the resolved path for the CLI, updater and setup'
Assert-Check ($setup -match "RegDeleteValue\(HKLM64, TrayKey, 'DashboardOrigin'\)") 'remove the published tray origin on uninstall'
$errors = $null
[Management.Automation.Language.Parser]::ParseInput($SmokeSource, [ref] $null, [ref] $errors) | Out-Null
Assert-Check ($errors.Count -eq 0) 'smoke script parses'
$guard = $SmokeSource.IndexOf('New-CollectorTestData')
Assert-Check ($guard -ge 0 -and $guard -lt $SmokeSource.IndexOf("Write-Host '== Install'")) 'refuse retained paths before Setup'
Assert-Check ($SmokeSource -match 'Assert-CollectorTestData .*\r?\nRemove-Item -LiteralPath \$data -Recurse') 'validate ownership before cleanup'
Assert-Check ($SmokeSource -match '(?s)Invoke-Setup \$PreviousInstaller.*Get-InstalledIdentity.*Invoke-Setup \$Installer.*Test-Upgrade \$previousIdentity') 'compare previous and candidate installations'

. (Join-Path $PSScriptRoot 'test-data.ps1')
$root = (New-Item -ItemType Directory -Path (Join-Path $Scratch ([guid]::NewGuid()))).FullName
$program = Join-Path $root 'program'
$data = Join-Path $root 'data'
try {
    foreach ($directory in $data, $program) {
        $sentinel = Join-Path $directory 'retained'
        [IO.Directory]::CreateDirectory($directory) | Out-Null
        [IO.File]::WriteAllText($sentinel, 'preserve')
        $refused = $false
        try { New-CollectorTestData $program $data | Out-Null } catch { $refused = $_.Exception.Message.Contains($directory) }
        Assert-Check ($refused -and [IO.File]::ReadAllText($sentinel) -ceq 'preserve' -and
            @(Get-ChildItem -LiteralPath $directory -Force).Count -eq 1) "refuse retained $directory without changes"
        [IO.File]::Delete($sentinel)
        [IO.Directory]::Delete($directory)
    }
    $marker = New-CollectorTestData $program $data
    Assert-CollectorTestData $data $marker
    [IO.File]::Delete((Join-Path $data $marker))
    $refused = $false
    try { Assert-CollectorTestData $data $marker } catch { $refused = $true }
    Assert-Check $refused 'refuse cleanup without the current marker'
    [IO.Directory]::Delete($data)
} finally {
    [IO.Directory]::Delete($root)
}

$status = @("Reporting key SHA256: $('A' * 64)", "Dashboard certificate SHA256: $('B' * 64)", "$('X' * 22)  pending until tomorrow")
$identity = Get-CollectorIdentity $status
foreach ($index in 0..2) {
    $changed = $status.Clone()
    $changed[$index] = $changed[$index] -creplace '([ABX])$', 'F' -creplace '^X', 'x'
    Assert-Check ((Get-CollectorIdentity $changed) -cne $identity) "detect changed identity field $index"
}
$refused = $false
try { Get-CollectorIdentity $status[0..1] | Out-Null } catch { $refused = $true }
Assert-Check $refused 'require a previous-release client'
$status[2] = "$('X' * 22)  missing or invalid client state"
$refused = $false
try { Get-CollectorIdentity $status | Out-Null } catch { $refused = $true }
Assert-Check $refused 'require intact client state after upgrade'
if ($failures.Count) { throw "$($failures.Count) checks failed." }
