<#
.SYNOPSIS
Installs, upgrades and removes the collector with the Windows installer and checks each step.

.DESCRIPTION
Run from an elevated 64-bit PowerShell 7 prompt on a disposable CI runner. The test
installs the service, changes the firewall and removes its own data. To cover a real
upgrade before the candidate reinstall, pass a verified previous release installer.
#>
param(
    [Parameter(Mandatory)] [string] $Installer,
    [string] $Logs = (Join-Path ([IO.Path]::GetTempPath()) 'fastacme-collector-installer-test'),
    [string] $PreviousInstaller,
    # Check that the installed programs are signed by the publisher of the installer.
    [switch] $Signed
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'test-data.ps1')
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
$Installer = (Resolve-Path -LiteralPath $Installer).Path
if ($PreviousInstaller) {
    $PreviousInstaller = (Resolve-Path -LiteralPath $PreviousInstaller).Path
    if ($Installer -eq $PreviousInstaller) { throw 'Provide a separate previous release installer.' }
}

$service = 'FastACMECollector'
$updateService = 'FastACMECollectorUpdate'
$rule = 'FastACME Collector reports'
$app = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'FastACME-Collector'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'FastACME-Collector'
$collector = Join-Path $app 'FastACME.Collector.exe'
$tray = Join-Path $app 'FastACME.Collector.Tray.exe'
$failed = 0

function Check([bool] $condition, [string] $name) {
    if ($condition) {
        Write-Host "PASS $name"
    } else {
        $script:failed++
        Write-Host "FAIL $name"
    }
}

function Invoke-Setup([string] $program, [string] $log, [string] $folder) {
    $options = '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', ('/LOG="' + (Join-Path $Logs $log) + '"')
    if ($folder) { $options += '/DIR="' + $folder + '"' }
    $process = Start-Process -FilePath $program -Wait -PassThru -ArgumentList $options
    return $process.ExitCode
}

function Assert-InstalledVersion([string] $setup) {
    # Inno Setup pads the version resource with spaces.
    $expected = ([string](Get-Item -LiteralPath $setup).VersionInfo.ProductVersion).TrimEnd(' ')
    $actual = & $collector --version
    if ($LASTEXITCODE -ne 0 -or -not $expected -or $actual -cne $expected) {
        throw "Installed version '$actual' does not match installer '$expected'."
    }
    Write-Host "PASS installed Collector $actual"
}

function Wait-Until([scriptblock] $condition, [int] $seconds = 60) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if (& $condition) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Get-Dashboard {
    try {
        return Invoke-WebRequest -Uri 'https://127.0.0.1:9443/' -SkipCertificateCheck -TimeoutSec 10
    } catch {
        return $null
    }
}

function Get-Port {
    $status = & $collector status --data $data
    if ($LASTEXITCODE -ne 0) { return $null }
    $line = $status | Select-String -Pattern '^UDP port: (\d+)$' | Select-Object -First 1
    if ($null -eq $line) { return $null }
    return $line.Matches[0].Groups[1].Value
}

function Get-InstalledIdentity {
    $status = & $collector status --data $data
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the installed collector identity.' }
    return Get-CollectorIdentity $status
}

function Test-Upgrade([string] $before, [string] $command) {
    Check (Wait-Until { (Get-Service -Name $service).Status -eq 'Running' }) 'service started by installer'
    Restart-Service -Name $service
    Check (Wait-Until { (Get-Service -Name $service).Status -eq 'Running' }) 'service restarted after upgrade'
    Check (Wait-Until { $null -ne (Get-Dashboard) } 30) 'dashboard answers after upgrade'
    Check ((Get-CimInstance Win32_Service -Filter "Name='$service'").PathName -ceq $command) 'service data path and options kept'
    Check ([Environment]::GetEnvironmentVariable('FASTACME_COLLECTOR_DATA', 'Machine') -eq $data) 'CLI and updater data path kept'
    Check (-not (Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 49743)) 'optional API stays disabled'
    Check ((Get-InstalledIdentity) -ceq $before) 'client IDs, reporting key and dashboard certificate kept'
}

if ((Get-Service -Name $service, $updateService -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B1C9A3D4-5E7F-4A26-9D30-6F2C8E41A7B5}_is1') -or
    [Environment]::GetEnvironmentVariable('FASTACME_COLLECTOR_DATA', 'Machine')) {
    throw 'A collector installation is already registered on this machine.'
}

& (Join-Path $PSScriptRoot 'test-preflight.ps1')
$marker = New-CollectorTestData $app $data
$Logs = (New-Item -ItemType Directory -Force -Path $Logs).FullName

Write-Host '== Install'
if ($PreviousInstaller) {
    if ((Invoke-Setup $PreviousInstaller 'previous.log') -ne 0) { throw 'Previous installation failed.' }
    Assert-CollectorTestData $data $marker
    Assert-InstalledVersion $PreviousInstaller
    Check (Wait-Until { $null -ne (Get-Dashboard) } 30) 'previous dashboard answers'
    Check (-not (Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 49743)) 'previous API disabled'
    $previousService = Get-CimInstance Win32_Service -Filter "Name='$service'"
    & $collector key --label 'Previous release' --data $data | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not create a previous release client.' }
    $previousIdentity = Get-InstalledIdentity
}
if ((Invoke-Setup $Installer 'install.log') -ne 0) { throw 'Candidate installation failed.' }
Assert-CollectorTestData $data $marker
Assert-InstalledVersion $Installer
if ($Signed) {
    $publisher = (Get-AuthenticodeSignature -LiteralPath $Installer).SignerCertificate.Subject
    foreach ($file in $collector, $tray, (Join-Path $app 'FastACME.Collector.dll'), (Join-Path $app 'unins000.exe')) {
        $signature = Get-AuthenticodeSignature -LiteralPath $file
        Check ($signature.Status -eq 'Valid' -and $signature.SignerCertificate.Subject -eq $publisher) "$(Split-Path $file -Leaf) is signed"
    }
}
Check (((icacls $app) -join "`n") -notmatch 'BUILTIN\\Users:\S*\((F|M|W|[^)]*\bG[WA]\b[^)]*)\)') 'users cannot change the default program folder'
if ($PreviousInstaller) { Test-Upgrade $previousIdentity $previousService.PathName }
$installed = Get-CimInstance Win32_Service -Filter "Name='$service'"
Check ($null -ne $installed) 'service registered'
Check ($installed.StartMode -eq 'Auto') 'service starts automatically'
Check ($installed.StartName -eq "NT SERVICE\$service") 'service uses its own account'
Check (Wait-Until { (Get-Service -Name $service).Status -eq 'Running' }) 'service running'
Check ($installed.PathName -like "*serve --data `"$data`" --windows-service") 'service command line'

$update = Get-CimInstance Win32_Service -Filter "Name='$updateService'"
Check ($null -ne $update -and $update.StartMode -eq 'Manual' -and $update.StartName -eq 'LocalSystem' -and $update.State -eq 'Stopped') 'update service starts on request'
Check ($update.PathName -eq "`"$collector`" update --run --windows-service") 'update service command line'
$updateAccess = (sc.exe sdshow $updateService) -join ''
Check ($updateAccess -match '\(A;;LCRP;;;S-1-5-80-656665903-180194403-3653058898-1163553725-1066151320\)') 'collector service can only start the update service'
Check ("$(& $collector update --status --data $data)".Contains('No update was installed')) 'update command'

$port = Get-Port
Check ($null -ne $port) 'status as administrator'
$key = & $collector key --data $data
Check ($LASTEXITCODE -eq 0 -and "$key".StartsWith('fac1.')) 'pairing key as administrator'

$page = $null
Check (Wait-Until { $script:page = Get-Dashboard; $null -ne $script:page } 30) 'dashboard answers'
Check ($null -ne $page -and $page.StatusCode -eq 200 -and $page.Content.Contains('FastACME')) 'dashboard content'

$log = Join-Path $data 'logs\collector.log'
Check (Wait-Until { (Test-Path -LiteralPath $log) -and (Select-String -LiteralPath $log -Pattern 'Reporting on UDP' -Quiet) } 20) 'service log'

$stateAccess = (icacls (Join-Path $data 'state')) -join "`n"
$managementAccess = (icacls (Join-Path $data 'management')) -join "`n"
Check ($stateAccess -match [regex]::Escape("NT SERVICE\$service")) 'service can use the state folder'
Check ($managementAccess -notmatch [regex]::Escape("NT SERVICE\$service")) 'service cannot use the management folder'
Check ($stateAccess -notmatch 'BUILTIN\\Users|Everyone|Authenticated Users') 'state folder is private'
$rootAccess = (icacls $data) -join "`n"
Check ($rootAccess -notmatch 'BUILTIN\\Users|Everyone|Authenticated Users|CREATOR OWNER') 'data directory is private'

Check ($null -ne (Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)) 'firewall rule'
Check ([Environment]::GetEnvironmentVariable('FASTACME_COLLECTOR_DATA', 'Machine') -eq $data) 'data directory variable'
$env:FASTACME_COLLECTOR_DATA = [Environment]::GetEnvironmentVariable('FASTACME_COLLECTOR_DATA', 'Machine')
if ($env:FASTACME_COLLECTOR_DATA -ne $data) { throw 'Unexpected CLI data directory.' }
$status = & $collector status
Check ($LASTEXITCODE -eq 0 -and ($status -join "`n").Contains("UDP port: $port")) 'status without --data'
& $collector alerts status | Out-Null
Check ($LASTEXITCODE -eq 0) 'alerts command without --data'
Check (((icacls (Join-Path $data 'alerts')) -join "`n") -match [regex]::Escape("NT SERVICE\$service")) 'service can use the alert folder'
Remove-Item Env:FASTACME_COLLECTOR_DATA

Write-Host '== Sign-in setup'
Check ($page.Content.Contains('choose Set up sign-in in the menu of the tray icon')) 'dashboard explains the setup'
& $collector setup --check --data $data | Out-Null
Check ($LASTEXITCODE -eq 3) 'administrator missing'
$link = & $collector setup --data $data 2>$null
Check ($LASTEXITCODE -eq 0 -and "$link".StartsWith('https://127.0.0.1:9443/setup/start?key=')) 'setup link'
# The service reads the account and the link that an administrator created.
$start = Invoke-WebRequest -Uri "$link" -SkipCertificateCheck -SkipHttpErrorCheck -TimeoutSec 10
Check ($start.StatusCode -eq 200 -and $start.Content.Contains('Create your administrator account')) 'service accepts the setup link'
Check ((Get-Dashboard).Content.Contains('Sign in')) 'dashboard asks to sign in'
$management = Join-Path $data 'management'
$grant = [regex]::Escape("NT SERVICE\${service}:(OI)(CI)(RX)")
& $collector service-access --management on --data $data | Out-Null
Check ($LASTEXITCODE -eq 0 -and ((icacls $management) -join "`n") -match $grant) 'service can read the management folder'
& $collector service-access --management off --data $data | Out-Null
Check ($LASTEXITCODE -eq 0 -and ((icacls $management) -join "`n") -notmatch [regex]::Escape("NT SERVICE\$service")) 'service cannot read the management folder'

Write-Host '== Tray'
Start-Process -FilePath $tray
Check (Wait-Until { $null -ne (Get-Process -Name 'FastACME.Collector.Tray' -ErrorAction SilentlyContinue) } 10) 'tray starts'
Start-Sleep -Seconds 3
Check ($null -ne (Get-Process -Name 'FastACME.Collector.Tray' -ErrorAction SilentlyContinue)) 'tray keeps running'
$linkFile = Join-Path $data 'accounts\setup-link.json'
$before = Get-Content -Raw -LiteralPath $linkFile
$setup = Start-Process -FilePath $tray -ArgumentList '--setup' -PassThru
Check ($setup.WaitForExit(30000) -and $setup.ExitCode -eq 0) 'tray passes a setup link'
Check ((Get-Content -Raw -LiteralPath $linkFile) -ne $before) 'tray creates a new setup link'
$exit = Start-Process -FilePath $tray -ArgumentList '--exit' -Wait -PassThru
Check ($exit.ExitCode -eq 0) 'tray accepts the exit request'
Check (Wait-Until { $null -eq (Get-Process -Name 'FastACME.Collector.Tray' -ErrorAction SilentlyContinue) } 10) 'tray exits'

Write-Host '== Service restart'
Restart-Service -Name $service
Check (Wait-Until { (Get-Service -Name $service).Status -eq 'Running' }) 'service restarts'
Check (Wait-Until { $null -ne (Get-Dashboard) } 30) 'dashboard answers after restart'

Write-Host '== Upgrade'
& $collector service-access --management on --data $data | Out-Null
$identityBefore = Get-InstalledIdentity
if ((Invoke-Setup $Installer 'upgrade.log') -ne 0) { throw 'Candidate reinstall failed.' }
Assert-InstalledVersion $Installer
Test-Upgrade $identityBefore $installed.PathName
Check ((Get-Port) -eq $port) 'reporting port kept'
Check (((icacls (Join-Path $data 'management')) -join "`n") -match [regex]::Escape("NT SERVICE\${service}:(OI)(CI)(RX)")) 'granted access to the management folder kept'

Write-Host '== Uninstall'
Check ((Invoke-Setup (Join-Path $app 'unins000.exe') 'uninstall.log') -eq 0) 'uninstaller exit code'
Check (Wait-Until { $null -eq (Get-Service -Name $service -ErrorAction SilentlyContinue) }) 'service removed'
Check (Wait-Until { $null -eq (Get-Service -Name $updateService -ErrorAction SilentlyContinue) }) 'update service removed'
Check (Wait-Until { -not (Test-Path -LiteralPath $collector) }) 'program files removed'
Check ($null -eq (Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)) 'firewall rule removed'
Check ($null -eq [Environment]::GetEnvironmentVariable('FASTACME_COLLECTOR_DATA', 'Machine')) 'data directory variable removed'
Check (Test-Path -LiteralPath (Join-Path $data 'state\identity.json')) 'collector data kept'

Write-Host '== Move a manual installation to the service'
Assert-CollectorTestData $data $marker
# The data directory left behind now belongs to another account, as after a manual installation.
$account = 'fastacme-test'
$folders = 'state', 'clients', 'rows', 'alerts', 'management'
$serviceAccount = '*S-1-5-80-656665903-180194403-3653058898-1163553725-1066151320'
$secret = ConvertTo-SecureString -AsPlainText -Force -String "T$([Guid]::NewGuid().ToString('N'))!a"
New-LocalUser -Name $account -Password $secret -Description 'Collector installer test account' | Out-Null
Remove-Item -LiteralPath (Join-Path $data 'logs') -Recurse -Force
icacls $data /reset /q | Out-Null
foreach ($folder in $folders) {
    $path = Join-Path $data $folder
    icacls $path /grant:r "${account}:(OI)(CI)F" /q | Out-Null
}
icacls $data /setowner $account /t /q | Out-Null
$identity = Join-Path $data 'state\identity.json'
# Setup can read this data, but any user could have created it.
Check ((Invoke-Setup $Installer 'refused.log') -eq 10) 'installer refuses data of another account'
Check ($null -eq (Get-Service -Name $service -ErrorAction SilentlyContinue)) 'no service for data of another account'
Check ((Get-Acl -LiteralPath $identity).Owner -like "*\$account") 'refused data unchanged'
icacls $data /setowner '*S-1-5-32-544' /t /q | Out-Null
icacls $identity /setowner $account /q | Out-Null
$output = & $collector service-access --data $data 2>&1
Check ($LASTEXITCODE -ne 0 -and "$output" -match 'Another account owns .*identity\.json') 'one file of another account is refused'

# Without access for administrators, taking ownership comes first.
icacls $data /setowner $account /t /q | Out-Null
foreach ($folder in $folders) {
    $path = Join-Path $data $folder
    icacls $path /grant:r "${account}:(OI)(CI)F" /q | Out-Null
    icacls $path /remove:g '*S-1-5-32-544' '*S-1-5-18' $serviceAccount /q | Out-Null
}
$readable = try { [IO.File]::ReadAllBytes($identity).Length -gt 0 } catch { $false }
Check (-not $readable) 'administrator has no access to the manual installation'
Assert-CollectorTestData $data $marker
takeown /f $data /a /r /d y | Out-Null
Check ((Invoke-Setup $Installer 'manual.log') -eq 0) 'installer exit code on existing data'
Check (Wait-Until { (Get-Service -Name $service -ErrorAction SilentlyContinue).Status -eq 'Running' }) 'service running on existing data'
Check ((Get-Port) -eq $port) 'existing reporting identity kept'
Check (Wait-Until { $null -ne (Get-Dashboard) } 30) 'dashboard answers on existing data'
$stateAccess = (icacls (Join-Path $data 'state')) -join "`n"
Check ($stateAccess -notmatch [regex]::Escape($account)) 'previous account has no access'
Check ((Invoke-Setup (Join-Path $app 'unins000.exe') 'manual-uninstall.log') -eq 0) 'uninstaller exit code after the move'
Check (Wait-Until { $null -eq (Get-Service -Name $service -ErrorAction SilentlyContinue) }) 'service removed after the move'
Remove-LocalUser -Name $account

Write-Host '== Custom installation folder'
Assert-CollectorTestData $data $marker
$custom = Join-Path ([IO.Path]::GetPathRoot([Environment]::SystemDirectory)) "FastACME-Collector-test-$([guid]::NewGuid())"
$occupied = Join-Path $custom 'occupied'
$protected = Join-Path $custom 'protected'
$collector = Join-Path $protected 'FastACME.Collector.exe'
$users = '*S-1-5-32-545'
New-Item -ItemType Directory -Path $custom | Out-Null
icacls $custom /setowner '*S-1-5-32-544' /q | Out-Null
icacls $custom /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${users}:(OI)(CI)M" /q | Out-Null
New-Item -ItemType Directory -Path $occupied, $protected | Out-Null
New-Item -ItemType File -Path (Join-Path $occupied 'retained') | Out-Null
Check ((Invoke-Setup $Installer 'occupied.log' $occupied) -ne 0) 'installer refuses a folder with other files'
Check (@(Get-ChildItem -LiteralPath $occupied -Force).Count -eq 1) 'refused folder unchanged'
Check ($null -eq (Get-Service -Name $service, $updateService -ErrorAction SilentlyContinue)) 'no service for a refused folder'

Check ((Invoke-Setup $Installer 'parent.log' $protected) -eq 10) 'installer refuses a parent folder that users can change'
$access = (icacls $protected) -join "`n"
Check ($access -match 'BUILTIN\\Users:\(OI\)\(CI\)\(RX\)' -and $access -notmatch '\(I\)|\(M\)|\(W\)') 'users can only read the program folder'
$acl = Get-Acl -LiteralPath $protected
Check ($acl.AreAccessRulesProtected -and $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544' -and
    ($acl.GetSecurityDescriptorSddlForm('Access') -replace '^D:[A-Z]*') -eq '(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)') 'program folder has the owner and permissions that Setup sets'
Check ($null -eq (Get-Service -Name $service, $updateService -ErrorAction SilentlyContinue)) 'no service below an unprotected folder'
icacls $custom /grant:r "${users}:(OI)(CI)RX" /q | Out-Null
Check ((Invoke-Setup $Installer 'custom.log' $protected) -eq 0) 'installer exit code for a protected folder'
Check (Wait-Until { (Get-Service -Name $service -ErrorAction SilentlyContinue).Status -eq 'Running' }) 'service running from a custom folder'
Check ((Get-CimInstance Win32_Service -Filter "Name='$updateService'").PathName -eq "`"$collector`" update --run --windows-service") 'update service runs from the custom folder'

icacls $protected /grant "${users}:(M)" /q | Out-Null
$output = & $collector service-access --data $data 2>&1
Check ($LASTEXITCODE -eq 4 -and "$output".Contains("$protected ")) 'a program folder that users can change is refused'
Check ((Invoke-Setup $Installer 'changed.log') -eq 10) 'installer refuses an existing installation that users can change'
icacls $protected /setowner '*S-1-5-32-544' /t /q | Out-Null
icacls $protected /reset /t /q | Out-Null
icacls $protected /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${users}:(OI)(CI)RX" /q | Out-Null
& $collector service-access --data $data | Out-Null
Check ($LASTEXITCODE -eq 0) 'program folder accepted again'
Check ((Invoke-Setup $Installer 'repaired.log') -eq 0) 'installer exit code after the repair'
Check (Wait-Until { (Get-Service -Name $service -ErrorAction SilentlyContinue).Status -eq 'Running' }) 'service running after the repair'
Check ((Invoke-Setup (Join-Path $protected 'unins000.exe') 'custom-uninstall.log') -eq 0) 'uninstaller exit code for a custom folder'
Check (Wait-Until { -not (Test-Path -LiteralPath $protected) }) 'custom folder removed'
Remove-Item -LiteralPath $custom -Recurse -Force

# A failed check can leave folders that only another account may open.
Assert-CollectorTestData $data $marker
takeown /f $data /a /r /d y | Out-Null
icacls $data /reset /t /c /q | Out-Null
if (Test-Path -LiteralPath $log) {
    Write-Host '== Service log'
    Get-Content -LiteralPath $log | Select-Object -Last 40 | Write-Host
    Copy-Item -LiteralPath $log -Destination $Logs
}
Assert-CollectorTestData $data $marker
Remove-Item -LiteralPath $data -Recurse -Force

Write-Host "$failed failed. Setup logs are in $Logs."
exit [Math]::Min($failed, 1)
