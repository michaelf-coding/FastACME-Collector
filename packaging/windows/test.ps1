<#
.SYNOPSIS
Installs, upgrades and removes the collector with the Windows installer and checks each step.

.DESCRIPTION
Run from an elevated PowerShell 7 prompt on a machine without a collector installation, such
as a CI runner. The test installs the service, changes the firewall and deletes the collector
data directory at the end.
#>
param(
    [Parameter(Mandatory)] [string] $Installer,
    [string] $Logs = (Join-Path ([IO.Path]::GetTempPath()) 'fastacme-collector-installer-test')
)

$ErrorActionPreference = 'Stop'
$Installer = (Resolve-Path -LiteralPath $Installer).Path
$Logs = (New-Item -ItemType Directory -Force -Path $Logs).FullName

$service = 'FastACMECollector'
$updateService = 'FastACMECollectorUpdate'
$rule = 'FastACME Collector reports'
$app = Join-Path $env:ProgramFiles 'FastACME-Collector'
$data = Join-Path $env:ProgramData 'FastACME-Collector'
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

function Invoke-Setup([string] $program, [string] $log) {
    $process = Start-Process -FilePath $program -Wait -PassThru `
        -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$(Join-Path $Logs $log)"
    return $process.ExitCode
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

if (Get-Service -Name $service -ErrorAction SilentlyContinue) {
    throw 'A collector service is already installed on this machine.'
}

Write-Host '== Install'
Check ((Invoke-Setup $Installer 'install.log') -eq 0) 'installer exit code'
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
$env:FASTACME_COLLECTOR_DATA = $data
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
Check ((Invoke-Setup $Installer 'upgrade.log') -eq 0) 'second installation exit code'
Check (Wait-Until { (Get-Service -Name $service).Status -eq 'Running' }) 'service running after upgrade'
Check ((Get-Port) -eq $port) 'reporting identity kept'
Check (((icacls (Join-Path $data 'management')) -join "`n") -match [regex]::Escape("NT SERVICE\${service}:(OI)(CI)(RX)")) 'granted access to the management folder kept'
Check (Wait-Until { $null -ne (Get-Dashboard) } 30) 'dashboard answers after upgrade'

Write-Host '== Uninstall'
Check ((Invoke-Setup (Join-Path $app 'unins000.exe') 'uninstall.log') -eq 0) 'uninstaller exit code'
Check (Wait-Until { $null -eq (Get-Service -Name $service -ErrorAction SilentlyContinue) }) 'service removed'
Check (Wait-Until { $null -eq (Get-Service -Name $updateService -ErrorAction SilentlyContinue) }) 'update service removed'
Check (Wait-Until { -not (Test-Path -LiteralPath $collector) }) 'program files removed'
Check ($null -eq (Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)) 'firewall rule removed'
Check ($null -eq [Environment]::GetEnvironmentVariable('FASTACME_COLLECTOR_DATA', 'Machine')) 'data directory variable removed'
Check (Test-Path -LiteralPath (Join-Path $data 'state\identity.json')) 'collector data kept'

Write-Host '== Move a manual installation to the service'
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

# A failed check can leave folders that only another account may open.
takeown /f $data /a /r /d y | Out-Null
icacls $data /reset /t /c /q | Out-Null
if (Test-Path -LiteralPath $log) {
    Write-Host '== Service log'
    Get-Content -LiteralPath $log | Select-Object -Last 40 | Write-Host
    Copy-Item -LiteralPath $log -Destination $Logs
}
Remove-Item -LiteralPath $data -Recurse -Force

Write-Host "$failed failed. Setup logs are in $Logs."
exit [Math]::Min($failed, 1)
