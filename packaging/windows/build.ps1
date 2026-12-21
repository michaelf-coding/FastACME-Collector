<#
.SYNOPSIS
Builds the Windows installer from a published win-x64 directory.

.DESCRIPTION
Requires Inno Setup 6 (https://jrsoftware.org/isdl.php). The directory must contain the
self-contained collector and the tray application, published into the same folder:

  dotnet publish src/FastACME.Collector.Tray -c Release -r win-x64 --self-contained true -o out/win-x64
  dotnet publish src/FastACME.Collector -c Release -r win-x64 --self-contained true -o out/win-x64
  packaging/windows/build.ps1 -Source out/win-x64 -Version 1.3.0 -Output out/release
#>
param(
    [Parameter(Mandatory)] [string] $Source,
    [Parameter(Mandatory)] [string] $Version,
    [Parameter(Mandatory)] [string] $Output
)

$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^(\d+\.\d+\.\d+)(-[0-9A-Za-z.-]+)?$') {
    throw "Use a version such as 1.3.0 or 1.3.0-rc.1, not '$Version'."
}
$fileVersion = "$($Matches[1]).0"

$Source = (Resolve-Path -LiteralPath $Source).Path
foreach ($file in 'FastACME.Collector.exe', 'FastACME.Collector.Tray.exe', 'collector.ico', 'collector-stopped.ico') {
    if (-not (Test-Path -LiteralPath (Join-Path $Source $file) -PathType Leaf)) {
        throw "The published directory lacks $file. Publish the tray application and the collector into $Source."
    }
}

$compiler = @(
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
    (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
if (-not $compiler) {
    throw 'Inno Setup 6 was not found. Install it from https://jrsoftware.org/isdl.php.'
}

$Output = (New-Item -ItemType Directory -Force -Path $Output).FullName
& $compiler /Qp "/DAppVersion=$Version" "/DFileVersion=$fileVersion" "/DSourceDir=$Source" "/DOutputDir=$Output" `
    (Join-Path $PSScriptRoot 'collector.iss')
if ($LASTEXITCODE -ne 0) {
    throw "Inno Setup failed with exit code $LASTEXITCODE."
}

$installer = Join-Path $Output "FastACME-Collector.v$Version.win-x64-setup.exe"
if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
    throw "Inno Setup did not create $installer."
}
Write-Output $installer
