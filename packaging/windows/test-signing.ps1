<#
.SYNOPSIS
Builds the installer and signs it with a temporary certificate, in the order of the release workflow.

.DESCRIPTION
Requires administrator rights and Inno Setup 6. Adds the certificate to the trusted roots of the
machine, so run it only on a disposable machine. Source is the published win-x64 directory.
#>
param(
    [Parameter(Mandatory)] [string] $Source,
    [Parameter(Mandatory)] [string] $Version,
    [Parameter(Mandatory)] [string] $Output
)

$ErrorActionPreference = 'Stop'

$certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Collector installer test' -CertStoreLocation Cert:\CurrentUser\My
$public = Join-Path ([IO.Path]::GetTempPath()) 'collector-test.cer'
Export-Certificate -Cert $certificate -FilePath $public | Out-Null
foreach ($store in 'Root', 'TrustedPublisher') {
    Import-Certificate -FilePath $public -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
}

function Invoke-Signing([string[]] $Path) {
    & (Join-Path $PSScriptRoot 'signing.ps1') -Step Prepare -Path $Path
    foreach ($file in Get-ChildItem (Join-Path $PSScriptRoot '../../out/signing/files')) {
        Set-AuthenticodeSignature -LiteralPath $file.FullName -Certificate $certificate -HashAlgorithm SHA256 | Out-Null
    }
    & (Join-Path $PSScriptRoot 'signing.ps1') -Step Complete -AllowMissingTimestamp
}

$build = Join-Path $PSScriptRoot 'build.ps1'
$uninstaller = 'out/uninstaller'
Invoke-Signing "$Source/FastACME.Collector*.exe", "$Source/FastACME.Collector*.dll"
& $build -Source $Source -Version $Version -Output $Output -UninstallerDir $uninstaller -UninstallerOnly
Invoke-Signing "$uninstaller/*.e32"
& $build -Source $Source -Version $Version -Output $Output -UninstallerDir $uninstaller -TestWizard
Invoke-Signing "$Output/*-setup.exe"
