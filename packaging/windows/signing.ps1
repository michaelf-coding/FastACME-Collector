<#
.SYNOPSIS
Collects files that need an Authenticode signature, and puts the signed files back.

.DESCRIPTION
The signing service signs every file in out/signing/files between the two steps. Sign only files
built from this repository. Libraries of .NET keep the signature of their publisher.

  packaging/windows/signing.ps1 -Step Prepare -Path out/win-x64/FastACME.Collector*.exe
  (sign out/signing/files)
  packaging/windows/signing.ps1 -Step Complete

.PARAMETER Path
Files to sign, with wildcards. Every entry must match at least one file.

.PARAMETER AllowMissingTimestamp
Accept signatures without a timestamp. For tests only: such a signature ends with its certificate.
#>
param(
    [Parameter(Mandatory)] [ValidateSet('Prepare', 'Complete')] [string] $Step,
    [string[]] $Path,
    [switch] $AllowMissingTimestamp
)

$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$work = Join-Path $root 'out/signing'
$staging = Join-Path $work 'files'
$list = Join-Path $work 'files.json'

if ($Step -eq 'Prepare') {
    if (-not $Path) { throw 'Use -Path to select the files to sign.' }
    $targets = foreach ($pattern in $Path) {
        $found = @(Get-ChildItem -Path $pattern -File)
        if ($found.Count -eq 0) { throw "No file matches $pattern." }
        $found
    }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    New-Item -ItemType Directory -Path $staging | Out-Null
    $number = 0
    $entries = foreach ($target in $targets) {
        $number++
        $extension = $target.Extension -eq '.dll' ? '.dll' : '.exe'
        $name = "$number-$($target.BaseName)$extension"
        Copy-Item -LiteralPath $target.FullName -Destination (Join-Path $staging $name)
        [pscustomobject] @{ Name = $name; Target = $target.FullName; Sha256 = (Get-FileHash -LiteralPath $target.FullName).Hash }
        Write-Host $target.FullName
    }
    ConvertTo-Json @($entries) | Set-Content -LiteralPath $list
    return
}

$entries = @(Get-Content -LiteralPath $list -Raw | ConvertFrom-Json)
$publisher = $null
foreach ($entry in $entries) {
    $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $staging $entry.Name)
    if ($signature.Status -ne 'Valid') {
        throw "$($entry.Name) has no valid signature: $($signature.StatusMessage)"
    }
    if (-not $signature.TimeStamperCertificate -and -not $AllowMissingTimestamp) {
        throw "The signature of $($entry.Name) has no timestamp."
    }
    $publisher ??= $signature.SignerCertificate.Subject
    if ($signature.SignerCertificate.Subject -ne $publisher) {
        throw "$($entry.Name) is signed by $($signature.SignerCertificate.Subject). Expected $publisher."
    }
}
foreach ($entry in $entries) {
    if ((Get-FileHash -LiteralPath $entry.Target).Hash -ne $entry.Sha256) {
        throw "$($entry.Target) changed while it was being signed."
    }
    Copy-Item -LiteralPath (Join-Path $staging $entry.Name) -Destination $entry.Target -Force
}
Remove-Item -LiteralPath $work -Recurse -Force
Write-Host "$($entries.Count) files signed by $publisher"
