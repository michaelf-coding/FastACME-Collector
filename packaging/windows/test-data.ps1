# Pure helpers shared by the disposable installer test and its unprivileged fixtures.
function New-CollectorTestData([string] $program, [string] $data) {
    foreach ($path in $program, $data) {
        if (Test-Path -LiteralPath $path -ErrorAction Stop) {
            throw "Refusing to use an existing installation path: $path"
        }
    }
    # Reserve a fresh directory without -Force. Keep the marker when testing a move.
    New-Item -ItemType Directory -Path $data -ErrorAction Stop | Out-Null
    $marker = ".installer-test-$([guid]::NewGuid())"
    New-Item -ItemType File -Path (Join-Path $data $marker) -ErrorAction Stop | Out-Null
    return $marker
}

function Assert-CollectorTestData([string] $data, [string] $marker) {
    $directory = Get-Item -LiteralPath $data -Force -ErrorAction Stop
    if (($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        -not (Test-Path -LiteralPath (Join-Path $data $marker) -PathType Leaf -ErrorAction Stop)) {
        throw "Refusing to change a directory that does not belong to this test: $data"
    }
}

# Compare the public identity reported by the old and new binaries. Never log a pairing key.
function Get-CollectorIdentity([string[]] $status) {
    $reporting = @($status -cmatch '^Reporting key SHA256: [0-9A-F]{64}$')
    $certificate = @($status -cmatch '^Dashboard certificate SHA256: [0-9A-F]{64}$')
    if ($status -cmatch '^[A-Za-z0-9_-]{22}  missing or invalid client state$') {
        throw 'Collector status reports unreadable client state.'
    }
    $clients = @($status -cmatch '^[A-Za-z0-9_-]{22}  ' -creplace '  .*' | Sort-Object -CaseSensitive)
    if ($reporting.Count -ne 1 -or $certificate.Count -ne 1 -or $clients.Count -eq 0) {
        throw 'Collector status is missing a fingerprint or client ID.'
    }
    return ($reporting + $certificate + $clients) -join '|'
}
