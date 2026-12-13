# Process-scoped MinGW-w64 / CGO / Go 1.20.14 environment for MiniACS Windows 7 builds and tests.
# Prepends C:\msys64\mingw64\bin (for MSYS2 libwinpthread-1.dll) and Go 1.20.14 SDK bin
# (last Go release targeting Windows 7 SP1 x64).

if ($env:GITHUB_ACTIONS -ne 'true') {
    $mingwBin = 'C:\msys64\mingw64\bin'
    $go20Bin = Join-Path $env:USERPROFILE 'sdk\go1.20.14\bin'

    $parts = ($env:PATH -split ';') | Where-Object {
        $_ -and ($_ -ne $mingwBin) -and ($_ -ne $go20Bin)
    }
    $prefix = @()
    if (Test-Path -LiteralPath $mingwBin) { $prefix += $mingwBin }
    if (Test-Path -LiteralPath $go20Bin) { $prefix += $go20Bin }
    $env:PATH = (($prefix + $parts) -join ';')
}

$env:CGO_ENABLED = '1'
$env:CC = 'gcc'
$env:CXX = 'g++'
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
