# Process-scoped MinGW-w64 / CGO environment for MiniACS builds and tests.
# Prepends C:\msys64\mingw64\bin so MSYS2's libwinpthread-1.dll (which exports
# clock_gettime64 required by GCC 16.2.0 cc1.exe) takes precedence over older
# copies in C:\WSJT\wsjtx\bin and C:\JTDX64\159-32A\bin.

$mingwBin = 'C:\msys64\mingw64\bin'
if (Test-Path -LiteralPath $mingwBin) {
    $parts = ($env:PATH -split ';') | Where-Object { $_ -and ($_ -ne $mingwBin) }
    $env:PATH = ($mingwBin + ';' + ($parts -join ';'))
}
$env:CGO_ENABLED = '1'
$env:CC = 'gcc'
$env:CXX = 'g++'
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
