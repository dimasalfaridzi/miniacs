[CmdletBinding()]
param(
    [string]$Version = '1.0.0',
    [switch]$SkipTests,
    [switch]$IncludeMesa
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'env.ps1')

Push-Location -LiteralPath $projectRoot
try {
    if (-not $SkipTests) {
        & (Join-Path $PSScriptRoot 'test.ps1')
        if ($LASTEXITCODE -ne 0) {
            throw 'Tests failed; aborting build.'
        }
    }

    if (-not (Test-Path -LiteralPath 'assets\icon.ico') -or -not (Test-Path -LiteralPath 'internal\gui\icon.png')) {
        Write-Host '=== Generating icons ==='
        & go run ./tools/genicon
        if ($LASTEXITCODE -ne 0) { throw 'genicon failed' }
    }

    Write-Host '=== Generating Windows resource (.syso) ==='
    $gvi = Get-Command goversioninfo -ErrorAction SilentlyContinue
    if ($gvi) {
        & $gvi.Source -64 -icon assets/icon.ico -manifest assets/MiniACS.exe.manifest `
            -o rsrc_windows_amd64.syso versioninfo.json
    } else {
        & go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.7.0 `
            -64 -icon assets/icon.ico -manifest assets/MiniACS.exe.manifest `
            -o rsrc_windows_amd64.syso versioninfo.json
    }
    if ($LASTEXITCODE -ne 0) {
        throw "goversioninfo failed with exit code $LASTEXITCODE"
    }

    New-Item -ItemType Directory -Path 'dist' -Force | Out-Null

    Write-Host '=== Building release dist\MiniACS.exe ==='
    & go build -trimpath -ldflags "-H windowsgui -s -w -X main.version=$Version -extldflags=-static" -o 'dist\MiniACS.exe' .
    if ($LASTEXITCODE -ne 0) {
        throw "release build failed with exit code $LASTEXITCODE"
    }

    Write-Host '=== Building debug dist\MiniACS-debug.exe ==='
    & go build -trimpath -ldflags "-s -w -X main.version=$Version -extldflags=-static" -o 'dist\MiniACS-debug.exe' .
    if ($LASTEXITCODE -ne 0) {
        throw "debug build failed with exit code $LASTEXITCODE"
    }

    Write-Host '=== Checking DLL imports on dist\MiniACS.exe ==='
    $dllLines = & 'C:\msys64\mingw64\bin\objdump.exe' -p 'dist\MiniACS.exe' | Select-String 'DLL Name:'
    $allowed = @(
        'ADVAPI32.dll','COMCTL32.dll','COMDLG32.dll','CRYPT32.dll','GDI32.dll',
        'IMM32.dll','KERNEL32.dll','msvcrt.dll','ole32.dll','OPENGL32.dll',
        'SHELL32.dll','USER32.dll','WINMM.dll','WS2_32.dll','dwmapi.dll',
        'SHLWAPI.dll','bcrypt.dll','IPHLPAPI.DLL','DNSAPI.dll','USERENV.dll',
        'ucrtbase.dll','api-ms-'
    )
    $bad = @()
    foreach ($line in $dllLines) {
        if ($line.Line -match 'DLL Name:\s+(\S+)') {
            $dll = $Matches[1]
            $ok = $false
            foreach ($a in $allowed) {
                if ($dll.Equals($a, [System.StringComparison]::OrdinalIgnoreCase) -or $dll.StartsWith($a, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $ok = $true
                    break
                }
            }
            if (-not $ok) {
                $bad += $dll
            } else {
                Write-Host "  [OK] $dll"
            }
        }
    }
    if ($bad.Count -gt 0) {
        throw ("Non-system DLL dependencies found in dist\MiniACS.exe: {0}" -f ($bad -join ', '))
    }

    if ($IncludeMesa) {
        & (Join-Path $PSScriptRoot 'fetch-mesa.ps1') -OutDir 'dist'
        if ($LASTEXITCODE -ne 0) {
            throw "fetch-mesa.ps1 failed with exit code $LASTEXITCODE"
        }
    }

    Write-Host '=== Writing dist\SHA256SUMS.txt ==='
    $hashes = @()
    $sumTargets = @('dist\MiniACS.exe', 'dist\MiniACS-debug.exe')
    foreach ($optDll in @('dist\opengl32.dll', 'dist\libgallium_wgl.dll', 'dist\dxil.dll')) {
        if (Test-Path -LiteralPath $optDll) {
            $sumTargets += $optDll
        }
    }
    foreach ($file in $sumTargets) {
        $h = Get-FileHash -LiteralPath $file -Algorithm SHA256
        $hashes += ("{0}  {1}" -f $h.Hash.ToLowerInvariant(), (Split-Path -Leaf $file))
    }
    Set-Content -LiteralPath 'dist\SHA256SUMS.txt' -Value $hashes -Encoding Ascii

    Write-Host 'Build and packaging verification complete.'
} finally {
    Pop-Location
}
