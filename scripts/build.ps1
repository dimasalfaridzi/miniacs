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

    New-Item -ItemType Directory -Path 'dist\win7' -Force | Out-Null

    Write-Host '=== Building release dist\win7\MiniACS.exe ==='
    & go build -trimpath -ldflags "-H windowsgui -s -w -X main.version=$Version -extldflags=-static" -o 'dist\win7\MiniACS.exe' .
    if ($LASTEXITCODE -ne 0) {
        throw "release build failed with exit code $LASTEXITCODE"
    }

    Write-Host '=== Building debug dist\win7\MiniACS-debug.exe ==='
    & go build -trimpath -ldflags "-s -w -X main.version=$Version -extldflags=-static" -o 'dist\win7\MiniACS-debug.exe' .
    if ($LASTEXITCODE -ne 0) {
        throw "debug build failed with exit code $LASTEXITCODE"
    }

    Write-Host '=== Building pure-Go CLI dist\win7\MiniACS-cli.exe ==='
    $prevCGO = $env:CGO_ENABLED
    try {
        $env:CGO_ENABLED = '0'
        & go build -trimpath -ldflags "-s -w -X main.version=$Version" -o 'dist\win7\MiniACS-cli.exe' ./cmd/miniacs-cli
        if ($LASTEXITCODE -ne 0) {
            throw "CLI build failed with exit code $LASTEXITCODE"
        }
    } finally {
        if ($null -eq $prevCGO) {
            Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
        } else {
            $env:CGO_ENABLED = $prevCGO
        }
    }

    Write-Host '=== Checking PE subsystem and DLL imports on dist\win7\MiniACS.exe ==='
    $objdumpCmd = Get-Command objdump.exe -ErrorAction SilentlyContinue
    if ($objdumpCmd) {
        $objdumpPath = $objdumpCmd.Source
    } elseif (Test-Path -LiteralPath 'C:\msys64\mingw64\bin\objdump.exe') {
        $objdumpPath = 'C:\msys64\mingw64\bin\objdump.exe'
    } else {
        throw 'objdump.exe not found in PATH or C:\msys64\mingw64\bin'
    }
    $peOut = & $objdumpPath -p 'dist\win7\MiniACS.exe'
    $subMatch = $peOut | Select-String 'MajorSubsystemVersion\s+(\d+)'
    if (-not $subMatch -or [int]$subMatch.Matches[0].Groups[1].Value -gt 6) {
        throw "Expected MajorSubsystemVersion <= 6 for Windows 7 compatibility, got: $subMatch"
    }
    Write-Host "  [OK] $($subMatch.Line.Trim())"
    $dllLines = $peOut | Select-String 'DLL Name:'
    $allowed = @(
        'ADVAPI32.dll','COMCTL32.dll','COMDLG32.dll','CRYPT32.dll','GDI32.dll',
        'IMM32.dll','KERNEL32.dll','msvcrt.dll','ole32.dll','OPENGL32.dll',
        'SHELL32.dll','USER32.dll','WINMM.dll','WS2_32.dll','dwmapi.dll',
        'SHLWAPI.dll','bcrypt.dll','IPHLPAPI.DLL','DNSAPI.dll','USERENV.dll',
        'ucrtbase.dll'
    )
    $bad = @()
    foreach ($line in $dllLines) {
        if ($line.Line -match 'DLL Name:\s+(\S+)') {
            $dll = $Matches[1]
            $ok = $false
            foreach ($a in $allowed) {
                if ($dll.Equals($a, [System.StringComparison]::OrdinalIgnoreCase)) {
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
        throw ("Non-Win7 or external DLL dependencies found in dist\win7\MiniACS.exe: {0}" -f ($bad -join ', '))
    }

    if ($IncludeMesa) {
        & (Join-Path $PSScriptRoot 'fetch-mesa.ps1') -OutDir 'dist\win7'
        if ($LASTEXITCODE -ne 0) {
            throw "fetch-mesa.ps1 failed with exit code $LASTEXITCODE"
        }
    }

    Write-Host '=== Writing dist\win7\SHA256SUMS.txt ==='
    $hashes = @()
    $sumTargets = @('dist\win7\MiniACS.exe', 'dist\win7\MiniACS-debug.exe', 'dist\win7\MiniACS-cli.exe')
    foreach ($optDll in @('dist\win7\opengl32.dll', 'dist\win7\libgallium_wgl.dll', 'dist\win7\dxil.dll')) {
        if (Test-Path -LiteralPath $optDll) {
            $sumTargets += $optDll
        }
    }
    foreach ($file in $sumTargets) {
        $h = Get-FileHash -LiteralPath $file -Algorithm SHA256
        $hashes += ("{0}  {1}" -f $h.Hash.ToLowerInvariant(), (Split-Path -Leaf $file))
    }
    Set-Content -LiteralPath 'dist\win7\SHA256SUMS.txt' -Value $hashes -Encoding Ascii

    Write-Host 'Build and packaging verification complete.'
} finally {
    Pop-Location
}
