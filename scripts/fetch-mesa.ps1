[CmdletBinding()]
param(
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) {
    $OutDir = Join-Path $projectRoot 'dist'
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$mesaVersion = '26.3.1'
$archiveName = "mesa3d-$mesaVersion-release-msvc.7z"
$downloadUrl = "https://github.com/pal1000/mesa-dist-win/releases/download/$mesaVersion/$archiveName"
$expectedSha = '64e84cf13d67dd354640bf443ed0445e6a83afd06a5729f0750b3744d633b3f1'

$sevenZip = Get-Command 7z -ErrorAction SilentlyContinue
if (-not $sevenZip) {
    throw '7z.exe is required to extract the Mesa3D .7z archive.'
}

$tmpDir = Join-Path $env:TEMP 'miniacs-mesa-fetch'
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
try {
    $arcPath = Join-Path $tmpDir $archiveName
    Write-Host "Downloading Mesa3D $mesaVersion ($archiveName)..."
    & curl.exe -fsSL --retry 3 -o $arcPath $downloadUrl
    if ($LASTEXITCODE -ne 0) {
        throw "curl failed downloading Mesa3D (exit=$LASTEXITCODE)"
    }

    $actualSha = (Get-FileHash -LiteralPath $arcPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha -ne $expectedSha) {
        throw "Mesa3D archive SHA256 mismatch: got $actualSha, expected $expectedSha"
    }

    $extDir = Join-Path $tmpDir 'extracted'
    & $sevenZip.Source x -y "-o$extDir" $arcPath 'x64\opengl32.dll' 'x64\libgallium_wgl.dll' 'x64\dxil.dll' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "7z extraction failed (exit=$LASTEXITCODE)"
    }

    foreach ($dll in @('opengl32.dll', 'libgallium_wgl.dll', 'dxil.dll')) {
        Copy-Item -LiteralPath (Join-Path $extDir "x64\$dll") -Destination (Join-Path $OutDir $dll) -Force
    }

    $notice = @"
Mesa3D for Windows (pal1000/mesa-dist-win)
Version: $mesaVersion ($archiveName, x64)
Archive SHA256: $expectedSha
Source: https://github.com/pal1000/mesa-dist-win/releases/tag/$mesaVersion
License: MIT / Khronos / SGI Free Software License B (https://docs.mesa3d.org/license.html)

Bundled files in dist\:
- opengl32.dll
- libgallium_wgl.dll
- dxil.dll

Purpose: Provides software/D3D12 OpenGL 2.0+ support when running MiniACS over
Windows Remote Desktop (Microsoft Remote Display Adapter exposes only OpenGL 1.1)
or on systems without a hardware OpenGL 2.0+ ICD.
Remove these three DLLs if you prefer hardware GPU OpenGL only.
"@
    Set-Content -LiteralPath (Join-Path $OutDir 'MESA3D-NOTICE.txt') -Value $notice -Encoding Ascii
    Write-Host "Mesa3D $mesaVersion DLLs staged in $OutDir."
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
