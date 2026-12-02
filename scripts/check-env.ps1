[CmdletBinding()]
param(
    [switch]$AllowHeadlessRDP
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'env.ps1')

$tmpDir = Join-Path $env:TEMP 'miniacs-envcheck'
if (Test-Path -LiteralPath $tmpDir) {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force
}
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

$results = @()
function Add-Result($name, $passed, $detail, $warnOnly = $false) {
    $status = if ($passed) { 'PASS' } elseif ($warnOnly) { 'WARN' } else { 'FAIL' }
    Write-Host ("[{0}] {1} - {2}" -f $status, $name, $detail)
    $script:results += [pscustomobject]@{ Test = $name; Passed = ($passed -or $warnOnly); Detail = $detail }
}

try {
    # 1. Minimal C program
    $cSrc = Join-Path $tmpDir 'hello.c'
    $cExe = Join-Path $tmpDir 'hello.exe'
    Set-Content -LiteralPath $cSrc -Value "#include <stdio.h>`nint main(void){ puts(""C_ENV_OK""); return 0; }" -Encoding Ascii
    & gcc $cSrc -o $cExe 2>&1 | Out-Null
    $cOut = if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $cExe)) { (& $cExe) -join '' } else { '' }
    Add-Result '1. Minimal C compile & run' ($cOut.Trim() -eq 'C_ENV_OK') "exit=$LASTEXITCODE out='$($cOut.Trim())'"

    # 2. Minimal Go program
    $goSrc = Join-Path $tmpDir 'hello.go'
    $goExe = Join-Path $tmpDir 'hello-go.exe'
    Set-Content -LiteralPath $goSrc -Value "package main`nimport ""fmt""`nfunc main(){ fmt.Println(""GO_ENV_OK"") }" -Encoding Ascii
    Push-Location -LiteralPath $tmpDir
    try {
        & go build -o $goExe $goSrc 2>&1 | Out-Null
        $goOut = if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $goExe)) { (& $goExe) -join '' } else { '' }
        Add-Result '2. Minimal Go compile & run' ($goOut.Trim() -eq 'GO_ENV_OK') "exit=$LASTEXITCODE out='$($goOut.Trim())'"
    } finally {
        Pop-Location
    }

    # 3. Minimal CGO program
    $cgoSrc = Join-Path $tmpDir 'cgo.go'
    $cgoExe = Join-Path $tmpDir 'cgo.exe'
    $cgoCode = @"
package main

/*
int add(int a, int b) { return a + b; }
*/
import "C"
import "fmt"

func main() {
    fmt.Printf("CGO_ENV_OK:%d\n", int(C.add(20, 22)))
}
"@
    Set-Content -LiteralPath $cgoSrc -Value $cgoCode -Encoding Ascii
    Push-Location -LiteralPath $tmpDir
    try {
        & go build -o $cgoExe $cgoSrc 2>&1 | Out-Null
        $cgoOut = if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $cgoExe)) { (& $cgoExe) -join '' } else { '' }
        Add-Result '3. Minimal CGO compile & run' ($cgoOut.Trim() -eq 'CGO_ENV_OK:42') "exit=$LASTEXITCODE out='$($cgoOut.Trim())'"
    } finally {
        Pop-Location
    }

    # 4. Minimal Fyne desktop application (built with -H windowsgui so console HWND is not mistaken for a GUI window)
    $fyneExe = Join-Path $tmpDir 'envcheck-fyne.exe'
    $fyneErr = Join-Path $tmpDir 'envcheck-fyne.err'
    Push-Location -LiteralPath $projectRoot
    try {
        & go build -ldflags "-H windowsgui" -o $fyneExe ./tools/envcheck-fyne 2>&1 | Out-Null
        $fyneBuilt = ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $fyneExe))
        Add-Result '4a. Minimal Fyne app compile' $fyneBuilt "build_exit=$LASTEXITCODE"

        $fyneOpened = $false
        $fyneDetail = 'build failed'
        if ($fyneBuilt) {
            $proc = Start-Process -FilePath $fyneExe -RedirectStandardError $fyneErr -PassThru
            Start-Sleep -Seconds 5
            $proc.Refresh()
            $hasWindow = (-not $proc.HasExited) -and ($proc.MainWindowHandle -ne [IntPtr]::Zero)
            $fyneOpened = $hasWindow
            $errText = ''
            if (Test-Path -LiteralPath $fyneErr) {
                $errText = (Get-Content -LiteralPath $fyneErr -Raw -ErrorAction SilentlyContinue)
            }
            $fyneDetail = "pid=$($proc.Id) exited=$($proc.HasExited) hwnd=$($proc.MainWindowHandle)"
            if ($errText -match 'WGL:.*OpenGL') {
                $fyneDetail += " (WGL OpenGL 2.0+ unavailable in current session '$($env:SESSIONNAME)')"
            }
            if (-not $proc.HasExited) {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            }
        }
        $isRDP = ($env:SESSIONNAME -like 'RDP-*') -or ($env:SESSIONNAME -eq '')
        $warnOnly = (-not $fyneOpened) -and $AllowHeadlessRDP -and $isRDP
        Add-Result '4b. Minimal Fyne app window open' $fyneOpened $fyneDetail $warnOnly
    } finally {
        Pop-Location
    }

    # 5. Windows AMD64 PE32+ executable check
    $peOk = $false
    $peDetail = 'missing'
    if (Test-Path -LiteralPath $fyneExe) {
        $fs = [System.IO.File]::OpenRead($fyneExe)
        try {
            $br = New-Object System.IO.BinaryReader($fs)
            $mz = $br.ReadUInt16()
            $fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
            $peOff = $br.ReadInt32()
            $fs.Seek($peOff, [System.IO.SeekOrigin]::Begin) | Out-Null
            $peSig = $br.ReadUInt32()
            $machine = $br.ReadUInt16()
            $fs.Seek($peOff + 24, [System.IO.SeekOrigin]::Begin) | Out-Null
            $optMagic = $br.ReadUInt16()
            $peOk = ($mz -eq 0x5A4D) -and ($peSig -eq 0x00004550) -and ($machine -eq 0x8664) -and ($optMagic -eq 0x020B)
            $peDetail = ("MZ=0x{0:X4} PE=0x{1:X8} Machine=0x{2:X4} OptMagic=0x{3:X4}" -f $mz, $peSig, $machine, $optMagic)
        } finally {
            $fs.Dispose()
        }
    }
    Add-Result '5. Windows AMD64 PE32+ executable' $peOk $peDetail
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$failed = @($results | Where-Object { -not $_.Passed })
if ($failed.Count -gt 0) {
    Write-Error ("Environment check failed ({0} of {1} checks failed)." -f $failed.Count, $results.Count)
    exit 1
}
Write-Host "Environment acceptance checks complete."
exit 0
