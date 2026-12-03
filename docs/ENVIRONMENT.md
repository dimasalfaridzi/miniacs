# Development Environment Diagnosis & Repair (`docs/ENVIRONMENT.md`)

## 1. Observed Toolchain Versions (Baseline)

| Component | Version / Detail | Path |
|---|---|---|
| OS | Windows 10/11 AMD64 (PowerShell 5.1.26100.9818) | — |
| Go | `go1.27.4 windows/amd64` | `C:\Program Files\Go\bin\go.exe` |
| MSYS2 MinGW-w64 GCC | `16.2.0 (Rev7, Built by MSYS2 project)`, target `x86_64-w64-mingw32` | `C:\msys64\mingw64\bin\gcc.exe`, `g++.exe` |
| MSYS2 Packages | `mingw-w64-x86_64-gcc 16.2.0-7`, `mingw-w64-x86_64-winpthreads 14.0.0.r770.g7e515116e-1` | `C:\msys64\mingw64` |
| Fyne CLI | `v1.7.5` | `C:\Users\dimas\go\bin\fyne.exe` |
| Git | `2.49.0.windows.1` | `C:\Users\dimas\scoop\shims\git.exe` |
| CGO env | `CGO_ENABLED=1`, `CC=gcc`, `CXX=g++`, `GOOS=windows`, `GOARCH=amd64` | — |

## 2. Symptoms

1. `go run fyne.io/demo@latest` failed with:
   `runtime/cgo: C:\Program Files\Go\pkg\tool\windows_amd64\cgo.exe: exit status 2`
2. Standalone C compilation `gcc t.c -o t.exe` exited with code `1` without producing an executable.
3. `gcc -v` stopped immediately after invoking `C:\msys64\mingw64\lib\gcc\x86_64-w64-mingw32\16.2.0\cc1.exe`, before reaching `as.exe` or `ld.exe`.

## 3. Diagnostic Evidence & Confirmed Root Cause

1. **Direct execution of `cc1.exe`**:
   Running `C:\msys64\mingw64\lib\gcc\x86_64-w64-mingw32\16.2.0\cc1.exe --version` exited with **`-1073741511` (`0xC0000139`, `STATUS_ENTRYPOINT_NOT_FOUND`)**, indicating a DLL entry-point mismatch at process startup.
2. **PE import inspection (`objdump -p cc1.exe`)**:
   `cc1.exe` imports the following symbols from `libwinpthread-1.dll`:
   - `clock_gettime64`
   - `pthread_cond_broadcast`
   - `pthread_cond_wait`
   - `pthread_mutex_destroy`
   - `pthread_mutex_init`
   - `pthread_mutex_lock`
   - `pthread_mutex_unlock`
   - `pthread_once`
3. **PATH search order & DLL shadowing**:
   Inspecting `$env:PATH` showed `C:\msys64\mingw64\bin` at the **very end** of `PATH`, preceded by third-party directories containing older copies of `libwinpthread-1.dll`:
   - `C:\WSJT\wsjtx\bin\libwinpthread-1.dll` (`52,224` bytes, modified `2025-02-05`, `270` exports) — exports `clock_gettime`, **does not export `clock_gettime64`**.
   - `C:\JTDX64\159-32A\bin\libwinpthread-1.dll` (`52,224` bytes, modified `2022-03-01`).
   - `C:\msys64\mingw64\bin\libwinpthread-1.dll` (`71,775` bytes, modified `2026-12-02`, `316` exports) — exports `clock_gettime`, `clock_gettime32`, and `clock_gettime64`.
   - Other `PATH` directories inspected: `C:\Program Files\MariaDB 11.8\bin\zlib1.dll` (different name from `libz-1.dll`), `C:\Users\dimas\AppData\Roaming\DevCon` (`devcon.exe` only).
   Because `cc1.exe` lives in `lib\gcc\x86_64-w64-mingw32\16.2.0\` rather than `C:\msys64\mingw64\bin`, Windows DLL search falls back to `PATH` and loads `C:\WSJT\wsjtx\bin\libwinpthread-1.dll` instead of MSYS2's `libwinpthread-1.dll`, failing with `0xC0000139` when resolving `clock_gettime64`.
4. **MSYS2 package integrity, shell test, & Windows logs**:
   - `pacman -Qk` reported `0 missing files` across `mingw-w64-x86_64-gcc` (1163 files), `mingw-w64-x86_64-libwinpthread` (7 files), and `mingw-w64-x86_64-winpthreads` (18 files).
   - Inside the MSYS2 `MINGW64` environment (where `/mingw64/bin` precedes Windows `PATH`), `gcc` compiled and executed a test binary cleanly (`MSYS2_MINGW64_OK`).
   - Application Event Logs (IDs `1000`/`1001`) and Windows Defender threat detections (`Get-MpThreatDetection`) showed no toolchain-related (`cc1.exe` or `gcc.exe`) events.
   - No MSYS2 packages were corrupted or reinstalled, and GCC 16.2.0 itself was not the cause.

## 4. Applied Fix (Process-Scoped) & Verification

- **Project build/test scripts (`scripts/env.ps1`)** prepend `C:\msys64\mingw64\bin` to `PATH` for the active process only and set `CGO_ENABLED=1`, `CC=gcc`, `CXX=g++`, `GOOS=windows`, `GOARCH=amd64`.
- **Static linking for release artifacts**: MiniACS builds pass `-extldflags=-static` so the resulting `MiniACS.exe` has **zero dependency on `libwinpthread-1.dll` / `libgcc` / `libstdc++`** and is unaffected by `PATH` shadowing on end-user systems.
- **Persistent system PATH**: Persistent user/machine environment variables were **not** modified automatically. Once approved, moving `C:\msys64\mingw64\bin` ahead of `C:\WSJT\wsjtx\bin` and `C:\JTDX64\159-32A\bin` in the machine/user `PATH` resolves the issue globally without affecting WSJT-X or JTDX (which load DLLs from their own application directories).

## 5. Acceptance Tests

Verified via `scripts/check-env.ps1`:
1. Minimal C program compiles with `gcc` and runs (`C_ENV_OK`).
2. Minimal Go program compiles and runs (`GO_ENV_OK`).
3. Minimal CGO program compiles and runs (`CGO_ENV_OK:42`).
4. Minimal Fyne v2 desktop application compiles (`-H windowsgui`). Note on **Remote Desktop (RDP) OpenGL**: during verification, the active session (`rdp-tcp#0`) used `Microsoft Remote Display Adapter`, which exposes only OpenGL 1.1 GDI Generic, while the host's `AMD Radeon RX 6600 XT` (`32.0.21045.29003`) was bound to the local console session. Because Fyne v2/GLFW requires OpenGL 2.0+, running Fyne without an OpenGL 2.0+ ICD fails with `APIUnavailable: WGL: The driver does not appear to support OpenGL`. To solve this portably in `dist\`, MiniACS bundles **Mesa3D 26.3.1 (x64)** (`opengl32.dll`, `libgallium_wgl.dll`, `dxil.dll` from `pal1000/mesa-dist-win`, built via `scripts/build.ps1 -IncludeMesa`), which was verified to launch live `MiniACS.exe` and `MiniACS-debug.exe` GUI windows (`hwnd=527208` / `hwnd=2031718`) inside `rdp-tcp#0` without `C:\msys64` on `PATH`. Pass `-AllowHeadlessRDP` to `scripts/check-env.ps1` when running the standalone compiler envcheck over RDP without Mesa3D.
5. Resulting executable is a valid Windows AMD64 PE32+ binary (`Machine=0x8664`, `OptMagic=0x020B`).

## 6. Automated Testing Environment Note

- Pure unit tests (`config`, `cwmp`, `device`, `logging`, `network`, `provision`, `queue`, `security`, `gui`) run cleanly inside the restricted sandbox.
- Socket-based loopback tests (`internal/dhcp`, `internal/dns`, `tests/integration`, and `scripts/test.ps1`) require network loopback sockets and must be run outside the restricted sandbox (or in a normal Windows PowerShell session).

## 7. Windows 7 SP1 x64 Branch (`win7`)

- Go 1.21+ dropped Windows 7 support (`MajorSubsystemVersion 10` and Windows 10 runtime imports).
- The `win7` branch uses **Go 1.20.14** (`%USERPROFILE%\sdk\go1.20.14\bin`) prepended by `scripts/env.ps1`, alongside **Fyne v2.4.5**, `miekg/dns v1.1.58`, `insomniacslk/dhcp v0.0.0-20240227161007-c728f5dd21c8`, and `golang.org/x/sys v0.18.0`.
- Outputs are placed in `dist\win7\` with PE `MajorSubsystemVersion 6` and Windows 7 `<supportedOS>` manifest entries.


