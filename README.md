# MiniACS — Windows CPE Provisioning Utility

MiniACS is a lightweight, portable Windows AMD64 desktop utility for **offline TR-069/CWMP laboratory provisioning and diagnostics** of authorized CPE devices under the operator's administration.

It is **not** a production ACS replacement (such as GenieACS) and does **not** implement NAT, Internet Connection Sharing, routing, or external DNS forwarding.

## Features

- **Isolated Network Services**: Windows adapter enumeration & isolation validation (`netsh` static IPv4 + `recovery.json` + scoped temporary firewall rules), isolated DHCPv4 server (with TR-069 Option 43 & Option 125), and local authoritative UDP/TCP DNS responder.
- **CWMP / TR-069 Server**: SOAP 1.1 envelope parsing/serialization across `cwmp-1-0` through `cwmp-1-4`, `Inform`, `GetRPCMethods`, `GetParameterNames`, `GetParameterValues`, `SetParameterValues`, `AddObject`, `DeleteObject`, `Reboot`, `FactoryReset`, `Download` (token-scoped `/files/`), `TransferComplete`, HTTP Digest/Basic Connection Request ("Summon"), cookie + IP-fallback session tracking, and timeout reaper.
- **GenieACS-Style Workflow**: Automatic tree discovery on first Inform/boot, debounced auto-summon when operator tasks are queued, per-row refresh/edit/+/− actions, DPAPI-protected Connection Request credential storage, and write-only TR-069 password handling.
- **Safety & Security**: Defaults to read-only **Monitor mode**; requires explicit switch to **Provisioning mode**, change preview, and operator authorization confirmation before write RPCs; encrypts saved profile and Connection Request passwords with Windows **DPAPI**; centrally redacts credentials and strips HTTP `Authorization` headers across logs, device cache, and SOAP Inspector.
- **Responsive Desktop GUI**: Compact 9-tab Fyne v2 interface (`Dashboard`, `Network`, `DHCP`, `DNS`, `Devices`, `Provisioning`, `CWMP Inspector`, `Logs`, `Settings`) with light/dark/system themes, configurable **UI Scale** (`85%`–`150%` or `FYNE_SCALE`), inline Device Workspace, and bottom status bar.

## Building & Testing from Source (Windows 7 Branch)

This `win7` branch targets **Windows 7 SP1, 8.1, 10, and 11 (AMD64)** using **Go 1.20.14** and **Fyne v2.4.5** (`master` remains on Go 1.27.4 / Fyne v2.8.3).

Requires Go 1.20.14 (`go1.20.14 download`), MSYS2 MinGW-w64 (`C:\msys64\mingw64\bin`), and `scripts\env.ps1` (which automatically prepends `C:\msys64\mingw64\bin` and Go 1.20.14 for the build process).

```powershell
Set-Location -LiteralPath 'D:\##KLCBS-DEV##\miniacs'
.\scripts\test.ps1 -Race
.\scripts\build.ps1 -Version 1.4.0-win7 -IncludeMesa
```

Release artifacts for Windows 7+ are written to `dist\win7\MiniACS.exe`, `dist\win7\MiniACS-debug.exe`, `dist\win7\SHA256SUMS.txt`, and (when `-IncludeMesa` is used) the portable Mesa3D 26.3.1 OpenGL DLLs (`opengl32.dll`, `libgallium_wgl.dll`, `dxil.dll`, `MESA3D-NOTICE.txt`).

## Documentation

- [Environment Diagnosis & Repair](docs/ENVIRONMENT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Protocol Reference](docs/PROTOCOL.md)
- [Security Design](docs/SECURITY.md)
- [User Guide & Network Recovery](docs/USER-GUIDE.md)
- [Changelog](CHANGELOG.md)

## Status Summary

- **Implemented & Tested**: Core services, CWMP/SOAP engine, Connection Request (`MD5`/`SHA-256` Digest & Basic), `AddObject`/`DeleteObject`/`Reboot`/`FactoryReset`/`Download` RPCs, DPAPI config & Connection Request creds, redaction, synthetic CPE simulator, Controller end-to-end loopback test, integration & race tests, Fyne GUI MinSize & smoke tests, standalone static Windows AMD64 packaging (`MiniACS.exe` importing only Windows system DLLs), and live GUI window launch in RDP via bundled Mesa3D 26.3.1 OpenGL.
- **Implemented, Needs Hardware Validation**: Elevated `netsh` interface apply/restore, Windows Firewall rule creation/cleanup, live Ethernet DHCP broadcast & physical CPE provisioning (e.g. Connection Request push/summon, full tree auto-discover, and HiDPI/Win7 display layout on hardware).
- **Not Implemented**: TLS/HTTPS ACS listener, IPv6.
