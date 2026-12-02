# MiniACS — Windows CPE Provisioning Utility

MiniACS is a lightweight, portable Windows AMD64 desktop utility for **offline TR-069/CWMP laboratory provisioning and diagnostics** of authorized CPE devices under the operator's administration.

It is **not** a production ACS replacement (such as GenieACS) and does **not** implement NAT, Internet Connection Sharing, routing, or external DNS forwarding.

## Features

- **Isolated Network Services**: Windows adapter enumeration & isolation validation (`netsh` static IPv4 + `recovery.json` + scoped temporary firewall rules), isolated DHCPv4 server (with TR-069 Option 43 & Option 125), and local authoritative UDP/TCP DNS responder.
- **CWMP / TR-069 Server**: SOAP 1.1 envelope parsing/serialization across `cwmp-1-0` through `cwmp-1-4`, `Inform`, `GetRPCMethods`, `GetParameterNames`, `GetParameterValues`, `SetParameterValues`, `TransferComplete`, cookie + IP-fallback session tracking, and timeout reaper.
- **Safety & Security**: Defaults to read-only **Monitor mode**; requires explicit switch to **Provisioning mode**, change preview, and operator authorization confirmation before write RPCs; encrypts saved profile passwords with Windows **DPAPI**; centrally redacts credentials and strips HTTP `Authorization` headers across logs, device cache, and SOAP Inspector.
- **Desktop GUI**: Compact 9-tab Fyne v2 interface (`Dashboard`, `Network`, `DHCP`, `DNS`, `Devices`, `Provisioning`, `CWMP Inspector`, `Logs`, `Settings`) with light/dark/system themes.

## Building & Testing from Source

Requires Go 1.26+/1.27+ (Windows AMD64) and MSYS2 MinGW-w64 (`C:\msys64\mingw64\bin`). Scripts in `scripts/` automatically prepend `C:\msys64\mingw64\bin` for the build process to prevent `libwinpthread-1.dll` shadowing (see [docs/ENVIRONMENT.md](docs/ENVIRONMENT.md)).

```powershell
Set-Location -LiteralPath 'D:\##KLCBS-DEV##\miniacs'
.\scripts\check-env.ps1
.\scripts\test.ps1 -Race
.\scripts\build.ps1 -Version 1.0.0 -IncludeMesa
```

Release artifacts are written to `dist\MiniACS.exe`, `dist\MiniACS-debug.exe`, `dist\SHA256SUMS.txt`, and (when `-IncludeMesa` is used) the portable Mesa3D 26.3.1 OpenGL DLLs (`opengl32.dll`, `libgallium_wgl.dll`, `dxil.dll`, `MESA3D-NOTICE.txt`) for Windows Remote Desktop compatibility.

## Documentation

- [Environment Diagnosis & Repair](docs/ENVIRONMENT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Protocol Reference](docs/PROTOCOL.md)
- [Security Design](docs/SECURITY.md)
- [User Guide & Network Recovery](docs/USER-GUIDE.md)
- [Changelog](CHANGELOG.md)

## Status Summary

- **Implemented & Tested**: Core services, CWMP/SOAP engine, DPAPI config, redaction, synthetic CPE simulator, Controller end-to-end loopback test, integration & race tests, Fyne GUI smoke test, standalone static Windows AMD64 packaging (`MiniACS.exe` importing only Windows system DLLs), and live GUI window launch in RDP via bundled Mesa3D 26.3.1 OpenGL.
- **Implemented, Needs Hardware Validation**: Elevated `netsh` interface apply/restore, Windows Firewall rule creation/cleanup, live Ethernet DHCP broadcast & physical CPE provisioning.
- **Not Implemented**: Connection Request client (`ACS -> CPE`), `Reboot`/`Download` RPCs, TLS/HTTPS ACS listener, IPv6.
