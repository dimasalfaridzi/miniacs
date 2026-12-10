# MiniACS

**MiniACS** is a lightweight, portable Windows (AMD64) desktop utility for **offline TR-069 / CWMP CPE laboratory provisioning and diagnostics** of authorized equipment under the operator's administration.

> **Scope Notice**: MiniACS is an isolated offline lab bench utility. It does **not** implement NAT, Internet Connection Sharing (ICS), IP routing, or external DNS forwarding.

---

## Key Features

- **Isolated Network Services**:
  - Windows network adapter enumeration and strict isolation validation (blocks interfaces with default gateways or overlapping subnets; saves `recovery.json` for automatic `netsh` IPv4 and temporary firewall cleanup).
  - Built-in isolated DHCPv4 server with TR-069 Option 43 and Option 125 support.
  - Local authoritative UDP/TCP DNS responder (with custom `A` records, query diagnostics, Catch-All DNS, and opt-in Upstream DNS forwarding).
- **Lab WAN Simulation & Selective TCP Proxy**:
  - **Offline NTP Server (`UDP 123`)** and **Offline ICMP Ping Responder** (`8.8.8.8`, `1.1.1.1`, etc. via lazily loaded Npcap when installed) to unblock WAN-watchdog CPEs offline.
  - Opt-in **Selective TCP Passthrough Proxy** (`Listen Port -> host:port`) without Windows ICS or OS routing changes.
- **Client Port Detection**:
  - Passive Winsock2 (`SIO_RCVALL`) all-port TCP/UDP/ICMP sniffer + configurable TCP port/range probe listeners (`8000-8090`, etc.) with HTTP URL path / TLS SNI peeking, optional HTTP `200`/`204` connectivity-check replies, live binding progress bar, verbose logging, and one-click Apply to ACS Listen Port.
- **TR-069 / CWMP ACS Engine (`cwmp-1-0` through `cwmp-1-4`)**:
  - Full RPC support: `Inform`, `GetRPCMethods`, `GetParameterNames`, `GetParameterValues`, `SetParameterValues` (with `xsi:type` parsing and prefill), `AddObject`, `DeleteObject`, `Reboot`, `FactoryReset`, `Download` (token-scoped isolated `/files/` HTTP staging), and `TransferComplete`.
  - Outbound HTTP Connection Request (**Summon**) client supporting RFC 2617/7616 Digest (`MD5`, `SHA-256`) and Basic auth scoped strictly to the isolated provisioning subnet.
- **GenieACS-Style Workflow**:
  - **Auto-Discover Tree** & **Auto-Summon**: Automatically discovers the full parameter tree (`GPN` + `GPV`) on first `Inform`/boot and triggers debounced Connection Requests when tasks are queued (both configurable in **Settings**).
  - **Write-Only Password Handling & DPAPI Creds**: Properly displays `(empty / write-only)` when CPEs return empty strings for password parameters per TR-069 specs, retains known secrets pushed via `SetParameterValues`, and stores per-device and default Connection Request credentials using **Windows DPAPI**.
- **Responsive Multi-DPI Desktop UI**:
  - 11-tab Fyne v2 interface (`Dashboard`, `Network`, `DHCP`, `DNS`, `Port Detector`, `WAN & Proxy`, `Devices`, `Provisioning`, `CWMP Inspector`, `Logs`, `Settings`) with `light` / `dark` / `system` themes and configurable **UI Scale** (`85%`–`150%`, plus `FYNE_SCALE` env override).
  - Inline master/detail **Device Workspace** (`Parameters` with per-row Refresh / Edit / `+` / `−` action icons, `Connection & Actions`, `Tasks & Faults`, `Overview`) and bottom live status bar.
- **Safety & Security**:
  - Starts in read-only **Monitor Mode** by default; configuration-changing RPCs require explicit switch to **Provisioning Mode** and confirmation.
  - Centrally redacts sensitive values and HTTP `Authorization` headers across structured logs and the SOAP Inspector, with an opt-in **Show Sensitive Values** UI toggle.

---

## Quick Start (Prebuilt Release)

1. Download or build the release binaries (`dist\win7\MiniACS.exe` for Windows 7 SP1–11, or `dist\MiniACS.exe` on `master` for Windows 10/11).
2. Run `MiniACS.exe` (or `MiniACS-debug.exe -debug` for console output).
   - Portable builds include **Mesa3D 26.3.1** (`opengl32.dll`, `libgallium_wgl.dll`, `dxil.dll`) so the GUI renders cleanly even over Windows Remote Desktop (`Microsoft Remote Display Adapter`) or systems with OpenGL 1.1 drivers.
3. Open the **Network** tab, select an isolated Ethernet adapter connected to your lab CPE (or `Loopback (test mode)` with the built-in simulator), verify **Isolation Check** passes, and start services from **Dashboard**.

---

## Building from Source

### Branches

| Branch | Target OS | Toolchain | Output Directory |
| :--- | :--- | :--- | :--- |
| **`win7`** *(current)* | Windows 7 SP1 – Windows 11 (x64) | Go 1.20.14 + Fyne v2.4.5 | `dist\win7\` |
| **`master`** | Windows 10 / 11 (x64) | Go 1.27+ + Fyne v2.8+ | `dist\` |

### Prerequisites

- **Go 1.20.14** (for `win7` branch builds targeting Windows 7+ PE subsystem `6`)
- **MSYS2 / MinGW-w64** (`gcc` on `PATH` for CGO / Fyne builds)
- Optional: `curl` and `7z` (used by `scripts\fetch-mesa.ps1` when `-IncludeMesa` is passed)

### Clone, Test & Build (PowerShell)

```powershell
git clone -b win7 https://github.com/dimasalfaridzi/miniACS.git
cd miniACS

# Run gofmt, go vet, and full test suite (with race detector)
.\scripts\test.ps1 -Race

# Build standalone static executables (dist\win7\MiniACS.exe + MiniACS-debug.exe)
.\scripts\build.ps1 -Version 1.6.0-win7 -IncludeMesa
```

---

## Synthetic CPE Simulator

You can test MiniACS end-to-end without physical hardware using the included TR-069 simulator (`Loopback (test mode)` with DHCP disabled):

```powershell
go run ./tests/simulator/cmd/cpesim -url http://127.0.0.1:7547/ -model tr181 -serial LAB-SIM-01
```

---

## Documentation

- [User Guide & Network Recovery](docs/USER-GUIDE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Protocol Reference](docs/PROTOCOL.md)
- [Security Design](docs/SECURITY.md)
- [Environment Setup](docs/ENVIRONMENT.md)
- [Changelog](CHANGELOG.md)

---

## Project Status

- **Implemented & Tested**: Isolated DHCPv4/DNS/CWMP services, full TR-069 RPC suite (`GPN`, `GPV`, `SPV`, `AddObject`, `DeleteObject`, `Reboot`, `FactoryReset`, `Download`), Connection Request (`MD5`/`SHA-256` Digest & Basic), DPAPI profile & Connection Request credentials, inline GenieACS-style Device Workspace, multi-DPI UI scaling, synthetic CPE simulator, integration & race tests, and standalone static Windows 7+ AMD64 packaging.
- **Needs Physical Hardware Validation**: Elevated `netsh` adapter static IPv4 apply/restore, Windows Firewall rule lifecycle, live Ethernet DHCP broadcast & physical CPE Connection Request / tree discovery timing, and HiDPI / low-resolution rendering on physical Windows 7 machines.
- **Not Implemented**: TLS/HTTPS ACS listener, IPv6.

---

## Credits & Acknowledgments

MiniACS is built with and inspired by these open-source projects:

- **[Go](https://go.dev/)** — Programming language, concurrency runtime, and standard library powering MiniACS.
- **[GenieACS](https://github.com/genieacs/genieacs)** — Inspiration for the Device Workspace UX, per-parameter actions, auto-discovery, and auto-summon workflow.
- **[Fyne](https://github.com/fyne-io/fyne)** — Cross-platform desktop GUI toolkit in Go.
- **[miekg/dns](https://github.com/miekg/dns)** — Local authoritative UDP/TCP DNS responder.
- **[insomniacslk/dhcp](https://github.com/insomniacslk/dhcp)** — Isolated DHCPv4 server and TR-069 Option 43/125 support.
- **[Mesa3D](https://www.mesa3d.org/) & [pal1000/mesa-dist-win](https://github.com/pal1000/mesa-dist-win)** — Portable Windows OpenGL builds enabling RDP and legacy-GPU compatibility.
- **[goversioninfo](https://github.com/josephspurrier/goversioninfo)** — Windows executable icon, manifest, and version-info embedding.
- **[golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys)** — Windows API bindings (DPAPI, adapter enumeration, UAC elevation).
