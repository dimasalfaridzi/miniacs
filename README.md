# MiniACS

**MiniACS** is a lightweight, portable cross-platform (**Windows 7 SP1–11**, **Linux**, and **macOS**) GUI & CLI utility for **offline TR-069 (CWMP) and TR-369 (USP) CPE laboratory provisioning and diagnostics** of authorized equipment under the operator's administration.

> **Scope Notice**: MiniACS is an isolated offline lab bench utility. It does **not** implement NAT, Internet Connection Sharing (ICS), IP routing, or external DNS forwarding.

---

## Key Features

- **Dual GUI & Headless CLI Mode**:
  - Run the desktop UI (`MiniACS`) or switch into interactive/headless CLI mode via `-cli`, `-no-prompt`, `-list-adapters`, `-json`, and runtime overrides (`-iface`, `-ip`, `-mask`, `-dhcp`, `-dns`, `-acs`, `-usp`, `-labnet`, `-portdetect`).
  - Automatically falls back to CLI mode on Linux systems without `DISPLAY` or `WAYLAND_DISPLAY`.
  - Includes a pure-Go (`CGO_ENABLED=0`) `miniacs-cli` binary with zero OpenGL/X11/GUI dependencies for SSH servers, containers, and embedded hosts.
- **Isolated Network Services**:
  - Cross-platform network adapter enumeration (Windows `iphlpapi`/`netsh`, Linux Netlink + `/proc/net/route` + `ip`, macOS BSD/`netstat`/`ifconfig`) and strict isolation validation (blocks interfaces with default gateways or overlapping subnets; saves `recovery.json` for automatic IPv4 and Windows firewall cleanup).
  - Built-in isolated DHCPv4 server with TR-069 Option 43, Option 124/125 parsing, and **TR-369 USP DHCP Option 125** advertisement (Enterprise `3561`, sub-options `25`, `26`, `29`).
  - Local authoritative UDP/TCP DNS responder (with custom `A` records, query diagnostics, Catch-All DNS, **USP DNS-SD** `_usp-ctr-{ws,mqtt,stomp}._tcp` `PTR`/`SRV`/`TXT` records, and opt-in Upstream DNS forwarding).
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
- **TR-369 USP Controller & TR-469 Quick Check (`internal/usp`)**:
  - Zero-dependency pure-Go Protobuf engine (`usp-record-1-3` / `usp-msg-1-3`) with **WebSocket** (`v1.usp` / `v1.usp.bbf.org`), **Built-in MQTT 3.1.1 & 5.0 Broker** (plus external broker mode), and **STOMP 1.2** MTPs.
  - Optional TLS (`wss://`, `mqtts://`, `stomp+tls`) supporting auto-generated Lab Root CA/SAN certificates or operator-loaded custom `.pem`/`.crt`/`.key` certificates and mTLS.
  - Real-time TR-181 `GetSupportedDM`, `Get`, `GetInstances`, `Set`, `Add`, `Delete`, `Operate`, `Notify` (`Boot!`/`OnBoardRequest`), plus an interactive **TR-469 Quick Check** diagnostic runner in the Device Workspace.
- **Responsive Multi-DPI Desktop UI**:
  - 12-tab Fyne v2 interface (`Dashboard`, `Network`, `DHCP`, `DNS`, `Port Detector`, `WAN & Proxy`, `USP (TR-369)`, `Devices`, `Provisioning`, `Inspector`, `Logs`, `Settings`) with `light` / `dark` / `system` themes and configurable **UI Scale** (`85%`–`150%`, plus `FYNE_SCALE` env override).
  - Inline master/detail **Device Workspace** (`Parameters` with per-row Refresh / Edit / `+` / `−` action icons, `Connection & Actions`, `Tasks & Faults`, `Overview`) and bottom live status bar.
- **Safety & Security**:
  - Starts in read-only **Monitor Mode** by default; configuration-changing RPCs require explicit switch to **Provisioning Mode** and confirmation.
  - Centrally redacts sensitive values and HTTP `Authorization` headers across structured logs and the SOAP Inspector, with an opt-in **Show Sensitive Values** UI toggle.

---

## Quick Start (Prebuilt Release)

1. Download or build the binaries for your OS (`dist\win7\MiniACS.exe` / `MiniACS-cli.exe` on Windows 7 SP1–11, or Linux/macOS builds).
2. Run `MiniACS` for desktop GUI (or `MiniACS-debug.exe -debug` on Windows for console output).
   - Portable Windows builds include **Mesa3D 26.3.1** (`opengl32.dll`, `libgallium_wgl.dll`, `dxil.dll`) so the GUI renders cleanly even over Windows Remote Desktop (`Microsoft Remote Display Adapter`) or systems with OpenGL 1.1 drivers.
3. Or use CLI / headless mode on any OS (use `miniacs-cli`, or `MiniACS -cli`):

```bash
# List detected network interfaces as JSON
miniacs-cli -list-adapters -json

# Start ACS + DHCP + DNS on eth1 interactively (or add -no-prompt for daemons)
sudo ./miniacs-cli -iface eth1 -ip 192.168.77.1 -mask 255.255.255.0 -dhcp -dns -acs -usp

# Quick loopback test without elevated privileges (DHCP off)
miniacs-cli -iface loopback -acs -usp
```

4. On Linux, bind privileged ports (`53`, `67`, `80`) / raw sockets (`AF_PACKET`) either with `sudo` or `sudo setcap cap_net_admin,cap_net_raw,cap_net_bind_service+eip ./miniacs-cli`. On macOS, run with `sudo` when binding ports `<1024` or assigning static interface IPs.
5. In GUI or CLI, select an isolated Ethernet adapter connected to your lab CPE (or `Loopback (test mode)` with the built-in simulator), verify **Isolation Check** passes, and start services.

---

## Building from Source

### Branches

| Branch | Target OS | Toolchain | Output Directory |
| :--- | :--- | :--- | :--- |
| **`win7`** *(current)* | Windows 7 SP1–11 (x64), Linux (x64/arm64), macOS (arm64/x64) | Go 1.20.14 + Fyne v2.4.5 (+ `CGO_ENABLED=0` for `miniacs-cli`) | `dist\win7\` / `dist\<os>-<arch>\` |
| **`master`** | Windows 10 / 11 (x64) | Go 1.27+ + Fyne v2.8+ | `dist\` |

### Prerequisites

- **Go 1.20.14** (for `win7` branch builds)
- **Windows GUI**: MSYS2 / MinGW-w64 (`gcc` on `PATH` for CGO / Fyne builds); optional `curl` and `7z` for `-IncludeMesa`
- **Linux GUI**: `libgl1-mesa-dev` and `xorg-dev` (`miniacs-cli` needs no C libraries and compiles with `CGO_ENABLED=0`)
- **macOS GUI**: Xcode Command Line Tools (`miniacs-cli` compiles with `CGO_ENABLED=0`)

### Clone, Test & Build (PowerShell / Bash)

```powershell
git clone -b win7 https://github.com/dimasalfaridzi/miniACS.git
cd miniACS

# Run gofmt, go vet, and full test suite (with race detector)
.\scripts\test.ps1 -Race

# Build Windows 7+ static executables (dist\win7\MiniACS.exe, MiniACS-debug.exe, MiniACS-cli.exe)
.\scripts\build.ps1 -Version 1.8.0-win7 -IncludeMesa
```

```bash
# On Linux or macOS (builds dist/<os>-<arch>/MiniACS + miniacs-cli; pass --cli-only to skip Fyne)
./scripts/build-unix.sh 1.8.0-win7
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

- **Implemented & Tested**: Cross-platform builds (Windows 7+ AMD64, Linux amd64/arm64, macOS arm64/amd64), Dual GUI + CLI/REPL mode (`-cli`, `-list-adapters`, `-json`, `-no-prompt`, pure-Go `miniacs-cli`), isolated DHCPv4/DNS/CWMP/USP services, full TR-069 RPC suite (`GPN`, `GPV`, `SPV`, `AddObject`, `DeleteObject`, `Reboot`, `FactoryReset`, `Download`), TR-369 USP Controller (WebSocket, built-in/external MQTT 3.1.1 & 5.0, STOMP 1.2, auto/custom TLS, `GetSupportedDM`/`Get`/`Set`/`Add`/`Delete`/`Operate`, TR-469 Quick Check), DHCP Option 125 & DNS-SD discovery, Connection Request (`MD5`/`SHA-256` Digest & Basic), DPAPI / AES-256-GCM credentials, inline GenieACS-style Device Workspace, multi-DPI UI scaling, synthetic CWMP & USP simulators, and integration/race tests.
- **Needs Physical Hardware Validation**: Elevated NIC static IPv4 apply/restore and firewall rules (`netsh` on Windows, `ip`/`ifconfig` on Linux/macOS), Linux `AF_PACKET` raw sniffer / ICMP responder on physical CPEs, live Ethernet DHCP broadcast & physical CWMP/USP CPE sessions, and HiDPI / low-resolution rendering on physical Windows 7 / Linux / macOS displays.
- **Not Implemented**: TLS/HTTPS CWMP ACS listener (TLS is implemented for TR-369 USP listeners), IPv6.

---

## Credits & Acknowledgments

MiniACS is built with and inspired by these open-source projects:

- **[Go](https://go.dev/)** — Programming language, concurrency runtime, and standard library powering MiniACS.
- **[GenieACS](https://github.com/genieacs/genieacs)** — Inspiration for the Device Workspace UX, per-parameter actions, auto-discovery, and auto-summon workflow.
- **[Broadband Forum USP / OB-USP-Agent (`obuspa`)](https://github.com/BroadbandForum/obuspa)** — TR-369 / TP-469 specifications, Protobuf schemas, and WebSocket/MQTT/STOMP interoperability reference.
- **[Fyne](https://github.com/fyne-io/fyne)** — Cross-platform desktop GUI toolkit in Go.
- **[miekg/dns](https://github.com/miekg/dns)** — Local authoritative UDP/TCP DNS responder.
- **[insomniacslk/dhcp](https://github.com/insomniacslk/dhcp)** — Isolated DHCPv4 server and TR-069 Option 43/125 support.
- **[Mesa3D](https://www.mesa3d.org/) & [pal1000/mesa-dist-win](https://github.com/pal1000/mesa-dist-win)** — Portable Windows OpenGL builds enabling RDP and legacy-GPU compatibility.
- **[goversioninfo](https://github.com/josephspurrier/goversioninfo)** — Windows executable icon, manifest, and version-info embedding.
- **[golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys)** — OS syscall bindings (Windows DPAPI / adapter enumeration / UAC elevation; Linux/macOS socket & `AF_PACKET` capture helpers).
