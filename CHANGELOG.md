# Changelog

## [1.8.0-win7] - 2026-12-13

### Added
- **Cross-Platform Linux & macOS Support**:
  - **Credentials & Privilege Checks (`internal/security`)**: Added AES-256-GCM encrypted `secret.key` (`0600`) secret storage (`dpapi_unix.go`) alongside Windows DPAPI, plus Unix root (`euid == 0`) / Linux `CAP_NET_ADMIN`+`CAP_NET_RAW` capability checks (`elevation_unix.go`).
  - **Network Adapter Enumeration & Isolation (`internal/network`)**: Added native Linux (`adapters_linux.go` + `/proc/net/route`) and macOS (`adapters_darwin.go` + `netstat -rn -f inet`) interface discovery, plus Unix `ip`/`ifconfig` IPv4 apply/restore support (`configurator_unix.go`).
  - **DHCP, Raw Port Sniffer & LabNet Capture (`internal/dhcp`, `internal/portdetect`, `internal/labnet`)**: Added per-interface DHCPv4 socket binding for Linux (`SO_BINDTODEVICE`) and macOS (`SO_REUSEPORT` + `IP_BOUND_IF`), and native Linux `AF_PACKET` raw socket capture for Port Detector and LabNet ICMP Responder (macOS/generic fallback gracefully retains TCP probe listeners and NTP/TCP Proxy without CGO/libpcap).
- **Dual GUI + CLI Mode (`internal/cli`, `main.go`, `cmd/miniacs-cli`)**:
  - Added `-cli` mode, `-list-adapters`, `-json` structured JSON output, `-no-prompt` headless service mode, runtime flags (`-iface`, `-ip`, `-mask`, `-dhcp`, `-dns`, `-acs`, `-usp`, `-labnet`, `-portdetect`, `-mode`), and automatic CLI fallback on Linux systems without `DISPLAY` or `WAYLAND_DISPLAY`.
  - Interactive CLI REPL with Provisioning Mode safety gates (`mode provisioning confirm`), `devices`, `show`, `params`, `refresh`, `summon`, `set`, `add`, `del`, `operate`, `tr469`, `reboot`, `factory-reset ... confirm`, `leases`, `dns`, `ports`, `logs`, `usp`, `portdetect`, `labnet`, `reveal`, `json`, and `save`.
  - Added pure-Go (`CGO_ENABLED=0`) `cmd/miniacs-cli` binary with zero GUI/X11/OpenGL dependencies for Linux, macOS, and Windows servers/routers/containers.
- **Multi-OS Packaging & CI (`scripts/build.ps1`, `scripts/build-unix.sh`, `.github/workflows/release-win7.yml`)**:
  - Added `MiniACS-cli.exe` to `dist\win7\` builds, Unix build script `scripts/build-unix.sh`, and parallel Windows / Linux / macOS release artifact generation on GitHub Actions.

## [1.7.0-win7] - 2026-12-11

### Added
- **TR-369 USP Controller & TR-469 Quick Check (`internal/usp`, `internal/gui/tab_usp.go`, `tests/uspsim`)**:
  - Zero-dependency pure-Go Protobuf codec for Broadband Forum `usp-record-1-3.proto` and `usp-msg-1-3.proto` (`Get`, `GetSupportedDM`, `GetInstances`, `GetSupportedProtocol`, `Set`, `Add`, `Delete`, `Operate`, `Notify`/`NotifyResp`, and `Error`).
  - **All 3 Message Transfer Protocols (MTPs)**:
    - **WebSocket MTP** (`v1.usp` / `v1.usp.bbf.org` subprotocol, `Sec-WebSocket-Extensions: bbf-usp-protocol; eid="..."` `OB-USP-Agent` interop, optional Basic Auth).
    - **Built-in MQTT 3.1.1 & MQTT 5.0 Broker** (+ optional external MQTT broker client mode) with MQTT 5.0 `Response Topic` and OB-USP-Agent MQTT 3.1.1 `/reply-to=` topic routing and DPAPI credentials.
    - **STOMP 1.2 MTP** with `content-length`, `reply-to-dest`, and `endpoint-id` header handling.
  - **TLS (`wss://` / `mqtts://` / `stomp+tls`) & Custom Certificate Support**: Auto-generated persistent ECDSA Lab Root CA + leaf SAN certificates (with one-click `.pem` export) plus custom `.pem`/`.crt`/`.key`/CA bundle file selection and optional mTLS verification.
  - **Unified GenieACS-Style Device Workspace & TR-469 Quick Check**: USP Agents appear alongside CWMP CPEs with a **`Proto`** column (`USP/WS`, `USP/MQTT`, `USP/STOMP`), live connection badge, **Operate Command** runner (populated from `GetSupportedDM`), and an interactive **TR-469 Check** diagnostic button; CWMP/USP **Inspector** displays decoded JSON payloads alongside SOAP XML with central redaction + **Show Sensitive Values** reveal.
  - **DHCP Option 125 & Unicast DNS-SD Discovery (`internal/dhcp`, `internal/dns`, `internal/portdetect`)**: Optional DHCPv4 Option 124 detection and RFC 3925 Option 125 (Enterprise `3561`, sub-options `25`, `26`, `29`), `_usp-ctr-{ws,mqtt,stomp}._tcp` DNS-SD `PTR`/`SRV`/`TXT` records, scoped temporary `MiniACS-Temp-USP-*` Windows Firewall rules, and Port Detector recognition for WebSocket/USP, MQTT 3.1.1/5.0, and STOMP 1.2 handshakes.

## [1.6.0-win7] - 2026-12-11

### Added
- **Lab WAN Simulation & Selective Passthrough (`internal/labnet`, `internal/gui/tab_labnet.go`)**:
  - **Local NTP Server (`UDP 123`)**: Answers offline CPE NTP/SNTP clock requests (`LOCL`, Stratum 2) using the host PC clock so CPEs with stale clocks pass TLS/CWMP time checks without internet access.
  - **Offline ICMP Ping Responder (lazy-loaded Npcap)**: Dynamically loads `wpcap.dll` when installed (zero compile-time dependency; `MiniACS.exe` stays 100% portable without Npcap) and replies on the isolated adapter to external ping targets (default `8.8.8.8, 1.1.1.1`, or empty for any external IPv4).
  - **Selective TCP Passthrough Proxy**: Opt-in per-port forwarder (`Listen Port` -> remote `host:port`) strictly from the isolated lab subnet through the host network stack (e.g., bridging port `7547` to a remote GenieACS server without full OS NAT).
  - **Scoped LabNet Firewall Rules (`internal/network`)**: Creates/removes temporary `MiniACS-Temp-ICMP`, `MiniACS-Temp-NTP`, and `MiniACS-Temp-Proxy` rules tracked in `recovery.json`.
- **Enhanced Port Detector, CWMP Diagnostics & Optional DNS Forwarding**:
  - Added **ICMP Echo Request** detection to `ParseIPv4Packet` / Raw Sniffer and **Reply 200/204 to HTTP GET checks on probes** toggle in **Port Detector**.
  - Added optional **Upstream DNS Forwarding** (`1.1.1.1:53` configurable, OFF by default) in **DNS** (`local records -> Catch-All -> Forward -> NXDOMAIN/REFUSED`).
  - Added HTTP `404`/`405` request logging in `cwmp.Server` (`internal/cwmp/server.go`).

## [1.5.1-win7] - 2026-12-10

### Added & Fixed
- **Scoped Port Detector Firewall Rule (`internal/network`, `internal/app`)**:
  - When **Create temporary Windows Firewall rules** is enabled as Administrator, starting **Port Detector** now creates a scoped inbound rule (`MiniACS-Temp-PortDetect`) restricted to the lab IP/subnet and active TCP Probe ports/ranges so Windows Firewall does not drop inbound `SYN` packets before Probe Listeners can peek HTTP paths or TLS SNI.
  - The rule is automatically removed on detector stop, service stop, and `recovery.json` cleanup (`RemovePortDetectFirewallRule` / `scripts/recover-network.ps1`).
- **Lab-Subnet Raw Sniffer Filter (`internal/portdetect`, `internal/gui`)**:
  - Added **Only lab subnet (ignore off-subnet & broadcasts)** toggle (enabled by default, live-toggleable) to suppress unrelated broadcast/multicast and foreign-subnet chatter while preserving local and Option-3 unicast detections.

## [1.5.0-win7] - 2026-12-10

### Added
- **Client Port Detection & Catch-All DNS (`internal/portdetect`, `internal/dns`, `internal/gui/tab_portdetect.go`)**:
  - **Passive Raw-Socket Sniffer (`SIO_RCVALL`)**: Captures all TCP (`SYN`) and UDP destination ports (1–65,535, or filtered by single/range spec) strictly on MiniACS's isolated interface using built-in Windows Winsock2 (requires Administrator; no Npcap/WinPcap needed), with DNS hostname correlation.
  - **Multi-Port & Range TCP Probe Listeners**: Accepts comma-separated ports and inclusive ranges (e.g. `80, 443, 7547, 8000-8010, 8080-8090`, up to `2048` listeners), peeks HTTP methods/paths/`Host` headers and TLS ClientHello SNI hostnames (redacting credentials and never forwarding traffic), and merges hits seamlessly (`Raw+Probe`).
  - **Verbose Progress & Live Feedback**: Asynchronous probe binding updates a live progress bar, bound/skipped/failed counters, raw packet counters, and a live-togglable verbose log (`DETECT` module).
  - **Catch-All DNS Option**: Optional toggle on the **DNS** tab resolving unknown `A` queries to MiniACS's IP so CPEs with unfamiliar ACS domain names proceed to TCP connect and reveal their target port.
  - **One-Click Apply Detected Port**: Apply any detected port (and HTTP URL path) directly to MiniACS's ACS listener configuration from the **Port Detector** tab.

## [1.4.0-win7] - 2026-12-04

### Added & Improved
- **GenieACS-style ACS Automation & Credential Handling**:
  - **Write-Only Password Handling**: Empty TR-069 password readbacks (`ManagementServer.ConnectionRequestPassword`, `ManagementServer.Password`, etc.) display as `(empty / write-only)` instead of `***REDACTED***`, and never overwrite a previously known in-memory secret written by MiniACS via `SetParameterValues`.
  - **DPAPI Connection Request Credentials**: Saved per-device and default lab Connection Request credentials (`DefaultConnReq` / `DeviceConnReq`) encrypted via Windows DPAPI, with automatic resolution priority (`manual -> saved-device -> cpe-cached -> default-lab -> none`) and **Save Creds Locally** / **Push Creds to CPE (SPV)** controls. Relaxed HTTP 401 auth handling to allow password-only auth.
  - **Auto-Summon & Auto-Discover**: Enabled by default (configurable in **Settings**). New/booting CPEs automatically trigger full `GetParameterNames` + `GetParameterValues` tree discovery, and operator-queued tasks automatically trigger debounced HTTP Connection Requests ("Summon").
  - **`xsi:type` Tracking & Task Retry**: Parsed `xsi:type` attributes on `ParameterValueStruct` values to prefill editor XSD types cleanly, plus `Queue.Retry` / **Tasks & Faults** inspection per device.
- **DPI / Low-Resolution UI & GenieACS-Style Device Workspace (`internal/gui`)**:
  - Replaced the fixed `980x770` Device Explorer modal with a responsive inline **Device Workspace** inside the **Devices** tab featuring header status pills (`Online now`, last inform, pending tasks, Summon) and sub-tabs (**Parameters** with per-row Refresh/Edit/+/- action icons and collapsible Advanced Query, **Connection & Actions**, **Tasks & Faults**, **Overview**).
  - Added **UI Scale / Density** (`85%`–`150%`, default `100%`) in **Settings** (`ui_scale` persisted in `config.json`) alongside smart `1024x680` default window sizing and window dimension persistence.
  - Made all tabs scroll-safe with `flowLayout` wrapping toolbars, `VSplit` + `VScroll` wrappers, and a bottom status bar (`ctrl.Notify`) replacing blocking routine popups.

## [1.3.0-win7] - 2026-12-03

### Added
- Full TR-069 ACS RPC Suite (`internal/cwmp`, `internal/queue`, `internal/device`, `internal/app`, `internal/gui`):
  - **`AddObject` / `DeleteObject`**: Create and delete multi-instance object nodes (`+ Add Instance` / `- Delete Instance` in Device Explorer) with automatic `GetParameterNames` + `GetParameterValues` discovery on newly created instances and cache pruning on delete.
  - **`Reboot` & `FactoryReset`**: Provisioning-Mode-gated device reboot and factory reset with confirmation dialogs and optional immediate Summon.
  - **`Download` (Push File)**: Isolated token-scoped HTTP file server (`/files/<token>/<name>`) inside `cwmp.Server` (`internal/cwmp/files.go`) supporting `1 Firmware Upgrade Image`, `2 Web Content`, and `3 Vendor Configuration File`, plus `TransferComplete` structured logging.
  - **Device Management**: Export device parameters to JSON (`Export Params (JSON)`) and remove devices from registry (`Delete Device`).

## [1.2.0-win7] - 2026-12-03

### Added
- Full CWMP Parameter Tree Explorer & Custom `SetParameterValues` Editor in Device Explorer (`internal/gui/tab_devices.go`):
  - `NextLevel (1 level only)` toggle (unchecked by default for recursive `NextLevel=0` tree discovery), **Root** path button, search/filter bar, and live 500ms parameter cache refresh.
  - Auto-queued `GetParameterNames` on `ManagementServer.` after `Inform` so `W`/`R` flags populate immediately.
  - Arbitrary leaf parameter editing (`KindSetParameterValues` in `internal/queue`, `internal/cwmp/session.go`, `internal/app/controller.go`) gated by Provisioning Mode with XSD type selection and automatic `GetParameterValues` readback, plus **Queue & Summon**.
  - Raised SOAP `maxXMLTokens` to `1,000,000` and default `MaxBodyBytes` to `4 MiB` (configurable up to `32 MiB`) for full CPE parameter trees.

## [1.1.0-win7] - 2026-12-03

### Added
- Outbound TR-069 **Connection Request ("Summon")** client (`internal/cwmp/connreq.go`) with HTTP Digest (`MD5` / `SHA-256`) and Basic authentication, strictly scoped to the isolated provisioning subnet.
- **Summon CPE** buttons in the Devices details dialog and Provisioning tab.
- **Show Sensitive Values** toggle (default OFF / redacted) in Devices and CWMP Inspector tabs, retaining raw in-memory parameter/XML values for operator inspection and clipboard copy while keeping structured logs and DPAPI config redacted/encrypted.

## [1.0.0-win7] - 2026-12-03

### Changed (Windows 7 SP1 x64 Compatibility Branch)
- Switched build toolchain on `win7` branch to `go1.20.14` (side-by-side) so PE `MajorSubsystemVersion` targets `6` (Windows 7+) instead of `10` (Windows 10+).
- Replaced Go 1.21+ `log/slog` and built-ins (`min`, `max`, `clear`) with Go 1.20-compatible `internal/logging` and helpers.
- Pinned dependencies to Go 1.20-compatible versions (`fyne.io/fyne/v2 v2.4.5`, `github.com/miekg/dns v1.1.58`, `github.com/insomniacslk/dhcp v0.0.0-20240227161007-c728f5dd21c8`, `golang.org/x/sys v0.18.0`).
- Added Windows 7 / 8 / 8.1 `<supportedOS>` entries to `assets/MiniACS.exe.manifest`.
- Updated `scripts/build.ps1` to output Windows 7 binaries into `dist\win7\` and verify `MajorSubsystemVersion <= 6`.

## [1.0.0] - 2026-12-02

### Added
- Packaging pipeline (`scripts/build.ps1`, `scripts/fetch-mesa.ps1`, `versioninfo.json`, `assets/MiniACS.exe.manifest`, `tools/genicon`) producing static standalone `dist\MiniACS.exe` and `dist\MiniACS-debug.exe`, with optional `-IncludeMesa` bundling of Mesa3D 26.3.1 (`opengl32.dll`, `libgallium_wgl.dll`, `dxil.dll`) for Windows Remote Desktop OpenGL 2.0+ compatibility.
- Complete integration suite (`tests/integration`, including external `cpesim` end-to-end `Controller` test) and synthetic TR-069 CPE simulator (`tests/simulator`, `cmd/cpesim`).
- Updated `scripts/check-env.ps1` with `-H windowsgui` GUI window check and `-AllowHeadlessRDP` handling for RDP OpenGL 1.1 sessions.
- Full documentation set (`README.md`, `CHANGELOG.md`, `docs/ENVIRONMENT.md`, `docs/ARCHITECTURE.md`, `docs/PROTOCOL.md`, `docs/SECURITY.md`, `docs/USER-GUIDE.md`).

## [0.4.0] - 2026-12-02

### Added
- Provisioning engine (`internal/provision`) with `GetParameterNames` writability gate, `SetParameterValues` execution, URL readback, and explicit `DestinationVerified=false` tracking.
- Fyne v2 9-tab desktop GUI (`internal/gui`) with Monitor/Provisioning mode banner, sortable Devices table, DPAPI profile editor, CWMP Inspector, and live log viewer.

## [0.3.0] - 2026-12-02

### Added
- CWMP HTTP server, XML-hardened SOAP parser/serializer (`cwmp-1-0`..`1-4`), cookie + IP-fallback session manager, timeout reaper, and sanitized SOAP inspector (`internal/cwmp`).
- In-memory device registry (`internal/device`) and per-device FIFO async RPC task queue (`internal/queue`).

## [0.2.0] - 2026-12-02

### Added
- Windows adapter enumeration (`GetAdaptersAddresses`), isolation validator, `netsh` configurator with `recovery.json`, and `scripts/recover-network.ps1` (`internal/network`).
- Isolated DHCPv4 server with TR-069 Option 43 & Option 125 (`internal/dhcp`) and local authoritative UDP/TCP DNS responder (`internal/dns`).

## [0.1.0] - 2026-12-02

### Added
- Environment diagnosis (`docs/ENVIRONMENT.md`), `scripts/env.ps1`, `scripts/check-env.ps1`.
- Core foundation: centralized log redaction (`internal/logging`), DPAPI & elevation (`internal/security`), validated atomic JSON config (`internal/config`).
