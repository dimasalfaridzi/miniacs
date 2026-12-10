# MiniACS Architecture (`docs/ARCHITECTURE.md`)

## Overview

MiniACS is a single-binary Windows AMD64 desktop utility written in Go with a Fyne v2 GUI. It isolates CPE provisioning traffic onto a dedicated network interface and coordinates DHCPv4 (Options 43 & 125), local authoritative DNS (with USP DNS-SD), a TR-069 CWMP HTTP/SOAP server, and a TR-369 USP Controller (WebSocket, MQTT 3.1.1/5.0, STOMP 1.2) under an explicit Monitor/Provisioning mode boundary.

```mermaid
flowchart TD
    GUI["Desktop GUI (Fyne v2, 500ms snapshot ticker)"] --> CTRL["App Controller (internal/app)"]
    CTRL --> CFG["Config Manager (JSON + DPAPI profiles)"]
    CTRL --> LOG["Structured Logger (internal/logging, central redaction)"]
    CTRL --> NET["Windows Network Manager (GetAdaptersAddresses + netsh + recovery.json)"]
    CTRL --> DHCP["Isolated DHCPv4 Service (internal/dhcp)"]
    CTRL --> DNS["Local DNS Responder (internal/dns, UDP/TCP)"]
    CTRL --> ACS["CWMP HTTP Server (internal/cwmp)"]
    CTRL --> USP["TR-369 USP Controller (internal/usp: WS / MQTT / STOMP + TLS)"]
    ACS --> SESS["Session Manager (Cookie + IP fallback, Reaper)"]
    USP --> DEV
    USP --> INSP
    SESS --> SOAP["SOAP Parser & Serializer (XML safety limits)"]
    SESS --> INSP["Sanitized CWMP Inspector (2000-entry ring buffer)"]
    SESS --> DEV["Device Registry (TR-098 / TR-181 + redacted cache)"]
    SESS --> QUEUE["Per-Device Async RPC Queue (Monitor/Provision gate)"]
    SESS --> PROV["Provisioning Engine (GPN -> SPV -> GPV readback)"]
```

## Concurrency & Lifecycle Model

- Every network service (`DHCP`, `DNS`, `ACS`) exposes `Name()`, `Start(ctx)`, `Stop(ctx)`, and `Status()`.
- Startup (`Controller.StartServices`) validates configuration, enforces `network.CheckIsolation`, optionally applies static IPv4 (`recovery.json` persisted first) and temporary firewall rules (`MiniACS-Temp-*`), and starts `ACS -> DNS -> DHCP` with automatic rollback on error.
- Shutdown (`Controller.StopServices`) stops `DHCP -> DNS -> ACS` in reverse order and restores any saved adapter/firewall state.
- `SessionManager` keeps all session table reads/writes under a dedicated mutex, releases locks before calling `Queue`/`Registry`, and reaps timed-out sessions every 5 seconds.
- The Fyne GUI polls `Controller.Snapshot()` and `LogManager.Since(seq)` every 500 ms and wraps all UI updates in `fyne.Do(...)`.

## Network Isolation Boundaries

- No NAT, Internet Connection Sharing (ICS), WinNAT, IP forwarding, or upstream DNS recursion is implemented.
- Services bind strictly to the selected isolated interface IP (never `0.0.0.0`).
- `CheckIsolation` refuses to start if the selected adapter carries an IPv4 default gateway or overlaps another adapter's subnet.
- `Loopback (test mode)` binds DNS and ACS to `127.0.0.1` and explicitly refuses DHCP.

## Implementation Status

| Status | Components |
|---|---|
| **Implemented & Tested** | Config validation & atomic JSON save; Windows DPAPI profile & Connection Request credential encryption; central redaction (`logging`, `security`, `inspector`); Windows adapter enumeration (`GetAdaptersAddresses`); isolation checks; mock-runner `Apply`/`Restore`/firewall; DHCPv4 allocator/handler & loopback DORA; UDP/TCP local DNS; SOAP parser/serializer & safety limits; CWMP HTTP server, session manager (cookie & cookie-less), reaper; full TR-069 RPCs (`GPN`, `GPV`, `SPV`, `AddObject`, `DeleteObject`, `Reboot`, `FactoryReset`, `Download` via `/files/`), Connection Request (`MD5`/`SHA-256` Digest & Basic), `AutoSummon` & `AutoDiscoverTree`; TR-098/TR-181 device registry with write-only secret handling; async RPC queue; provisioning state machine; responsive multi-DPI Fyne 9-tab GUI with inline Device Workspace; synthetic CPE simulator & integration tests. |
| **Implemented, Needs Hardware Validation** | Physical NIC `netsh` static IP assignment & restoration; Windows Firewall rule creation/cleanup with elevated privileges; live Ethernet broadcast DHCP discovery & physical CPE TR-069 sessions / Connection Request push & tree discovery; HiDPI / low-resolution display rendering on physical Windows 7 machines. |
| **Not Implemented** | `Upload` / `ScheduleInform` RPCs; TLS/HTTPS ACS listener & client certificates; IPv6 (DHCPv6/CWMP over IPv6); persistent database storage (device/task state is intentionally in-memory per session). |
