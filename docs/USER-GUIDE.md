# MiniACS Operator User Guide (`docs/USER-GUIDE.md`)

## 1. Quick Start

1. Launch `dist\MiniACS.exe` (or `dist\MiniACS-debug.exe -debug` for console log output).
   - **RDP / Software OpenGL Support**: `dist\` includes Mesa3D 26.3.1 x64 (`opengl32.dll`, `libgallium_wgl.dll`, `dxil.dll`; see `dist\MESA3D-NOTICE.txt`) so MiniACS opens cleanly over Windows Remote Desktop (`Microsoft Remote Display Adapter`) as well as local GPU sessions. Remove those three DLLs if you prefer hardware GPU OpenGL only.
2. Open the **Network** tab:
   - Select your dedicated isolated Ethernet adapter (for example, a USB-to-Ethernet lab NIC connected directly to the test CPE) or `Loopback (test mode)` for local simulator testing.
   - Verify the **Isolation Check** reports `OK`. Isolated interfaces must not carry a default gateway and must not overlap any production/Wi-Fi subnet.
   - If you want MiniACS to assign `192.168.77.1/24` and temporary Windows Firewall rules automatically, click **Restart as Administrator**, then enable those checkboxes (each requires confirmation).
   - Click **Save Network Settings**.
3. Open **Dashboard** and click **Start Services**.
   - Default mode is **Monitor (Read-Only)**: DHCP, local DNS, CWMP Inform reception, and read-only parameter discovery run without modifying CPE configuration.

## 2. Inspecting CPEs & Protocol Exchanges

- **DHCP** tab: inspect active leases, MACs, hostnames, vendor class (`Option 60`), and Option 125 identity.
- **DNS** tab: edit custom local `A` records (e.g., `acs.miniacs.lab -> 192.168.77.1`), enable **Catch-all DNS** (resolves unknown `A` queries to MiniACS's IP), optionally enable **Forward unknown queries to upstream DNS** (local records always win first), and inspect live DNS queries.
- **Port Detector** tab: discover which destination TCP/UDP/ICMP targets connected CPEs attempt to reach:
  - **Raw Sniffer (All 65,535 TCP/UDP + ICMP — Admin)**: Uses Windows `SIO_RCVALL` strictly on MiniACS's bind IP (requires Administrator; optionally filter by port/range in **Raw Port Filter**, with **Only lab subnet** enabled by default to suppress off-subnet and broadcast/multicast chatter).
  - **TCP Probe Listeners (HTTP Path / TLS SNI)**: Accepts single ports and inclusive ranges (e.g. `80, 443, 7547, 8000-8010, 8080`, up to `2048` ports), showing a live binding progress bar (`bound / skipped / failed`), HTTP method + path + `Host`, and TLS SNI extraction. Toggle **Reply 200/204 to HTTP GET checks on probes** to satisfy offline CPE HTTP connectivity checks. Enable **Create temporary Windows Firewall rules** (on **Network**, Admin) so MiniACS automatically opens a scoped temporary rule (`MiniACS-Temp-PortDetect`) for your configured probe ports and cleans it up on stop.
  - **Verbose progress & packet log**: Live toggleable progress/packet trace (`DETECT` module), **Clear Results**, and **Use Selected as ACS Port** (copies detected port and HTTP path into MiniACS's ACS settings).
  - Note: For hardcoded external IP URLs or external ping checks (e.g. `8.8.8.8`), also enable **Advertise MiniACS IP as default router (Opt 3)** on the **DHCP** tab so packets route to MiniACS's NIC (no traffic is forwarded unless explicit TCP Proxy rules are enabled).
- **WAN & Proxy** tab:
  - **Local NTP Server (`UDP 123`)**: Serves PC clock time offline (`LOCL`, Stratum 2) to CPEs retrying NTP requests (Note: disable/avoid conflicts if Windows Time `W32Time` holds UDP 123, or pick another port).
  - **Offline ICMP Ping Responder (Npcap)**: Lazily loads Npcap (`wpcap.dll`) if installed (zero extra runtime dependencies if absent) and answers Echo Requests aimed at configured external IPv4 targets (default `8.8.8.8, 1.1.1.1`, or empty for any external IP) directly on the isolated Ethernet adapter.
  - **Selective TCP Passthrough Proxy**: Opt-in `Listen Port -> Remote Target host:port` rules allowing specific TCP ports (e.g. remote GenieACS) to traverse the host network stack cleanly with scoped firewall rules.
- **Devices** tab: click any column header to sort; click a device row to open the inline **GenieACS-style Device Workspace** (no overflowing modal):
  - **Workspace Header**: displays the device key, online status (`● Online now` / last inform age), pending task count, identity summary, and quick **Summon CPE** button.
  - **Parameters** tab: live-updating parameter table (`Name`, `Value`, `Type`, `R/W`, `Actions`) with search filter, **Show Secrets** toggle, **Refresh All**, **Copy Value**, collapsible **Advanced CWMP Query & Object Instance Path**, and GenieACS-style per-row action icons (**Refresh**, **Edit** for writable/unknown leaves, **`+` AddObject** for objects, **`-` DeleteObject** for multi-instance `.<N>.` nodes). Editing prefills `xsi:type` learned from `GetParameterValues` responses.
  - **Connection & Actions** tab: manage `ConnectionRequestUsername`/`Password`, inspect active credential resolution source, click **Save Creds Locally** (Monitor mode allowed) or **Push Creds to CPE (SPV)** (Provisioning mode), **Summon CPE Now**, **Reboot**, **Factory Reset**, **Push File (`Download`)**, **Export Params (JSON)**, and **Delete Device**.
  - **Tasks & Faults** tab: inspect per-device task queue history and CWMP faults, **Retry** failed/expired/cancelled tasks, or **Cancel** pending tasks.
  - **Overview** tab: full scrollable device identity, events, and provisioning summary.
- **Why Password Parameters Show `(empty / write-only)`**:
  - Per the BBF TR-069 / TR-098 / TR-181 specifications, CPEs must return an empty string (`""`) when reading password parameters (`ManagementServer.ConnectionRequestPassword`, `ManagementServer.Password`, Wi-Fi keys, etc.).
  - MiniACS displays `(empty / write-only)` when a CPE returns empty (even with **Show Secrets** enabled), and preserves in-memory raw secrets that MiniACS itself wrote via `SetParameterValues` so follow-up readbacks never wipe them out.
  - When triggering **Summon**, MiniACS resolves Connection Request credentials in order:
    1. **Manual** non-empty inputs in the UI
    2. **Saved per-device** DPAPI-encrypted credentials (`Save Creds Locally` or `Push Creds to CPE`)
    3. **CPE-cached** non-empty in-memory parameters
    4. **Default lab** DPAPI-encrypted credentials (configured in **Settings**)
    5. **None** (open HTTP Connection Request)
- **Settings** tab:
  - **Appearance & DPI Scaling**: choose `Theme` (`system`/`light`/`dark`) and **UI Scale / Density** (`85%` to `150%`, default `100%`). MiniACS also remembers window dimensions across restarts (`1024x680` default). For extreme OS HiDPI overrides, set environment variable `FYNE_SCALE=1.25` before launch.
  - **GenieACS-style Automation** (enabled by default): **Auto-Summon CPE when tasks are queued** (debounced) and **Auto-discover full parameter tree on first Inform/boot**, plus DPAPI-encrypted **Default CR Username / Password**.
- **CWMP Inspector** tab: inspect formatted SOAP/XML exchanges (redacted by default, with a **Show Sensitive Values** toggle for in-memory inspection) and copy payloads to clipboard.
- **Logs** tab: filter by level/module, search, pause/resume, and export sanitized logs.

## 3. Provisioning Workflow

1. Open **Provisioning** and create/edit a profile (Destination ACS URL, Username, Password stored via Windows DPAPI, optional Periodic Inform). Click **Save Profile (DPAPI)**.
2. On **Dashboard**, click **Switch to Provisioning Mode** and confirm. An orange banner appears at the top of the window.
3. Return to **Provisioning**, select the target CPE, review the **Configuration Preview** table, and click **Approve & Queue Provisioning**.
4. Confirm authorization in the dialog. The approved task executes in the next CPE-initiated CWMP session (`GPN` writability check -> `SPV` -> `GPV` URL readback).
5. **Important**: Because MiniACS runs offline, `DestinationVerified` always remains `false`. Verify the CPE actually connects to the destination ACS once moved to its target network.

## 4. Synthetic CPE Simulator Testing

With MiniACS running in `Loopback (test mode)` (DHCP unchecked) on port `7547`:

```powershell
go run ./tests/simulator/cmd/cpesim -url http://127.0.0.1:7547/ -model tr181 -serial LAB-SIM-01
```

Useful simulator flags: `-model tr098|tr181`, `-ns urn:dslforum-org:cwmp-1-0`, `-readonly-url`, `-spv-status 1`, `-fault 9003`, `-drop-after 2`, `-no-cookies`.

## 5. Network Configuration Recovery

When services stop normally, MiniACS removes `MiniACS-Temp-*` firewall rules and restores the adapter from `%APPDATA%\MiniACS\recovery.json`.

If MiniACS terminated unexpectedly while holding a modified adapter:

1. **Via GUI**: Relaunch MiniACS as Administrator. A startup prompt offers to restore from `recovery.json` (or click **Restore Original Configuration** on the **Network** tab).
2. **Via PowerShell script** (elevated PowerShell):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\recover-network.ps1
   ```
3. **Manual `netsh` commands** (elevated PowerShell, replacing `<AdapterName>` with the friendly name from `%APPDATA%\MiniACS\recovery.json`):
   ```powershell
   netsh advfirewall firewall delete rule name=MiniACS-Temp-DHCP
   netsh advfirewall firewall delete rule name=MiniACS-Temp-DNS-UDP
   netsh advfirewall firewall delete rule name=MiniACS-Temp-DNS-TCP
   netsh advfirewall firewall delete rule name=MiniACS-Temp-ACS
   netsh interface ipv4 set address name="<AdapterName>" source=dhcp
   ```

## Implementation Status

- **Implemented & Tested**: Full GUI workflow, Monitor/Provisioning mode gate, DPAPI profiles & Connection Request credentials, inline Device Workspace, Auto-Summon & Auto-Discover, full TR-069 RPCs (`AddObject`, `DeleteObject`, `Reboot`, `FactoryReset`, `Download`), loopback simulator testing, mock-runner network recovery.
- **Implemented, Needs Hardware Validation**: Physical adapter static IPv4 apply/restore, live Windows Firewall rule management, physical CPE provisioning, hardware Connection Request push/summon, real CPE full tree auto-discover timing, and HiDPI / low-res display rendering on physical Windows 7 hardware.
- **Not Implemented**: HTTPS/TLS ACS listener, IPv6.
