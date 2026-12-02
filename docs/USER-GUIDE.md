# MiniACS Operator User Guide (`docs/USER-GUIDE.md`)

## 1. Quick Start

1. Launch `dist\MiniACS.exe` (or `dist\MiniACS-debug.exe -debug` for console log output).
   - **OpenGL Requirement**: MiniACS's Fyne v2 UI requires OpenGL 2.0+. Over a standard Windows Remote Desktop (`RDP`) session using `Microsoft Remote Display Adapter` (OpenGL 1.1), window creation fails with `WGL: The driver does not appear to support OpenGL`. Run MiniACS on a local console session with hardware graphics, enable the Windows policy *"Use hardware graphics adapters for all Remote Desktop Services sessions"*, or place a compatible Mesa3D software `opengl32.dll` next to `MiniACS.exe`.
2. Open the **Network** tab:
   - Select your dedicated isolated Ethernet adapter (for example, a USB-to-Ethernet lab NIC connected directly to the test CPE) or `Loopback (test mode)` for local simulator testing.
   - Verify the **Isolation Check** reports `OK`. Isolated interfaces must not carry a default gateway and must not overlap any production/Wi-Fi subnet.
   - If you want MiniACS to assign `192.168.77.1/24` and temporary Windows Firewall rules automatically, click **Restart as Administrator**, then enable those checkboxes (each requires confirmation).
   - Click **Save Network Settings**.
3. Open **Dashboard** and click **Start Services**.
   - Default mode is **Monitor (Read-Only)**: DHCP, local DNS, CWMP Inform reception, and read-only parameter discovery run without modifying CPE configuration.

## 2. Inspecting CPEs & Protocol Exchanges

- **DHCP** tab: inspect active leases, MACs, hostnames, vendor class (`Option 60`), and Option 125 identity.
- **DNS** tab: edit custom local `A` records (e.g., `acs.miniacs.lab -> 192.168.77.1`) and inspect live DNS queries.
- **Devices** tab: click any column header to sort; click a row to view full device identity, Inform events, redacted parameter cache, and queue read-only `GetParameterValues` / `GetParameterNames` / `GetRPCMethods` tasks.
- **CWMP Inspector** tab: inspect formatted, credential-redacted SOAP/XML exchanges and copy payloads to clipboard.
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

- **Implemented & Tested**: Full GUI workflow, Monitor/Provisioning mode gate, DPAPI profiles, loopback simulator testing, mock-runner network recovery.
- **Implemented, Needs Hardware Validation**: Physical adapter static IPv4 apply/restore, live Windows Firewall rule management, physical CPE provisioning.
- **Not Implemented**: Connection Request trigger, Reboot/Download RPCs, HTTPS ACS listener.
