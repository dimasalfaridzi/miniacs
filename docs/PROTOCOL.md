# MiniACS Protocol Reference (`docs/PROTOCOL.md`)

## 1. DHCPv4 Isolation & ACS Discovery

- Bound strictly to `<LocalIP>:67` with `SO_BROADCAST` enabled on the Windows UDP socket.
- Supported messages: `DHCPDISCOVER`, `DHCPOFFER`, `DHCPREQUEST`, `DHCPACK`, `DHCPNAK`, `DHCPRELEASE`, `DHCPINFORM`.
- Reply destinations avoid Windows raw-socket/ARP issues:
  - `giaddr != 0` -> `giaddr:67`
  - `ciaddr != 0` (non-NAK) -> `ciaddr:68`
  - Otherwise `255.255.255.255:68` (or directed subnet broadcast if enabled).
- **TR-069 Option 43**: Encodes sub-option `1` (`ACS URL`) per TR-069 Annex F. Sent by default when Option 60 (`Vendor Class Identifier`) contains `dslforum.org`, or unconditionally when configured.
- **Option 125**: Extracts Broadband Forum enterprise `3561` sub-options `1` (OUI), `2` (Serial), `3` (ProductClass) for display in the DHCP lease table.
- **Option 3 (Router)** is omitted by default so provisioned devices do not expect external internet routing.

## 2. Local DNS Responder

- Authoritative, non-recursive (`RA=0`) UDP and TCP responder on `<BindIP>:<Port>`.
- Resolves configured `ACSHostname` (default `acs.miniacs.lab`) and user-defined local `A` records (case-insensitive FQDN).
- Returns `NOERROR` with empty answer for `AAAA` (or other RR types) on known names, and `NXDOMAIN` (or `REFUSED` if configured) for unknown names.

## 3. TR-069 / CWMP HTTP & SOAP Exchange

### Supported CWMP Namespaces & RPCs

- Dynamically detects `urn:dslforum-org:cwmp-1-0` through `1-4` and echoes the CPE's own CWMP namespace in replies.
- Inbound/Outbound RPCs: `Inform` / `InformResponse`, `GetRPCMethods` / `GetRPCMethodsResponse`, `GetParameterNames` / `GetParameterNamesResponse`, `GetParameterValues` / `GetParameterValuesResponse`, `SetParameterValues` / `SetParameterValuesResponse`, `AddObject` / `AddObjectResponse`, `DeleteObject` / `DeleteObjectResponse`, `Reboot` / `RebootResponse`, `FactoryReset` / `FactoryResetResponse`, `Download` / `DownloadResponse`, `TransferComplete` / `TransferCompleteResponse`, and `SOAP/CWMP Fault`.
- Recognizes standard event codes (`0 BOOTSTRAP` through `8 DIAGNOSTICS COMPLETE`, `M Reboot`, and `X ...` vendor events).

### Session Flow (Cookie & Cookie-Less CPEs)

1. CPE sends `POST` with `cwmp:Inform`. MiniACS registers/updates the device in `device.Registry`, issues `MiniACSSession` cookie AND maps `remoteIP -> sessionID` in memory so cookie-less CPEs remain tracked across the session.
2. MiniACS replies `200 OK` with `cwmp:InformResponse`.
3. CPE sends an empty `POST`. In Monitor mode, only read-only tasks (`GetParameterNames`, `GetParameterValues`, `GetRPCMethods`) execute; in Provisioning mode, explicitly approved `ProvisionProfile` tasks execute as:
   - `GetParameterNames(<root>.ManagementServer., NextLevel=true)` — verifies target parameters exist and are writable; aborts with `Unsupported parameter` if any are missing or read-only.
   - `SetParameterValues` with `ParameterKey = "miniacs-<taskID>"` and typed `xsi:type` values (`xsd:string`, `xsd:boolean`, `xsd:unsignedInt`).
   - `GetParameterValues(<root>.ManagementServer.URL)` — readback confirmation (passwords are never read back).
4. When no more eligible tasks remain, MiniACS terminates the session with `HTTP 204 No Content`.

### Provisioning Result States

- **Configuration accepted**: CPE returned `SetParameterValuesResponse`.
- **Configuration applied**: `Status = 0` returned and URL readback completed.
- **Configuration committed (pending apply)**: `Status = 1` returned (device requires reboot/apply).
- **Unsupported parameter**: Missing/non-writable in GPN or CWMP Fault `9005`/`9007`/`9008`.
- **CWMP fault**: Other CWMP fault code returned by CPE.
- **Session interrupted / Device disconnected / Timeout**: Task requeued up to `MaxRetries` until expiration.
- **`DestinationVerified` is always `false`**: MiniACS operates offline and never claims the CPE reached the target production ACS.

## Implementation Status

- **Implemented & Tested**: All TR-069 ACS RPCs (`Inform`, `GetRPCMethods`, `GetParameterNames`, `GetParameterValues`, `SetParameterValues`, `AddObject`, `DeleteObject`, `Reboot`, `FactoryReset`, `Download`, `TransferComplete`), SOAP namespace negotiation, isolated `/files/` HTTP staging, cookie & cookie-less session management, TR-098 and TR-181 provisioning sequence, outbound TR-069 Connection Request (`Summon` HTTP GET with Digest MD5/SHA-256 & Basic auth scoped to the isolated subnet), DHCPv4 packet handler, and UDP/TCP DNS responder.
- **Implemented, Needs Hardware Validation**: Physical CPE interoperability across vendor-specific firmware quirks, Connection Request listeners, and firmware/config file transfers on a live isolated Ethernet link.
- **Not Implemented**: TLS/HTTPS CWMP, `Upload` / `ScheduleInform`.
