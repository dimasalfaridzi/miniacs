# MiniACS Security Architecture (`docs/SECURITY.md`)

## Scope & Authorization Model

MiniACS is strictly an **offline laboratory provisioning and diagnostic utility** for authorized devices under the operator's direct administration.

- Defaults to **Monitor mode** (read-only); switching to **Provisioning mode** requires deliberate operator confirmation.
- Every provisioning job requires **explicit operator approval** with previewed changes and an authorization confirmation checkbox.
- No password brute-forcing, credential harvesting, TLS MITM/bypass, or firmware restriction circumvention is implemented.

## Credential Protection & Redaction

- **Windows DPAPI (`internal/security/dpapi_windows.go`)**: Provisioning profile passwords are encrypted at rest via `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`, current-user scope, entropy `"MiniACS-v1"`). Plaintext passwords are never serialized to `config.json`.
- **Centralized Log Redaction (`internal/logging`, `internal/security/redact.go`)**:
  - Every structured log entry passes through `security.RedactString` and key-suffix sensitivity checks (`password`, `passphrase`, `presharedkey`, `psk`, `wepkey`, `secret`, `authorization`, `token`) inside the central `slog.Handler`.
  - Decrypted profile passwords are registered in the runtime secret scrubber so accidental occurrences anywhere in log lines are replaced with `***REDACTED***`.
- **CWMP HTTP & Inspector Hygiene**:
  - Inbound HTTP `Authorization` headers are immediately deleted (`r.Header.Del("Authorization")`) and never stored, inspected, or logged.
  - SOAP/XML payloads stored in `cwmp.Inspector` pass through `security.RedactXML` (token-stream redaction of sensitive `ParameterValueStruct` values with regex fallback).
  - `device.Registry` replaces sensitive parameter values with `***REDACTED***` at ingest.

## XML & HTTP Hardening

- HTTP server enforces `ReadHeaderTimeout` (10s), `ReadTimeout` (30s), `WriteTimeout` (30s), `IdleTimeout` (60s), `MaxHeaderBytes` (64 KiB), and `http.MaxBytesReader` (default 1 MiB).
- XML parser rejects `<!DOCTYPE` / `xml.Directive` tokens, enforces max element nesting depth `64`, and enforces max token count `100,000`.
- Optional **CPE Serial Allow-List** rejects unlisted CPEs at Inform time with `HTTP 403 Forbidden` and logs to the `SECURITY` module.

## Network & Firewall Isolation

- Refuses to bind DHCP/DNS/ACS to `0.0.0.0`.
- Refuses to start if the selected provisioning NIC carries an IPv4 default gateway or overlaps another adapter's subnet.
- Temporary firewall rules (`MiniACS-Temp-*`) are created only when explicitly enabled with Administrator confirmation, scoped to the selected `localip` and subnet, and removed on stop or recovery.
- `recovery.json` is written atomically before adapter modification so unexpected termination can be cleanly restored.

## Implementation Status

- **Implemented & Tested**: DPAPI round-trip encryption, central log & XML stream redaction, HTTP header deletion & body/XML limits, serial allow-list rejection, isolation checks, and mock-runner recovery tests.
- **Implemented, Needs Hardware Validation**: Live elevated `netsh` Windows Firewall rule creation/deletion and NIC restoration on physical hardware.
- **Not Implemented**: TLS/HTTPS listener, HTTP Digest authentication enforcement against CPEs.
