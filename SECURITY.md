# Security policy

## Scope

HomeTower is a local-first controller for devices on your own LAN. It has two
strictly separated modes: a synthetic demo mode that never touches a ledger,
keyring, network or SSH key, and a local mode that performs real device
takeover and read-only inspection. The security controls are described in
[docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md).

## Supported versions

| Version | Status | Notes |
| --- | --- | --- |
| 0.1.x | Supported | Public preview: demo and local modes, loopback console and MCP adapter |

## Trust boundary: single-user trusted workstations

HomeTower v0.1.0 binds its HTTP console and agent channel to TCP loopback
(`127.0.0.1` / `::1`). **TCP loopback carries no per-user operating system
authentication:** any local process running as the same OS user can reach the
console. HomeTower v0.1.0 is therefore intended for **single-user trusted
workstations** only.

The strong separation between the MCP tool channel and the operator management
surface (the MCP adapter exposes no management method, and `/api/local` refuses
a client credential) is a protocol and method-isolation boundary; it is **not**
a multi-user OS account isolation feature. Do not expose the console through a
tunnel or reverse proxy, and do not run untrusted code under the same account
as the controller.

## Reporting a vulnerability privately

Please do not open a public issue for a security problem.

Use **GitHub Private Vulnerability Reporting** on this repository: open the
repository, go to the **Security** tab and choose **Report a vulnerability**.
The report is visible only to the maintainers.

Include, if you can:

- the affected component (`hometowerd`, `hometower-mcp`, the web console or a library)
- the exact version or commit
- a minimal reproduction that uses demo mode only
- the impact you believe it has

Never include a real credential, a private key, a host identifier or a real
device log in a report. Synthetic fixtures are enough.

## What to expect

- Acknowledgement within 7 days.
- Initial triage and severity assessment within 14 days.
- A fix or a mitigation plan, agreed with the reporter, before public
  disclosure.
- Credit to the reporter in the advisory, unless the reporter prefers to stay
  anonymous.

## Disclosure

We ask for coordinated disclosure: please give us a reasonable window to ship
a fix before publishing details. We publish an advisory through GitHub
Security Advisories once a fix is available.

## Hardening notes for users

- The console binds a loopback address only and refuses anything else.
- Any local process running as your user can reach the loopback console. Treat
  the single OS account as the trust boundary and do not run untrusted code on
  the same workstation.
- MCP method isolation keeps agent clients away from management endpoints, but
  it does not replace OS account separation; multi-user accounts are not
  implemented in v0.1.0.
- The ledger stores only client token hashes. A manual token is shown once.
  The default connection stores its token in the OS keyring for the same
  local account. Use a separate identity for each additional agent. Copying
  the same configuration shares the same grants. The command can include a
  local installation path. MCP tool answers are projected through strict agent-safe shapes
  and redacted free text before they leave the adapter.
- Device private keys never leave the local operating system keyring. The
  local installer sends passwords only over pinned SSH and clears temporary
  buffers on a best-effort basis. Passwords default to single use. Only an
  explicit root opt-in after successful setup stores one in the OS keyring,
  separate from the SSH key. The ledger stores only the retention state.
  Passwords are never logged or returned by the API. Neither storage nor
  reuse is an MCP capability. Use this option only on a trusted personal
  computer. A process with access to the same unlocked system keyring could
  access stored credentials. The local console session also permits reuse
  for key installation on the bound device.
