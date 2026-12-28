# Architecture and threat model

## Two modes, one console binary

`hometowerd` serves exactly one of two modes, and the two never share a code
path:

- **demo** (the default) runs the in-memory demo engine. It does not open the
  ledger, does not touch the system keyring, does not probe a network and
  cannot speak SSH: the packages that do those things are not imported by
  `internal/demo`, and a demo instance registers no local route at all.
- **local** runs the real takeover manager against a SQLite ledger outside the
  repository, the system keyring and automatic local LAN discovery (enabled by
  default in local mode and startable paused with `-discovery=false`).

## Architecture

```mermaid
flowchart LR
  subgraph Machine["Your machine (trust boundary)"]
    Browser["Browser console"]
    Daemon["hometowerd (loopback only)"]
    Adapter["hometower-mcp (stdio)"]
    Engine["demo engine (in memory)"]
    Manager["onboarding manager"]
    Ledger["SQLite ledger"]
    Keyring["system keyring"]
    Discovery["LAN discovery provider"]
    Audit["redacted audit recorder"]
  end

  Client["MCP client"]
  Device["Your device (restricted account)"]

  Browser -->|"HTTP, loopback, CSRF token"| Daemon
  Client -->|"JSON-RPC over stdio"| Adapter
  Daemon --> Engine
  Adapter --> Engine
  Engine --> Audit
  Daemon --> Manager
  Manager --> Ledger
  Manager --> Keyring
  Manager --> Discovery
  Manager --> Audit
  Manager -->|"SSH, pinned host key"| Device
```

The demo path opens no outbound connection at all. The local path opens
exactly three kinds of outbound connection: an SSH connection to a device the
operator registered and confirmed, an ADB connection (`adb-tls` with pinned
mutual TLS 1.3, or the explicitly opt-in, unencrypted LAN-only `adb-tcp`
exception for trusted devices) to a confirmed Android device, and, while
discovery is enabled, local-LAN-only discovery traffic: expanded mDNS queries,
SSDP M-SEARCH queries with a direct same-sender HTTP GET for the device
description, a local neighbor table read, reverse DNS lookups, NetBIOS NBSTAT
queries on UDP 137 and TCP connect checks to ports 22 and 5555 on
already-discovered private neighbors. Discovery never sends a protocol banner,
never authenticates, never pairs and never stores a full MAC address; the SSDP
description fetch ignores proxies, refuses redirects and is bound to the exact
responder IP.

## Trust boundaries

| Boundary | Inside | Outside | Control |
| --- | --- | --- | --- |
| Machine | hometowerd, hometower-mcp, console, ledger, keyring | other users, remote hosts | loopback only console, no system service, no root |
| Loopback socket | the console API | any process on the machine | loopback bind, Host check, exact Origin check, no CORS, session token on mutating calls |
| Ledger | device records, enriched discovery leads, redacted audit events, approvals | credentials | the ledger has no column for a private key; a device row holds a keyRef and the public key; a lead stores at most the three-octet MAC OUI prefix, never a full MAC |
| Keyring | per device Ed25519 SSH keys and per-device RSA-2048 ADB keys | everything else | OS keyring only; no plaintext fallback, ever; no personal ADB key use, no writes to the operator's SSH configuration |
| SSH transport | one pinned connection to one confirmed device | the network | host key pinning, per device key, read-only probe command |
| adb-tls transport | one pinned connection to one confirmed Android 11+ device | the network | server X.509 certificate SHA-256 pinning, mutual TLS 1.3, per-device client certificate, no system `adb` daemon |
| adb-tcp transport | legacy Android TV / projector ADB over TCP :5555 | the LAN | **explicit plaintext channel**: RSA `AUTH` handshake only, suitable only on a trusted local network, labeled as plaintext everywhere |
| MCP stdio | the adapter and its parent client | other clients | one identity per process, fixed tool set, no management method |

**Loopback trust boundary.** TCP loopback (`127.0.0.1` / `::1`) has no
per-user operating system authentication. Any local process running as the same
OS user can reach the console and agent endpoint. HomeTower v0.1.0 is intended
for **single-user trusted workstations**; the MCP method isolation boundary
described below is not multi-user OS account isolation.

## Demo and real execution are separated in code

`internal/demo` is the only implementation of the tool semantics. It has no
transport, no SSH client, no file access outside its embedded fixture and no
socket. The real takeover lives in `internal/onboarding`, `internal/store`,
`internal/sshkey`, `internal/sshclient`, `internal/adbclient` and
`internal/discovery`, and none of them is reachable from a demo instance: the
demo server does not register a single `/api/local` route, and an acceptance
test asserts that `internal/demo` imports none of those packages.

## MCP does not escalate privileges

Demo mode exposes exactly four read-only tools and adds no capability of its
own; local mode adds three opt-in onboarding co-pilot tools whose permissions
are off by default per client:

- Every call is evaluated by the demo engine under the identity the process was
  started with. In local mode the loopback console decides everything under the
  client credential.
- A device without a grant is not even visible in `devices_list`.
- An action outside the grant is refused, even if the device is visible.
- Each local read follows the [operator's rules](mcp-contract.md#local-read-permissions).
  Device allowlists are checked before an approval or connection. A newly
  listed service never inherits automatic access. On expiry the read is
  denied. Existing grants retain their defaults on migration.
- When a read requires a one-time approval, it is bound to the request ID, the
  client, the device, the action, the normalized arguments and the policy
  version. A consumed approval cannot be replayed: an explicit
  `approval_request_id` that is consumed, expired, denied or canceled is
  rejected, while a normal inspection without an explicit id reuses an active
  approval or opens a fresh pending request after terminal states.
- The adapter has no method that changes anything: it implements only
  `initialize`, `notifications/initialized`, `ping`, `tools/list` and
  `tools/call`. Every other method is refused with method not found.

M1 does not change this: the adapter still talks to the demo engine only.

## Agent-assisted zero-trust onboarding

The onboarding co-pilot lets an MCP agent inspect redacted LAN discovery
information, offer device-specific setup guidance and submit a pending
onboarding proposal for the operator, while preserving zero IP/MAC/credential
exposure to the agent, mandatory out-of-band host key confirmation and
explicit per-client opt-in:

- **Per-client opt-in.** `allowDiscoveryRead` and `allowOnboardingRequest` are
  independent booleans on each client and default to `false` (schema v7). A
  client without the required flag gets a redacted, audit-logged refusal.
- **Discovery without identifiers.** Discovery references are cryptographically
  random, per-client, 30-minute `lead_ref` handles (`ref-` plus 24 hex
  characters), bound to one client and invalidated on expiry, client
  revocation, scope withdrawal or removal of the lead. Two clients get
  different refs for the same device, and no ref is derived from the address.
  `discovered_devices` and `onboarding_guide` return strictly projected,
  agent-safe fields: `device_name`, `vendor`, `device_kind`, OS/protocol hints,
  service tags and status. Query matching runs only against those projected
  fields. Aliases carrying an address, MAC, path, fingerprint or `user@host`
  fall back to the device code; disk filesystems are reduced to a closed class
  (`local-disk`, `network-share`, `virtual-fs`, `block-device`), personal mount
  paths are redacted, and free-form service descriptions are omitted. Network
  addresses, MAC/OUI prefixes, fingerprints, usernames, paths and personal
  text are never returned; free text is sanitized at the gate and again at the
  MCP boundary.
- **Guidance is advisory.** Guides are structured device-side checklists
  (Synology DSM, QNAP QTS, Linux OpenSSH, macOS Remote Login, Windows OpenSSH,
  Android Wireless Debugging / ADB TLS) plus local-console steps. They never
  contain credentials and never trigger a connection.
- **Proposals are not registrations.** `request_onboarding` only records a
  pending proposal with a 15-minute TTL. Privileged usernames (`root`,
  `administrator`, `admin`, `system`) are refused. A client without
  `allowDiscoveryRead` receives only the minimal proposal receipt
  (`proposal_id`, `status`, `expires_at`), never discovery metadata; an
  unknown, expired or cross-client ref is refused uniformly as not found.
  Approval is local-console only (loopback, Origin and CSRF protected),
  registers the device in `pending_verify` using the lead's local endpoint,
  and leaves the host key unverified; probe and explicit fingerprint
  confirmation still follow. Rejection, expiration, client revocation,
  disabling the capability and the emergency stop all settle pending proposals
  and write redacted audit events with the generated client code, never a
  display name or caller-supplied field/tool text.
- **Password installation is local only.** The optional key installer is
  a local-console route available only for an SSH device whose host key
  fingerprint was already confirmed. It sends the password only over
  that host-key-pinned SSH connection (with keyboard-interactive fallback),
  installs the same restricted `authorized_keys` line atomically and
  idempotently, clears the password from memory on a best-effort basis, never
  logs, audits or passes the password to agents, and immediately runs
  key-based verification. By default no password persists. Root users can
  opt in to OS-keyring storage after verification. A separate keyring item
  binds the credential to the device ID, endpoint, account, SSH profile,
  host key and device public key. A local state marker blocks reuse until
  the write is verified. Failed removal is retryable. Address changes,
  host-key rebinding and revocation trigger removal. The installer and
  stored credential are never exposed to MCP.

## M2: per client credentials and the fixed inspection executor

In M2 the adapter can run in `--mode local`. It then holds no policy of its
own: it forwards each call to `POST /api/agent/call` on the loopback console
and presents a client credential.

- **Identity is the token hash.** `internal/store` keeps only the SHA-256 hash
  of a high entropy token. Manual issuance shows the token once. Default
  connections keep it under a separate OS keyring reference bound to the
  local server address. Neither mode logs or audits the token. A display
  name never takes part in authentication.
- **The two channels are separated by construction.** The agent endpoint
  requires the client credential and never accepts the management session
  token; every `/api/local` route refuses a request that carries a client
  credential with `403`.
- **Grants are per client and per device.** A device without a grant is
  invisible and unusable; an action outside the grant is refused even when the
  device is visible.
- **Whitelists come first.** A mount point or a service identifier must be on
  the preset whitelist of the device before an approval is opened and before
  any connection is made.
- **Inspection commands are fixed.** The inspection path runs platform-specific
  fixed read-only commands: `env LC_ALL=C df -B1 -P` and one
  `env LC_ALL=C systemctl show` with a fixed property list on Linux, BSD
  `df -k -P` and `launchctl print system/<label>` on macOS, one fixed
  PowerShell `Win32_LogicalDisk` / `Win32_Service` command on Windows, and
  Toybox `df -k` / `dumpsys activity services` on Android. The forced C locale
  keeps the parsed shape independent of the locale of the managed device. The
  only variable part is a service identifier that passed a strict character
  whitelist and the preset enumeration. Every remote answer is bounded, parsed
  strictly and projected before it leaves the MCP boundary.
- **Every connection is pinned.** The executor only dials through
  `sshclient.Dial` with the confirmed host key and the per device key from the
  system keyring; there is no plaintext fallback and no way to skip the
  fingerprint check.

## v0.2.0 M2: agent management, shared previews and registered read-only files

- **Real identity is always the final authority.** The loopback console still
  decides every agent call from the SHA-256 hash of the presented client token;
  `connection_check`, `devices_list`, file reads and the console preview all
  read the same client, grant, device, pause and policy state. The console can
  create clients, generate MCP instructions/config examples that reference
  a keyring ID or a token-file placeholder, without the token, run self-checks, preview
  visible devices and allowed operations, and pause or revoke a client. Client
  pause cancels that client's open approvals and proposals and bumps the policy
  version; resume keeps grants but never revives voided approvals. A client
  pause or revocation never changes another client.
- **Unified operation results.** Every local call returns `outcome` and, on
  failure, a closed `failure` (`code`, `stage`, `message`, `nextStep`,
  `outcome`, `retryable`) derived from `OperationFailure`/`OperationOutcome`.
  The same vocabulary covers onboarding, inspection, approvals, pause/revoke,
  file errors and the opt-in M3 write pilot; MCP projects only the documented
  fields.
- **Registered read-only text files (Linux SSH pilot only).** The owner
  registers a canonical absolute Linux path locally; the ledger stores the path
  and a stable opaque `file_ref` (`file-` plus random hex) that contains no
  path. Only ordinary UTF-8 text files up to 32 KiB are accepted. `file_read`
  and `file_download` are separate grantable actions; existing grants never
  gain them. The remote helper command is fixed and receives the path on
  standard input; it refuses traversal, symlinks (including parent-component
  symlinks), non-regular files, oversized files and unreadable files, and the
  client validates the framed response digest and text control bytes. The
  agent boundary and audit trail never see the path; audit records never see
  file content. `file_download` and `file_read` reuse the same pinned host-key
  connection and fail-closed audit/stop checks as the other read-only calls.
## Local file change pilot (schema 10)

The console holds the only approval authority. An agent token is insufficient for console mutations. Loopback does not isolate mutually untrusted local processes. The controller and restricted SSH account must be trusted. Each request binds its origin, file registration, host key, endpoint, credential reference, two content digests, policy generation and expiration. The local file snapshots under `blobs` are private plaintext outside SQLite. Restrict backups accordingly. They persist until removed by the operator. The registry stores the path locally. The audit trail contains no path or text.

A conditional SQLite transition consumes the pending decision with an audit event before dispatch. After dialing, the controller checks the grant, registration, policy, emergency stop, backup and audit availability again. The fixed Python helper uses descriptor-relative operations without following links, locks the private directory, checks owner, mode, link count and content version, syncs the staged file and atomically replaces the target. Every writer must honor that directory lock. A writer bypassing it can race the final check. Keep this feature off on shared or unsupported storage. The controller verifies the digest by reading back over SSH. An interrupted operation can have taken effect. It is never replayed. See [operating constraints](quickstart.md#file-change-pilot).

## M2: fail closed on the audit, never on the stop

The audit sink is checked before a call is allowed to reach a managed device:
`store.AuditWritable` performs a real write, so a read only ledger, a full
disk or an injected fault is detected. When it fails:

- every new tool call is refused with `audit_unavailable` and nothing runs on
  the managed device;
- the emergency stop, a client revocation, a grant revocation and a device
  revocation still take effect, and their result says that the audit record
  could not be written.

## M2: the emergency stop cuts running connections

Engaging the emergency stop, in this order: blocks every new call, voids every
pending and every not yet consumed approval, and cancels and closes every
controlled SSH connection that is currently running. A call that was cut off
cannot be confirmed, so it is answered and audited as `status_unknown`.
Releasing the stop never resurrects a voided approval. Revocation stays
available while the stop is engaged.

## P3: Android managed devices (Wireless ADB)

Android support is implemented as a pure-Go ADB client in `internal/adbclient`
using only the Go standard library: packet framing (`CNXN`, `AUTH`, `OPEN`,
`OKAY`, `WRTE`, `CLSE`, `STLS`), the 524-byte AOSP RSA public key encoding and
RSA PKCS#1 v1.5 SHA-1 `AUTH` token signing. HomeTower never spawns the system
`adb` daemon and never touches `~/.android/adbkey`, and every device gets its
own isolated RSA-2048 key pair and self-signed client certificate stored only
in the OS keyring under `keyring.DeviceRef(deviceID)`.

- **adb-tls (Android 11+).** `ProbeTLS` performs STLS and observes the server
  certificate SHA-256 fingerprint without authenticating. `DialTLS` pins that
  certificate on every later connection, presents the per-device TLS 1.3
  client certificate and completes `CNXN`. A rotated certificate aborts with
  the structured mismatch diff and never overwrites the binding.
- **adb-tcp (legacy Android TV / projector :5555).** `ProbeTCP` verifies TCP
  reachability and returns `adb-tcp-plaintext` / `PLAINTEXT-LAN-ONLY`.
  `DialTCP` signs the `AUTH_TOKEN` with the per-device RSA key (PKCS#1 v1.5
  SHA-1 as required by ADB) and offers the AOSP public key when the device
  asks for first-time trust. **This channel is unencrypted and suitable only
  on a trusted local network**: the protocol, wizard, device card and API
  label it explicitly as plaintext, and it must not be used across an
  untrusted network.
- **Fixed read-only inspection.** `disk_usage` runs Toybox `df -k` and reads
  1024-byte blocks into bytes; `service_health` validates the identifier and
  runs `dumpsys activity services <name>`, parsing active / inactive /
  unknown from bounded, untrusted output. Mount whitelists use the POSIX
  path rule. The same per-client isolation, one-time approvals, replay denial,
  fail-closed audit and emergency stop cut-off (closing the live ADB
  connection and returning `status_unknown`) apply to Android.
- **Revocation limitation.** Android offers no protocol for a client to
  delete its own ADB authorization from the device. Revoke therefore deletes
  the local keyring key immediately and voids approvals, but the device stays
  `remoteCleanupPending` with an honest note until the operator revokes the
  host in Android Developer Options and confirms the cleanup, which is
  recorded as `operator_declared` and never as `remote_verified`.
- **Verification status.** Verified against isolated loopback ADB mock
  servers only; real Android phone, TV and projector hardware is pending.

## v0.2.0 M1: discovery corrections, resumable onboarding and device controls

- **Discovery identity is conservative.** Two observations that share only a
  name or an IP address remain separate discovery leads; the stored identity
  includes address, port, service, hostname/name and source. A DHCP reuse or two
  devices with the same name therefore cannot silently merge. Operator edits
  (alias, group, type/OS correction) are stored on the lead and preserved by
  every scan, which only refreshes observed fields and `lastDiscoveredAt`.
- **Recognition evidence is visible.** Every lead carries `evidence` entries
  such as `source:mdns`, `vendor:Brother`, `service:SMB`, `os:txt` or
  `os:windows-hostname`. Printers, routers, switches and network appliances never
  receive a Windows hint from SMB/NetBIOS alone.
- **Onboarding is a five-step resumable state machine.** The wizard reports
  `ssh_reachable`, `fingerprint_verified`, `account_key`, `connection_verified`
  and `authorization` with `pending`, `current`, `done` or `blocked` states.
  Only `managed` proves the pinned connection was verified; a confirmed key or
  approved agent proposal never appears as connected. Failures carry a stable
  code, a safe message, an outcome and a platform-specific next step, and are
  persisted without raw remote output or credentials.
- **Pause, retest and removal are operator actions.** Pausing keeps the binding
  and credential, voids open approvals and bumps the policy version; both local
  operations and agent calls are refused with `denied_device_paused` until the
  operator resumes. A paused device never resurrects a voided approval.
  Removing an entry requires a revoked device with cleanup complete (or an
  unverified device with no credential/binding).
- **No new agent capability.** M1 adds no MCP tool and no new permission scope
  is granted. Reserved authorization scope constants and operation outcome
  values exist for M2/M3 compatibility only; existing grants keep exactly their
  previous actions.
- **Schema version 8** is additive with the usual pre-migration backup:
  device group/pause/last failure, lead alias/group/overrides/evidence/last
  discovered time and grant revocation time.

## SSH host key pinning against man-in-the-middle attacks

This is the control M1 ships:

1. **Probe.** `sshclient.Probe` performs the key exchange and returns the
   presented algorithm and its SHA-256 fingerprint. The handshake is aborted
   from the host key callback, so no username and no credential is ever sent to
   a host the operator has not confirmed.
2. **Confirmation.** The operator compares the fingerprint out of band and
   confirms it. The confirmed value must be exactly the one the last probe
   observed, so a binding can never be created for a key HomeTower has not seen.
   Only then does the device become pairable and get its own Ed25519 key.
3. **Every later connection** compares the presented key with the binding. A
   mismatch aborts the connection before authentication, returns the structured
   difference (expected and presented algorithm and fingerprint) and **never**
   overwrites the binding. An explicit new probe and confirmation is required.
4. **Endpoint change.** Changing the address or the port drops the binding and
   returns the device to `pending_verify`. Trust is never carried over from
   the old endpoint.

## Per-device keys and optional SSH bootstrap

Every device gets its own Ed25519 key pair, generated at runtime and stored in
the system keyring under `hometower:device:<id>`. An operator can explicitly request a lookup
in the local SSH config and known_hosts after confirming the device fingerprint.
Only direct matches for the account, address, port and pinned host key qualify.
Choosing an alias for installation permits reading that identity for one SSH
login. The installer rechecks the pin and system before writing any key.
It runs no config commands and stores no maintenance identity in the ledger
or keyring. Neither lookup nor installation is available through MCP.
The independent device key is required for verification and future use.

The public half is installed with a restricted option prefix
(`restrict,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty`)
and a unique marker comment, so the line can be installed precisely and removed
precisely. A cleanup removes only a line whose key material is byte for byte
the device key; every other line of the account file is preserved.

## Offline revocation and remote cleanup pending

Revocation is ordered so that a failure can never leave local access open:

1. The device is marked `revoked` and every pending or unused approval is
   voided. This happens before any network work.
2. HomeTower then tries to remove exactly the device key from the remote
   `authorized_keys`.
3. Only a confirmed removal deletes the local credential and clears
   `remoteCleanupPending`.
4. If the device is unreachable, the keyring is locked or the remote file
   cannot be read or rewritten, the device stays **remote cleanup pending**.
   The console shows the manual removal command, and local access stays refused
   even after the device comes back. The pending state is cleared only by the
   review action that confirms the removal, or by an explicit, audited operator
   confirmation of a manual removal.

## Same account isolation limitation

Clients are isolated by identity, not by operating system account. TCP loopback
(`127.0.0.1`) has no per-user OS authentication: any process running as the
same user on the machine can reach the loopback console and agent endpoint.
HomeTower v0.1.0 is intended for single-user trusted workstations only. The
MCP tool/method isolation boundary is separate from OS account isolation, and
multi-user OS accounts are not implemented in v0.1.0. Treat the user account
as the trust boundary and do not run untrusted code on the machine.

## Threats and mitigations

| Threat | Mitigation | Status |
| --- | --- | --- |
| Binding the console to a routable interface | `ValidateLoopbackAddr` refuses non loopback addresses, and `Serve` re-checks the listener | Implemented and tested |
| DNS rebinding | The Host header must be a loopback host | Implemented and tested |
| Cross site request forgery from a browser | Origin check, no CORS header, session token on mutating calls, JSON content type | Implemented and tested |
| Credential leakage into logs | The audit record has no field for commands, output, keys, paths or addresses; free text is sanitized | Implemented and tested |
| Private key material in the ledger | The ledger stores a keyRef and the public key only; a test reads the raw ledger file and asserts no key material | Implemented and tested |
| Silent trust of a host key | Probe never authenticates; binding requires an explicit confirmation of the observed fingerprint | Implemented and tested |
| Man in the middle on a later connection | Pinned host key, connection aborted on mismatch, binding never overwritten | Implemented and tested |
| Trust carried over from an old address | A changed address or port drops the binding | Implemented and tested |
| Plaintext credential storage | Secret Service only; `ErrKeyringUnavailable` and `ErrKeyringLocked` block every takeover action, with no file fallback | Implemented and tested |
| Deleting an unrelated key during cleanup | Only a line whose key material equals the device key is removed | Implemented and tested |
| Access surviving a failed revocation | The device is revoked and approvals are voided before any network work; a revoked device refuses every connection | Implemented and tested |
| Replaying an approval | Single use approvals, bound to normalized arguments | Implemented and tested |
| An approval outliving the authorization it was granted under | Revoking voids every pending and unused approval; a policy version change voids an approval created under the old policy | Implemented and tested |
| An MCP client escalating to an operator action | The adapter exposes no management method | Implemented and tested |
| A page on another loopback port reaching the console | The Origin must match the request Host exactly | Implemented and tested |
| Reading the user SSH keys | No code path reads them; the demo path has no file access at all | Implemented by construction |
| Accidental LAN scanning | Discovery is on by default only in local mode, can be paused in the console or started paused with `-discovery=false`, is never reachable in demo mode, stays strictly on private local-LAN addresses and never pairs or authenticates | Implemented and tested |
| A client credential calling a management endpoint | `/api/local` refuses any request that carries a client credential; the agent endpoint never accepts the management session token | Implemented and tested |
| A stolen or reused client token | The ledger holds only hashes. Default tokens use the OS keyring. Revocation denies access even when keyring cleanup fails. | Implemented and tested |
| A client reading a device it was not granted | Grants are per client and per device; an ungranted device is invisible and every call against it is refused before any connection | Implemented and tested |
| A client querying an arbitrary path or unit | The preset whitelist is checked before an approval is opened and before any connection; the service identifier must also pass a strict character whitelist | Implemented and tested |
| A huge or hostile remote answer | The output of one command is bounded, parsed strictly and sanitized; an address glued to other text is redacted too | Implemented and tested |
| An approval replayed concurrently | The approval is consumed by a conditional update, so at most one caller can win | Implemented and tested |
| An approval surviving a restart | Every leftover approval is canceled when the gate starts | Implemented and tested |
| A call running without an audit record | The audit sink is probed with a real write before the call is allowed; a failure refuses the call | Implemented and tested |
| A running call surviving the emergency stop | The stop cancels the context and closes the connection of every running call (SSH or ADB); the answer is `status_unknown` | Implemented and tested |
| Android device key leaking into the ledger or a shared key | Per-device RSA-2048 key stored only in the OS keyring and never in SQLite; `~/.android/adbkey` and the system `adb` daemon are never used | Implemented and tested |
| Man in the middle on adb-tls | Server certificate SHA-256 pinning and mutual TLS 1.3 with the per-device client certificate | Implemented and tested against an isolated mock |
| Plaintext adb-tcp channel | Explicit `PLAINTEXT-LAN-ONLY` observation, prominent wizard and UI warnings, POSIX whitelist and approval gates; residual risk is accepted only on trusted LANs such as Android TV / projectors | Implemented and labelled; hardware pending |
| Android ADB authorization surviving revocation | Local key deleted and approvals voided immediately; device stays `remoteCleanupPending` until an operator confirms the on-device revocation as `operator_declared` | Implemented and tested |
| An agent reading IP/MAC/fingerprint/username from LAN discovery | Discovery co-pilot tools require per-client `allowDiscoveryRead` (off by default), return only random per-client expiring `lead_ref` handles and strictly projected metadata (closed filesystem classes, redacted mounts, no service descriptions), filter queries only over projected fields, and exclude address, MAC/OUI, key, path and user fields | Implemented and tested |
| A local process running as another OS user reaching the console | Not isolated: loopback has no per-user OS authentication; v0.1.0 targets single-user trusted workstations and documents that MCP method isolation is not OS account isolation | Documented limitation |
| An agent auto-registering or auto-authorizing a device | `request_onboarding` only creates a 15-minute pending proposal; approval is local-console-only (loopback, Origin, CSRF), registers `pending_verify`, and never connects or verifies a host key | Implemented and tested |
| A request targeting a privileged account | `root`, `administrator`, `admin` and `system` (case-insensitive) are refused with `denied_invalid_argument` and guidance to use a dedicated non-admin account | Implemented and tested |
| Pending proposals surviving stop or revocation | Emergency stop, client revocation and disabling `allowOnboardingRequest` cancel pending proposals immediately and audit every cancellation | Implemented and tested |
| An SSH password leaking or being used on a different host | Installer is local-console-only, requires an already confirmed SSH host key, pins that key, zeroes the password slice, stores only by root opt-in in the OS keyring, never logs or audits the password, and immediately verifies key-based login | Implemented and tested |
| NAS appliances misidentified as Windows over SMB/NetBIOS | Linux NAS/embedded vendors (Synology, QNAP, TrueNAS, Asustor, TerraMaster, UGREEN with SSH/server, Raspberry Pi) override service-derived Windows hints for OS and server kind | Implemented and tested |

## Threats not yet addressed

- No per-user OS authentication on the loopback console: TCP loopback
  (`127.0.0.1`) is reachable by any process running as the same OS user, so
  v0.1.0 targets single-user trusted workstations only; MCP method isolation
  is not multi-user OS account isolation.
- The ledger is not encrypted at rest; it holds no credential, but it does hold
  device addresses and host key fingerprints.
- No protection against a malicious process running as the same user.
- A remote account whose shell refuses the three fixed commands cannot be
  verified or cleaned up automatically.
- `adb-tcp` is unencrypted: anyone on the same untrusted LAN path can observe
  or tamper with the plaintext ADB session, so it is deliberately limited to
  trusted local networks such as Android TV and projectors and is labeled as
  plaintext. `adb-tls` pins the server certificate on every connection after
  the operator confirms the observed fingerprint.
- Android never lets a client delete its own ADB authorization remotely, so
  revocation relies on the operator revoking the host in Developer Options
  and confirming the cleanup as `operator_declared`.
- Android support has only been verified against isolated loopback ADB mock
  servers; real Android phones, TVs and projectors are pending.

## Local owner service controls

The device settings page may request a bounded inventory of loaded systemd
services or executable OpenWrt init script names. This owner-only inventory
does not grant control, add entries to a whitelist, or expose a new MCP tool.
The controller requires the exact configured name, a managed and unpaused
Linux SSH binding, the pinned host key, the current policy, and a writable
audit ledger. One operator preview is valid per device for at most 60 seconds.
The confirmation binds the action, target, service, revision and prior state.
It is consumed before execution. An emergency stop invalidates previews.

Only start, stop and restart are available. There is no privilege escalation
or change to boot settings. Protected names include common SSH and network
services. The block list cannot cover local aliases, dependencies or custom
scripts. Allow only trusted services on trusted hosts. A successful read-back
checks the reported state, not application health or a new process identity.
An interrupted operation can have taken effect. Check status before deciding
whether to act again. HomeTower never retries a service change automatically.
