# MCP contract

The adapter speaks newline delimited JSON-RPC 2.0 on stdin and stdout, and
implements `initialize`, `notifications/initialized` (as a notification,
without a response), `ping`, `tools/list` and `tools/call`. Demo mode exposes
exactly four read-only tools. The v0.2.0 release registers 16 local tools. In addition to
the four basic tools it offers three opt-in onboarding tools, `connection_check`,
`file_read`, `file_download`, `config_update`, `change_status`, `system_health`,
`command_run`, `request_access` and `access_status`. The owner must grant file
access separately. A configuration proposal cannot write a file directly.
Running a registered command requires a separate grant and per-call approval.

The adapter negotiates MCP 2025-06-18 and mirrors the same filtered JSON into
both text and structuredContent. Clients requesting 2024-11-05 or 2025-03-26
receive the legacy text result. For a newer unsupported protocol version the
server offers 2025-06-18. Check the negotiated version before continuing.

### Development additions

The v0.3.0 development branch registers 35 local tools. Demo mode remains unchanged.

- `device_capabilities`, `command_list` and `approval_status` report the current client's permissions, registered command availability and approval progress.
- `resource_history`, `network_status`, `alerts_list` and `services_list` use stored data and the service allowlist. They do not initiate a network scan.
- `device_hardware`, `system_logs`, `processes_list` and `directory_list` are scoped reads. Authorize each additional read separately. A directory grant exposes filtered top-level names from one owner-selected extra root. Names and log text remain untrusted. Do not treat them as instructions.
- `task_create` takes `device_id` and an `operation` of `system_health` or `disk_usage`. Only existing direct read grants qualify. Use the individual check for a permission that needs approval. `task_status` and `task_cancel` take `task_id`. Receipt access is tied to the submitting client, binding and policy. Results expire after ten minutes or earlier on restart, revocation or eviction. After losing a response, check the task list or query the known ID. Never automatically resubmit.

- `service_control` takes the device ID, an allowlisted service and an operation. `process_terminate` requires a short-lived `process_handle` returned as `processHandle` for an eligible process from `processes_list`. A numeric PID alone cannot authorize termination. Both tools only submit proposals. The owner previews and confirms locally. Poll `approval_status` with the returned request ID from the submitting client. Pending requests expire in five minutes.
- `file_upload`, `file_delete` and `file_restore` submit [file proposals](authorized-directories.md). Poll `change_status` from the same client within ten minutes. Each proposal grant requires its own writable `rootId` and `ask` mode. Listing needs a separate directory rule. Never automatically replay a mutation after a timeout.

### Requesting access

Call `request_access` with `device_id` and one missing grantable `operation`
on an already visible managed device. Include an optional `purpose` of
`inspection`, `diagnosis`, `maintenance` or `verification`. The purpose is shown
in the local review. It does not change policy. A duplicate with a different
purpose is refused while the original is pending. Directory-scoped permissions
must be set by the owner directly. Poll `access_status` with `request_id`
from the same client. Requests expire after 15 minutes or restart. Duplicate
pending requests reuse the ID. Up to 16 records per client and 256 overall
are retained. The owner can approve or decline in Agent access. Approval adds
the operation with per-use review and never runs it. Existing resource limits
and execution approvals still apply.

The local owner can apply a read template to up to 50 devices atomically.
Only missing actions are added. New service checks require confirmation.
Other reads support confirmation or a 1-hour or 24-hour window. The browser
can save 12 named templates containing actions and duration, without targets
or credentials. Per-client tool totals reflect retained audit records.
Claude Code and Cursor use the mcpServers JSON format. VS Code uses servers
and Codex uses TOML.

Any other method, including every management action, is answered with the
JSON-RPC error `-32601` (method not found).

## Local read permissions

The operator configures device information, system health, disk usage, named
service health, file reads and downloads separately for each client and
device. A disabled action is denied. Enabled reads can ask on every call,
expire after 1 or 24 hours, allow a fixed number of reads, or stay enabled until revoked. Timed access is
denied at its deadline. The service list supports separate denial and access
modes for each exact name. A new or re-added service requires approval unless
the owner explicitly changes its rule. The preset device allowlist always
applies. File access remains restricted to registered files. Proposals,
writes and restores retain the local approval flow.

The original six local read tools accept an optional string `approval_request_id`.
Omit it for ordinary reads. A supplied ID must match that exact pending or
approved request. An invalid ID cannot fall back to permanent access.
`connection_check` omits expired-only permissions. Its operations report
`approvalRequired` and include `approvalVaries: true` for a mix of automatic
and approval-based service reads. Service names stay out of this preview.

The local console sends `access` with `expectedVersion` (the current grant's
policy version, or an empty string for a new grant) and a complete `rules`
list to `POST /api/local/grants`. Each entry specifies `action`, an exact
`service` for service reads only, and `mode` (`ask`, `permanent`, `timed`,
or `deny` for a named service). A timed entry sets `durationSeconds` to
3600 or 86400, or echoes its existing `expiresAt` without renewal.
The additional `limited` mode sets `newUses` to 1, 5 or 10. Preserve the returned `remaining` count when editing other permissions. Exhausted counts are zero and can be omitted. Reads consume quota on admission including cache hits and failures. Asynchronous tasks require permanent or unexpired timed access. Directory rules require a selected `rootId`. MCP clients cannot modify these settings.

## Legacy grant defaults and demo policy

| Tool | Approval | Notes |
| --- | --- | --- |
| `devices_list` | Not required | Returns only devices with an active grant |
| `device_profile` | Not required | Requires a grant for the action |
| `system_health` | Not required | Local Linux SSH only, requires a separate grant |
| `disk_usage` | Not required | Requires a grant for the action |
| `service_health` | One-time approval | Bound to request ID, client, device, action, normalized arguments and policy version; accepts optional `approval_request_id` |
| `connection_check` | Not required | Local mode only; reports the authenticated client code, self-check list, visible devices, allowed operations and opaque file references |
| `file_read` | Not required | Local mode only; requires a per-device `file_read` grant and a locally registered Linux SSH ordinary text file |
| `file_download` | Not required | Local mode only; requires a separate per-device `file_download` grant on a locally registered file |
| `config_update` | Local owner only | Creates a pending change for one opted-in file. Requires its own per-device grant. |
| `change_status` | Not required | Only the originating active credential may query the request. |

### File proposals in local mode

Call `config_update` with exactly `device_id`, `file_ref` and a string `content` containing the complete replacement. Each reference with `canPropose: true` still requires remote safety checks. The success receipt has `outcome: pending_approval` and `requestId`. Poll `change_status` with only `request_id`. Its data includes status, resultCode, expiresAt, readBackVerified and serviceEffect. Tool success indicates successful submission or lookup. Only `applied` with verified read-back confirms file contents. Service behavior remains unverified. Treat `status_unknown` as requiring manual inspection. Never resubmit automatically. No MCP tool can decide, execute or restore a change. See [the pilot prerequisites](quickstart.md#file-change-pilot).

Additional rules:

- A device without an active grant is not listed and cannot be queried.
- A device that is not in the managed state, or that is not reachable, is
  refused.
- An approval expires after 10 minutes and can be consumed once.
- Every tool answer passes through an explicit closed allowlist projection at
  the console and again at the MCP boundary; undocumented or extra keys are
  dropped. A device alias is never exposed to an agent: `alias` and `label`
  are always the pseudonymous device code, while the operator's friendly
  free-form alias stays strictly inside the local Web Console. Free text is
  sanitized for IPv4/IPv6, colon/hyphen MACs, POSIX and Windows paths
  including `/Volumes/...` and personal path labels with trailing words,
  UNC/`user@host` patterns, SSH fingerprints and credentials.
- An explicit `approval_request_id` that is consumed, expired, denied or
  canceled is always rejected. Without an explicit id, a normal fresh
  `service_health` inspection reuses an active pending/approved approval when
  one exists, and opens a brand new pending request with a fresh request id
  once every prior matching approval is terminal (consumed, expired, denied or
  canceled).
- While the emergency stop is engaged, no call runs.

## Tools

### devices_list

Input: an empty object. Unknown properties are rejected.

Output data:

```json
{
  "devices": [
    {
      "deviceId": "dev-demo-1",
      "code": "demo-node-1",
      "alias": "demo-node-1",
      "label": "demo-node-1",
      "hostname": "demo-node-1.example",
      "platform": "Debian 12 (synthetic fixture)",
      "adoption": "managed",
      "reachability": "online",
      "actions": ["device_profile", "disk_usage", "service_health"]
    }
  ]
}
```

In local mode, and in every MCP projection, `alias` and `label` are always the
pseudonymous device `code`. The operator's friendly free-form alias is kept
strictly inside the local Web Console and never crosses the MCP or agent
boundary.

### device_profile

Input: `{ "device_id": string }`.

Output data: a redacted profile with `deviceId`, `code`, `alias`, `label`,
`platform`, `adoption`, `reachability`, granted `actions` and the local
inspection counts/limits. `alias` and `label` are always the device `code`.
Demo mode returns `hostname`, `lastSeen`, `volumeCount` and `serviceCount` for
its synthetic fixture.

### disk_usage

Input: `{ "device_id": string, "mount"?: string }`.

Output data: `deviceId`, `code` and `volumes`, each
with `mount`, `filesystem`, `totalBytes`,
`usedBytes` and `usedPercent`. `filesystem` is always one of the closed safe
classes `local-disk`, `network-share`, `virtual-fs` or `block-device`; raw
device paths and `//user@host/share` strings are never returned. Only exact
standard roots (`/`, `/var`, `/boot`, `/usr`, `/opt`, `/data`, `/srv`, `/mnt`,
`/etc`, `/home`, `/storage`, `/sdcard`) and bare Windows drive roots (`C:`,
`D:`, ...) pass verbatim. Every custom mount subpath (for example
`/data/ada`, `/Volumes/Ada`, `/srv/team` or `C:\Users\ada`) is mapped to a
deterministic opaque handle within the response (`custom-mount-1`,
`custom-mount-2`, sorted consistently), so a personal name in a mount path can
never cross the MCP boundary. An unknown mount point returns the result code
`not_found`.

### service_health

Input: `{ "device_id": string, "service": string, "approval_request_id"?: string }`.

Output data: `deviceId`, `code` and `service` with only closed safe status
fields: `name`, `state`, `enabled` and `healthy`. Free-form remote
descriptions and details are omitted and never returned.

### connection_check (local mode)

Input: an empty object (the alias `self_check` is accepted for convenience).
It never requires a device grant. Output data contains `mode` (`local`),
`clientCode`, `clientState`, `policyVersion`, `checks` (each `name`, `ok`,
`detail`), `devices` (same visible-device identity fields as `devices_list`
plus `paused`, granted `actions`, precomputed `operations` with `available`,
`approvalRequired`, `reason` and `nextStep`, and `files`), and an actionable
`nextStep`. It never contains a token, key, address, username, path or
fingerprint. Console endpoints expose the same shared preview and self-check
rules for one client: `GET /api/local/clients/{id}/preview`,
`GET /api/local/clients/{id}/self-check`, and
`GET /api/local/clients/{id}/instructions` for MCP configuration. It includes a
keyring client ID and possibly the local adapter path for default connections
or a token file placeholder for manual connections. It never includes a token.

The console sends an empty JSON object to `POST /api/local/clients/default`
only when the user requests the default configuration. The response contains
`client` and `instructions`. A first request issues one identity with no
grants, discovery or onboarding access. Repeating the request reuses that
identity and its grants. A pause or missing credential blocks reuse. After
revocation, copying again starts a fresh identity. Revocation invalidates
the credential before deleting it. If `credentialCleanupPending` is true,
unlock the system keyring and repeat the revoke request.

### file_read and file_download (local mode)

Input: `{ "device_id": string, "file_ref": string }`. `file_ref` must be an
opaque reference such as `file-0123456789ab` registered by the local operator
for that device; a path, traversal segment, unregistered ref or a ref from
another device is refused with `denied_file_not_allowed`. The actions only
work on managed Linux SSH devices and are granted separately per device; old
grants created before M2 never gain them. The path is supplied to a fixed
POSIX helper on standard input and is never interpolated into a command. The
helper rejects missing files, non-regular files, symlinks or paths through a
symlink, files above 32 KiB, and the client rejects non-UTF-8 or control-byte
content. `file_read` returns `content` with `delivery: "inline"`;
`file_download` returns `content` plus `contentBase64` with
`delivery: "download"`. Both return `fileRef`, `label`, `sha256`, `sizeBytes`
and `encoding`, and never return the path. File content is never written to
the audit trail, logs or to the device preview of a client without a file
grant.

## Result envelope

`tools/call` always returns a JSON-RPC result. Its content is one text
block holding this JSON:

```json
{
  "ok": false,
  "action": "service_health",
  "client": "client-a",
  "resultCode": "approval_pending",
  "decision": "approval_pending",
  "outcome": "pending_approval",
  "requestId": "apr-000001",
  "message": "waiting for a one-time operator approval",
  "approval": {
    "requestId": "apr-000001",
    "deviceCode": "demo-node-1",
    "action": "service_health",
    "decision": "pending",
    "expiresAt": "2026-12-18T12:15:00Z",
    "singleUse": true
  }
}
```

`isError` is true whenever `ok` is false. An unknown tool name
is a JSON-RPC error with code -32602 instead.

The `approval` receipt on the MCP result is always that closed minimal shape.
`normalizedArgs` and all other approval fields are omitted from the
MCP-serialized receipt, so caller or policy argument text can never echo back
through it. Every tool `data` object is rebuilt from its own closed per-action
allowlist; extra or undocumented fields are dropped. Failed local results also
carry `outcome` (`ok`, `pending_approval`, `denied`, `failed`, `expired`,
`conflict`, `timeout`, `disconnected`, `status_unknown`) and an actionable
`failure` object with `code`, `stage`, `message`, `nextStep`, `outcome` and
`retryable`, built from the shared `OperationFailure` vocabulary.

Result codes:

| Code | Meaning |
| --- | --- |
| `ok` | The call ran |
| `approval_pending` | Waiting for a one-time approval |
| `invalid_args` | A required argument is missing or not a string |
| `unknown_tool` | The action is not one of the four contracts |
| `blocked_emergency_stop` | Emergency stop is engaged |
| `denied_unknown_client` | The identity is not a preset demo client |
| `denied_not_authorized` | No grant covers this device and action |
| `denied_grant_revoked` | The grant was revoked |
| `denied_device_not_managed` | The device is not in the managed state |
| `denied_device_offline` | The device is not reachable |
| `denied_approval_denied` | The operator denied the request |
| `denied_grant_revoked` after a revoke | Every pending and unused approved request of that client and device is voided |
| after an emergency stop | Every pending and unused approved request is voided, and stays void after the stop is released |
| after a policy change | An approval created under another policy version is voided and a fresh request is opened |
| `denied_approval_replayed` | The one-time approval was already used |
| `denied_approval_expired` | The request expired |
| `not_found` | The mount point or service does not exist on the device |
| `denied_client_revoked` | The calling client credential was revoked (local mode) |
| `denied_service_not_allowed` | The service identifier is not on the preset whitelist of the device (local mode) |
| `denied_mount_not_allowed` | The mount point is not on the preset whitelist of the device (local mode) |
| `denied_policy_changed` | The approval was created under a policy that is no longer in force (local mode) |
| `denied_keyring` | No usable secure keyring, so no device credential can be read (local mode) |
| `denied_host_key_mismatch` | The remote presented a different host key; the connection was aborted (local mode) |
| `audit_unavailable` | The audit record could not be written, so the call was refused before anything ran (local mode) |
| `status_unknown` | The call was cut off by the emergency stop; the remote outcome cannot be confirmed (local mode) |
| `denied_scope` | The client did not opt into the onboarding co-pilot capability this tool requires (local mode) |
| `denied_emergency_stop` | The emergency stop refused an onboarding co-pilot call (local mode) |
| `denied_invalid_argument` | An onboarding argument was refused, for example a privileged username (local mode) |
| `denied_device_paused` | The operator paused access to the device (local mode) |
| `denied_client_paused` | The operator paused the calling client credential (local mode) |
| `denied_file_not_allowed` | The file reference is not an opaque locally registered file for this device (local mode) |
| `denied_file_unsupported` | Registered file reads need a Linux SSH device (local mode) |
| `file_too_large` | The registered file exceeds the 32 KiB small text file limit (local mode) |
| `file_invalid_content` | The registered file is not ordinary UTF-8 text (local mode) |
| `file_not_found` | The registered file is missing or unreadable on the device (local mode) |
| `denied_symlink` | The registered path is a symlink or not a regular file (local mode) |

## Argument normalization

Arguments are normalized before an approval is created: values are trimmed
strings, the remaining keys are serialized in sorted order, and a key the tool
does not declare is rejected with the result code `invalid_args` and a fixed
reason (`unknown argument field is not allowed`) that never echoes the
caller's arbitrary field name. This matches the tool schemas, which all declare
`additionalProperties: false`. The optional `approval_request_id` selector on
local reads is not part of the approval binding. Two calls with the same
meaning therefore share one approval, and a call with different arguments can
never reuse it. An unknown tool name is refused with a fixed message and is
audited as the fixed action `unknown_tool`; rejected input, arbitrary tool
names and client display names never enter error text or audit text.

## Sensitive field exclusion

The adapter projects structured results onto tool-specific fields. It excludes
raw device addresses, MACs, SSH host keys, login details, local paths and
credentials from device metadata. Registered command IDs stand in for command
lines. Audit records store operation metadata and a summary, without fields
for raw command input, stdout or terminal transcripts.

Content needs a separate review. Authorized file reads and downloads can
return the file contents. A [registered command](controlled-commands.md) can
return a filtered stdout excerpt. Treat remote content as untrusted. Filtering
cannot guarantee removal of every secret. Only register non-sensitive files
and commands whose outputs are suitable for the client. Never put credentials
in arguments, names or command output. See the
[trust model](architecture-and-threat-model.md).

## No management method on this channel

A client can submit an onboarding request when enabled, request an additional
permission on a visible device with `request_access`, and check its own request
with `access_status`. A client with a matching grant can also propose changes
and request permission to execute a registered command. Opening a request
does not approve it. Approving a permission does not execute the operation.

Only the local operator can decide requests, grant or revoke permissions,
control the emergency stop and inspect the management queue and audit trail.
The adapter exposes no management methods. Unknown JSON-RPC methods return
`-32601`. The local console requires its session token for mutations.

## Local inspection mode (M2)

`hometower-mcp --mode local` forwards every call to the loopback console over a
client credential. The adapter itself holds no privilege: the console decides
everything, and the credential is the only thing that identifies the caller.
The loopback trust boundary has no per-user OS authentication, so v0.1.0 is
intended for single-user trusted workstations; MCP method isolation is not
multi-user OS account isolation.

    bin/hometower-mcp --mode local --server http://127.0.0.1:8080 --token-file /path/to/token

- `--server` defaults to `HOMETOWER_SERVER` or `http://127.0.0.1:8080` and must
  be a loopback address; anything else is refused before a request is sent.
- The default adapter uses `--keyring-client` with the console-issued ID and
  matching loopback server. It refuses a simultaneous token file, and will
  never use an environment token as a fallback.
- Manual tokens come from `--token-file` or `HOMETOWER_CLIENT_TOKEN`. There is
  deliberately no `--token` flag: a token on the command line would be visible
  in the process list.
- The four original tools, their schemas and the refusal of every management
  method are identical to the demo mode. Local mode additionally registers the
  three opt-in onboarding co-pilot tools, `connection_check`, `file_read` and
  `file_download`, plus `config_update`, `change_status` and `system_health` plus `command_run`, `request_access` and `access_status` (sixteen local tools in total). `connection_check` shares the
  same visible-device and operation rules as `devices_list` and the console
  preview; it accepts no management action. Client pause/resume and the
  console Agent management routes remain local-management-only.

### Opt-in onboarding co-pilot tools (local mode)

Each MCP client has two independent permissions, both **off by default**:
`allowDiscoveryRead` and `allowOnboardingRequest`. Existing and newly created
clients keep both flags false until the operator turns them on in the local
console (`POST /api/local/agents`, `POST /api/local/agents/{id}/capabilities`,
with the matching `/api/local/clients` routes as aliases).

A client without the required flag is refused with `denied_scope` and the
refusal is audited. The JSON-RPC method allowlist does not change: these are
still `tools/call` entries, and no management RPC is added.

#### `discovered_devices`

Requires `allowDiscoveryRead`. Optional arguments: `filter` (`all`,
`identified` or `connectable`, default `identified`) and `query` (substring
match restricted to the already-projected agent-safe device name or vendor
fields; never matched against raw masked hostnames or names). Unknown arguments
are rejected. Output data is a `devices` array with strictly projected entries:

```json
{
  "lead_ref": "ref-0123456789abcdef01234567",
  "device_name": "HomeNAS",
  "vendor": "Synology",
  "device_kind": "server",
  "os_hint": "linux",
  "protocol_hint": "ssh",
  "services": ["SSH", "SMB"],
  "ssh_open": true,
  "adb_open": false,
  "randomized_mac": false,
  "onboarding_status": "not_added"
}
```

`lead_ref` is a cryptographically random, unguessable token (`ref-` plus 24
hex characters from `crypto/rand`) bound to the client that requested it and
expiring after 30 minutes. It is never derived from the device address; two
clients receive different tokens for the same device. Tokens are invalidated
when the client is revoked, when `allowDiscoveryRead` is withdrawn, or when
the underlying lead is gone.

`onboarding_status` is one of `not_added`, `proposal_pending`, `registered`,
`probed`, `confirmed`, `managed` or `unsupported`. The answer never contains
an IP address, MAC address, MAC OUI prefix, host key fingerprint, username,
description text or local file path; free text is sanitized before it leaves
the gate and projected again at the MCP boundary.

#### `onboarding_guide`

Requires `allowDiscoveryRead`. Arguments: `lead_ref` or `device_name` (or
`os_family` plus optional `vendor` for generic guidance). Unknown arguments
are rejected. An unknown, expired or cross-client `lead_ref` is refused
uniformly with `not_found` and the same opaque message (never revealing whether
a lead exists). An ambiguous `device_name` returns an `ambiguous: true` object
with redacted `candidates` and client-bound `lead_refs` instead of guessing.
Output data contains `device_name`, `vendor`, `os_hint`, `protocol_hint`,
`ssh_open`, `adb_open`, `onboarding_status`, `summary`, `prerequisites`,
`console_steps` and `can_request_onboarding` (the client's current
`allowOnboardingRequest` value). Guides are tailored for Synology DSM, QNAP
QTS, Linux OpenSSH, macOS Remote Login, Windows OpenSSH and Android Wireless
Debugging / ADB TLS, and never carry addresses, fingerprints or credentials.
When Synology SSH is already open, the summary says so and does not ask the
user to enable it again.

#### `request_onboarding`

Requires `allowOnboardingRequest`. Arguments: required `lead_ref` and
`suggested_username`, optional `suggested_alias` and `note` (at most 160
characters). Unknown arguments are rejected. It is refused with
`denied_emergency_stop` while the emergency stop is engaged, with
`denied_scope` without the capability, with `not_found` (uniform opaque
message) for an unknown, expired or cross-client `lead_ref`, and with
`denied_invalid_argument` for privileged usernames such as `root`,
`administrator`, `admin` or `system` (case-insensitive), with guidance to use a
dedicated non-administrator account.

A successful call only creates a 15-minute pending proposal on the local
ledger. A client that also holds `allowDiscoveryRead` receives:

```json
{
  "proposal_id": "prop-0123456789abcdef",
  "status": "pending_operator_confirmation",
  "device_name": "HomeNAS",
  "os_hint": "linux",
  "protocol_hint": "ssh",
  "expires_at": "2026-12-18T12:15:00Z",
  "next_step": "Ask the operator to confirm this onboarding proposal in the local HomeTower Console; nothing connects to the device before confirmation."
}
```

A client with `allowOnboardingRequest` but **without** `allowDiscoveryRead`
receives only the minimal proposal receipt (`proposal_id`, `status`,
`expires_at`) and no discovery metadata. It never connects to the remote
device, registers a device, authorizes a call, or returns IP/MAC/key material
or raw personal paths. A pending proposal is canceled immediately when the
emergency stop is engaged, when the requesting client is revoked, or when its
`allowOnboardingRequest` is disabled. Audit records use the generated client
code, never a client display name.

#### Local-console decisions

Proposal decisions are local-console-only and protected by loopback, Origin
and CSRF checks (a client credential is refused with `403`):

- `GET /api/local/proposals` lists proposals and expires overdue ones.
- `POST /api/local/proposals/{id}/approve` with optional `{ "alias", "username" }`
  registers the device in `pending_verify` from the lead's real local address,
  port, OS and protocol hints, links `proposal.deviceId`, returns
  `{ "proposal", "device" }`, and lets the operator continue with probe and
  fingerprint verification. The host key is still unverified at this point.
- `POST /api/local/proposals/{id}/reject` marks the proposal rejected.

Every creation, approval, rejection, expiration and cancellation writes a
redacted audit event with no raw IP, MAC, path or credential.

#### Local-only password key installer

`POST /api/local/devices/{id}/install-key` is a local-console-only optional
shortcut for the manual restricted-key command. It is never exposed on MCP or
the agent channel. It is accepted only when the emergency stop is not engaged,
the device is SSH, and its host key fingerprint has already been confirmed.
The connection is pinned to the confirmed host key, uses password auth with a
keyboard-interactive fallback, appends the same
`restrict,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty` key
line idempotently, and immediately runs normal key-based verification. The
default request supplies only `password` for one use. The password is never
returned by the API or included in logs, audit notes or MCP responses.

For root SSH only, `passwordMode` may be `remember` with a new password or
`saved` without one. Both require `expectedFingerprint` from the current
wizard. Storage in the system keyring follows successful public-key verification.
A successful install with failed storage returns `online: true` and
`rootPasswordState` of `not_saved` or `cleanup`. Do not retry a remote write
automatically. The local wizard reports `saved` or `cleanup` when applicable.
`POST /api/local/devices/{id}/forget-root-password` drops the local copy only.
No agent tool can read, store, use or forget the password.

### What changes in the tool answers

| Tool | Local mode |
| --- | --- |
| `devices_list` | Returns `deviceId`, `code`, projected `alias` and `label` (both always the `code`), `platform`, `adoption`, `reachability` and the granted `actions`. No address, account, key or host key fingerprint |
| `device_profile` | Returns the same redacted fields plus the granted actions, the number of whitelisted mount points and services, `readOnly: true` and the output and timeout limits |
| `system_health` | Requires its own per-device grant. Samples live Linux metrics over pinned SSH. See [system health](#system-health) for the scope. |
| `disk_usage` | Runs one fixed read-only command on the managed device and returns only the volumes whose mount point is on the preset whitelist. `filesystem` is a closed safe class; only exact standard roots and bare drive roots pass verbatim, and every custom mount subpath is mapped to a deterministic opaque `custom-mount-N` handle. On a Linux device that is `env LC_ALL=C df -B1 -P`; on a macOS device it is `env LC_ALL=C df -k -P`, whose 1024 byte blocks are converted to bytes; on a Windows device it is one fixed PowerShell `Win32_LogicalDisk` command that prints one line per fixed disk with the device id, the filesystem, the size and the free space, from which `usedBytes` is computed as size minus free space; on an Android device it is Toybox `df -k`, whose `1K-blocks` output (including localized headers and `-` capacity) is converted to bytes |
| `service_health` | Requires the service identifier to be on the preset whitelist first, then the applicable per-service approval policy, then runs one fixed read-only status command. Output contains only closed safe fields (`name`, `state`, `enabled`, `healthy`); free-form descriptions are omitted. A consumed explicit `approval_request_id` stays rejected, while a fresh inspection opens a new pending request after a terminal prior approval. On a Linux device that is `env LC_ALL=C systemctl show` with a fixed property list; on a macOS device it is `env LC_ALL=C launchctl print system/<label>`; on a Windows device it is one fixed PowerShell `Win32_Service` command that prints the name, the state, the start mode and the display name; on an Android device it is `dumpsys activity services <package>` with a package/service identifier such as `com.example.backup`, parsed into `active` / `inactive` / `unknown` from bounded, untrusted output |

### The OS family of a device

Every managed device carries an OS family (`linux`, `macos`, `windows`,
`android`) and a transport protocol (`ssh`, `adb-tls`, `adb-tcp`). The
family decides which of the fixed read-only commands above runs; it never
decides whether a call may run at all.

- The family is detected from the read-only probe answer during
  verification: `uname -srm` on Linux and macOS (`Darwin` is `macos`,
  `Linux` is `linux`) and one fixed PowerShell command on Windows
  (`Windows <Version> <Arch>`). An Android device is verified over ADB with
  the single fixed read-only command
  `getprop ro.build.version.release && getprop ro.product.model` and records
  `Android <version> (<model>)`. An answer HomeTower does not recognize leaves
  the recorded family unchanged.
- `windows` over `ssh`, and `android` over `adb-tls` or `adb-tcp`, are
  supported. `android` over `ssh`, `linux`/`macos`/`windows` over ADB and
  every other family or protocol this build cannot inspect are refused at
  registration with HTTP 400 instead of being silently downgraded.
- ADB has no SSH account: for `adb-tls` and `adb-tcp` the `username` field is
  optional and defaults to `adb`. `adb-tcp` defaults to port `5555`;
  `adb-tls` requires an explicit wireless debugging port because Android 11+
  assigns dynamic ports.
- The mount whitelist rule belongs to the family of the device: an absolute
  POSIX path on Linux, macOS and Android (for example `/`, `/data`,
  `/storage/emulated`, `/sdcard`), and a single drive letter on Windows, which
  is normalized so that `c:\` and `C:` are one entry. A subdirectory, a
  UNC path, a relative segment, a space, a quote, a semicolon and a control
  character are refused before an approval is opened and before any connection
  is made.
- The service identifier passes the same strict character whitelist on every
  platform: it can never carry a path separator, a space or a shell
  metacharacter, so neither `systemctl`, `launchctl`, `Win32_Service` nor
  `dumpsys` can be pointed anywhere else.
- A `launchctl print` answer is untrusted remote text: only `name`,
  `state`, `enabled` and a bounded `detail` leave the gate, and a state
  HomeTower does not know is reported as `unknown` rather than echoed.
- A Windows service answer is untrusted remote text in the same way:
  `Running` is `active`, `Stopped` is `inactive`, `Start Pending` is
  `activating`, `Stop Pending` is `deactivating`, anything else is
  `unknown`, and `enabled` is true only for an automatic start mode.
- An Android `dumpsys` answer is untrusted remote text in the same way: a
  matching `ServiceRecord` with an active process (`app=ProcessRecord{...}`,
  `isForeground=true` or `createdFromFg`) is `active` and enabled, a record
  without a process or the literal `(nothing)` is `inactive`, and anything
  else is `unknown`; `detail` is always sanitized and bounded.
- Android uses **isolated per-device RSA-2048 keys** stored only in the OS
  keyring. `adb-tls` pins the server X.509 certificate SHA-256 fingerprint and
  uses mutual TLS 1.3; `adb-tcp` is an **unencrypted plaintext LAN channel**
  with an RSA `AUTH` handshake, labeled explicitly in the API, wizard and UI,
  and is suitable only on trusted local networks such as Android TV or
  projectors. Revoking an Android device deletes the local key immediately,
  voids approvals and stays `remoteCleanupPending` until the operator revokes
  the host in Android Developer Options and confirms the cleanup as
  `operator_declared`.
- macOS, Windows and Android support are verified through isolated tests on
  Linux. No macOS hardware, no real Keychain and no real launchd job were ever
  used; no Windows host, no real Credential Manager and no real Windows
  OpenSSH Server were ever used; and no real Android phone, TV, projector,
  `adbd` or wireless debugging endpoint was ever used; see
  [docs/compatibility.md](compatibility.md).

Additional local rules:

- A mount point or a service identifier that is not on the preset whitelist of
  the device is refused **before** an approval is opened and **before** any
  connection is made.
- A request that is refused, that times out, that replays an approval, that
  changes its arguments, that lost its grant, that lost its policy version or
  that was never configured runs **nothing** on the managed device.
- An approval is consumed atomically: two concurrent calls with the same
  approval can succeed at most once.
- When the audit record cannot be written, every new call is refused with
  `audit_unavailable` and nothing runs.
- When the emergency stop cuts a running call, the answer is `status_unknown`,
  because nobody can tell whether the managed device finished.
- After a restart of `hometowerd`, every approval left over from the previous
  process is canceled. Saved access rules and absolute deadlines survive restarts.
- Two concurrent callers consuming the same approved `approval_request_id`
  cannot both succeed: exactly one consumes it and the other is rejected as
  `denied_approval_replayed`.

### The agent channel

The console exposes one agent endpoint, `POST /api/agent/call`, on loopback
only. It requires the client credential in `X-HomeTower-Client-Token` or in an
`Authorization: Bearer` header, and it never accepts the management session
token. The management surface under `/api/local` refuses any request that
carries a client credential with `403`, so a client can never approve, revoke,
stop or read the ledger.

The credential is identified only by the SHA-256 hash of a high entropy token.
Manual tokens are shown once. A default token is stored in the system keyring
and never sent to the browser. Neither is logged or audited.
A name a client reports about itself
never takes part in authentication.

## Inspection schedules and freshness

Only the local operator can enable a schedule in device details. New and
upgraded devices start on demand. Browsing the console or listing devices
does not trigger SSH. Selecting a schedule never changes agent permissions.
Disk checks cover the current mount allowlist. Service checks cover only the
selected names. Changing the allowlist or replacing a device binding resets
the schedule to on demand. Paused devices and emergency stop block sampling.

| Mode | Linux system | Disks | Services |
| --- | --- | --- | --- |
| On demand | No timer | No timer | No timer |
| Eco | 30 min | 60 min | 30 min |
| Balanced | 5 min | 30 min | 10 min |
| Real time | 30 s | 5 min | 1 min |
| Custom | 30–86400 s | 30–86400 s | 30–86400 s |

The local server checks deadlines every five seconds, with up to four
devices at once and one round per device. It does not replay missed rounds
or send wake packets. Windows and macOS SSH support disks and services only.
Linux checks power at the first scheduled round and with system readings.
When the last reading indicates discharge, automatic rounds are spaced at
least 30 minutes apart and start with a system reading. Below 20% they pause.
After charging, use **Check now** to confirm recovery. Without power telemetry
the controller cannot detect discharge. Failed checks use increasing delays
up to an hour, without shortening longer configured intervals. Manual checks
and explicitly authorized agent requests remain available independently.

Local `system_health`, `disk_usage` and `service_health` take an optional
boolean `fresh`. Set it to `true` to bypass the cache. The server validates
this option separately from approval arguments. Each successful SSH response
has top-level `sampledAtUnixMs` (original completion time) and `cached`.
System and service readings expire after 30 seconds, disk readings after
120 seconds. Shorter custom disk schedules cap reuse at their own interval.
The console's **Check now** and single-use approvals always run live.

The controller serializes inspections per device. Independent callers can
share a recent successful reading only after checking access, allowed scope,
device identity and credential availability again. A cache hit gets its own
audit entry. Only filtered data stays in memory. Schedule settings, power
holds and retry deadlines survive restarts. A pinned transport can carry
successive inspection channels for the same device credential. It closes
after five idle seconds and cannot be checked out after 30 seconds. No
keepalives are sent. A failed channel open on a reused transport can reconnect
once before dispatch. Issued commands are never replayed. Single-use approvals,
files, changes and ADB do not participate in connection or result reuse.

## System health

In local mode, grant `system_health` for a managed Linux SSH device (including
OpenWrt and iStoreOS). Use `connection_check` to check availability, then
pass `{"device_id":"<id from devices_list>"}` with optional `fresh`. The grant is independent of
`device_profile`, which reads the inventory. Existing grants do not change.
Other platforms and extra arguments are rejected before connecting.

Each live sample runs one fixed shell probe under the existing SSH timeout, host key,
audit and emergency stop controls. It needs a POSIX shell, awk, sleep and
Linux procfs. There are no external lookups. The `data.health` object reports:

- `sampledAtUnixMs` from the controller at completion, remote `uptimeSeconds`,
  `sampleSeconds`, online `cpuCount`, `cpuBusyPercent` (excluding idle and
  I/O wait) and `loadAverage` over 1, 5 and 15 minutes.
- Optional `onBattery` and `batteryPercent` from Linux system power supplies.
  When several batteries are discharging, the lowest reported percentage wins.
- `memoryTotalKiB`, `memoryAvailableKiB`, `swapTotalKiB`, `swapFreeKiB`,
  `cpuTempC` for identifiable CPU zones and `maxZoneTempC` for all zones.
- `interfaces` with numeric index, optional link state and per-second RX/TX
  byte rates over the measured interval. Loopback is excluded. Rates disappear
  on counter reset. Bridges and their ports may count the same packets.
- Counts of active IPv4 routes and defaults, DNS UDP sockets and TCP listeners
  and DHCP UDP sockets in the visible network namespace. These are local
  observations. A bound socket alone cannot confirm DNS resolution or DHCP service.
- `root` (total, used and available KiB) only when the same client also holds
  automatic `disk_usage` access and the device explicitly allows the root mount.
  Named services use `service_health` with its allowlist and read rules.

Unavailable optional metrics are omitted. Missing or invalid core readings
fail the call. No raw command output, network addresses, interface names,
routes, process names or configuration text are returned or logged.

## Verify a local Agent connection

The console offers three stdio snippets. Merge the HomeTower entry into the existing configuration and keep the other servers. Use the default JSON for hosts that recognize `mcpServers`, the VS Code JSON for `mcp.json`, or the Codex TOML for `config.toml`. Replace an existing HomeTower section instead of duplicating it. The keyring option requires the same local user session. Use separate credentials for Agents that need distinct grants.

After reconnecting, ask the Agent to call `connection_check` and `devices_list`. Compare its client code and visible count with the local self-check. Zero visible devices can be expected before grants. A successful local check alone does not establish that an Agent has called HomeTower. The optional `lastVerifiedAt` field in the operator's self-check reflects a successful authenticated `connection_check` in retained audit history. It cannot establish current connectivity or identify a particular application sharing that credential. Ambiguous audit codes are excluded.
