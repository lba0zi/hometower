# MCP contract

The adapter speaks newline delimited JSON-RPC 2.0 on stdin and stdout, and
implements `initialize`, `notifications/initialized` (as a notification,
without a response), `ping`, `tools/list` and `tools/call`. It exposes
exactly four tools. All of them are read-only.

Any other method, including every management action, is answered with the
JSON-RPC error `-32601` (method not found).

## Default policy

| Tool | Approval | Notes |
| --- | --- | --- |
| `devices_list` | Not required | Returns only devices with an active grant |
| `device_profile` | Not required | Requires a grant for the action |
| `disk_usage` | Not required | Requires a grant for the action |
| `service_health` | One-time approval | Bound to request ID, client, device, action, normalized arguments and policy version |

Additional rules:

- A device without an active grant is not listed and cannot be queried.
- A device that is not in the managed state, or that is not reachable, is
  refused.
- An approval expires after 10 minutes and can be consumed once.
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
      "hostname": "demo-node-1.example",
      "platform": "Debian 12 (synthetic fixture)",
      "adoption": "managed",
      "reachability": "online",
      "actions": ["device_profile", "disk_usage", "service_health"]
    }
  ]
}
```

### device_profile

Input: `{ "device_id": string }`.

Output data: a redacted profile with `deviceId`, `code`,
`hostname`, `platform`, `adoption`,
`reachability`, `lastSeen`, `volumeCount` and
`serviceCount`.

### disk_usage

Input: `{ "device_id": string, "mount"?: string }`.

Output data: `deviceId`, `code` and `volumes`, each
with `mount`, `filesystem`, `totalBytes`,
`usedBytes` and `usedPercent`. An unknown mount point
returns the result code `not_found`.

### service_health

Input: `{ "device_id": string, "service": string }`.

Output data: `deviceId`, `code` and `service` with
`name`, `state`, `enabled` and `detail`.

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
  "requestId": "apr-000001",
  "message": "waiting for a one-time operator approval",
  "approval": { "...": "the pending approval record" }
}
```

`isError` is true whenever `ok` is false. An unknown tool name
is a JSON-RPC error with code -32602 instead.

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

## Argument normalization

Arguments are normalized before an approval is created: values are trimmed
strings, the remaining keys are serialized in sorted order, and a key the tool
does not declare is rejected with the result code `invalid_args`. This matches
the tool schemas, which all declare `additionalProperties: false`. Two calls
with the same meaning therefore share one approval, and a call with different
arguments can never reuse it.

## Sensitive field exclusion

Never returned by any tool, and never written to the audit log:

- network addresses of devices
- host keys or fingerprints
- user names, home directories or any personal path
- raw command lines and raw command output
- credentials, tokens, keys or environment variables

The audit record has no field that could hold them. See
[docs/architecture-and-threat-model.md](architecture-and-threat-model.md).

## No management method on this channel

The adapter has no management method. There is no way for an MCP client to
approve or deny a request, to open one, to revoke a grant, to engage or release
the emergency stop, or to read the queue, the audit trail or the console state.
Every such method is refused with `-32601`.

Those actions belong to the loopback console, which requires the local session
token. This is the M0 architecture rule: the web console owns approval, policy
and revocation, and the MCP interface can only ask.

## Local inspection mode (M2)

`hometower-mcp --mode local` forwards every call to the loopback console over a
client credential. The adapter itself holds no privilege: the console decides
everything, and the credential is the only thing that identifies the caller.

    bin/hometower-mcp --mode local --server http://127.0.0.1:8080 --token-file /path/to/token

- `--server` defaults to `HOMETOWER_SERVER` or `http://127.0.0.1:8080` and must
  be a loopback address; anything else is refused before a request is sent.
- The token comes from `--token-file` or from `HOMETOWER_CLIENT_TOKEN`. There is
  deliberately no `--token` flag: a token on the command line would be visible
  in the process list.
- The tool set, the schemas and the refusal of every management method are
  identical to the demo mode.

### What changes in the tool answers

| Tool | Local mode |
| --- | --- |
| `devices_list` | Returns `deviceId`, `code`, `alias`, `platform`, `adoption`, `reachability` and the granted `actions`. No address, account, key or host key fingerprint |
| `device_profile` | Returns the same redacted fields plus the granted actions, the number of whitelisted mount points and services, `readOnly: true` and the output and timeout limits |
| `disk_usage` | Runs one fixed read-only command on the managed device and returns only the volumes whose mount point is on the preset whitelist. On a Linux device that is `env LC_ALL=C df -B1 -P`; on a macOS device it is `env LC_ALL=C df -k -P`, whose 1024 byte blocks are converted to bytes; on a Windows device it is one fixed PowerShell `Win32_LogicalDisk` command that prints one line per fixed disk with the device id, the filesystem, the size and the free space, from which `usedBytes` is computed as size minus free space; on an Android device it is Toybox `df -k`, whose `1K-blocks` output (including localized headers and `-` capacity) is converted to bytes |
| `service_health` | Requires the service identifier to be on the preset whitelist first, then a one-time approval, then runs one fixed read-only status command. On a Linux device that is `env LC_ALL=C systemctl show` with a fixed property list; on a macOS device it is `env LC_ALL=C launchctl print system/<label>`; on a Windows device it is one fixed PowerShell `Win32_Service` command that prints the name, the state, the start mode and the display name; on an Android device it is `dumpsys activity services <package>` with a package/service identifier such as `com.example.backup`, parsed into `active` / `inactive` / `unknown` from bounded, untrusted output |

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
  process is canceled, so a fresh approval is always required.

### The agent channel

The console exposes one agent endpoint, `POST /api/agent/call`, on loopback
only. It requires the client credential in `X-HomeTower-Client-Token` or in an
`Authorization: Bearer` header, and it never accepts the management session
token. The management surface under `/api/local` refuses any request that
carries a client credential with `403`, so a client can never approve, revoke,
stop or read the ledger.

The credential is identified only by the SHA-256 hash of a high entropy token.
The plaintext token is returned once, when the client is created, and is never
stored, never logged and never audited. A name a client reports about itself
never takes part in authentication.
