# Quickstart

This guide takes you from a clean checkout to a running console. The demo part
needs no real home network, no private key and no external AI account. The
local part needs a device you own, a secure system keyring and a restricted
account on that device.

## 0. Or start from a release archive

A release archive needs no Go, no Node.js and no pnpm. Put the archive, the
bill of materials and `SHA256SUMS` in one directory. Substitute your downloaded
version and platform in these examples.

    # Linux
    sha256sum --check --ignore-missing SHA256SUMS
    tar -xzf hometower-v0.1.1-linux-amd64.tar.gz
    cd hometower-v0.1.1-linux-amd64
    ./hometowerd --version

    # macOS
    shasum -a 256 --check --ignore-missing SHA256SUMS
    tar -xzf hometower-v0.1.1-darwin-arm64.tar.gz
    cd hometower-v0.1.1-darwin-arm64
    ./hometowerd --version

    # Windows PowerShell
    Expand-Archive .\hometower-v0.1.1-windows-amd64.zip -DestinationPath .
    cd .\hometower-v0.1.1-windows-amd64
    .\hometowerd.exe --version

Verify the SHA-256 checksums on Windows with `Get-FileHash -Algorithm SHA256`
against the entries in `SHA256SUMS`. From here the commands are the same as in
the source path below, with the archive directory in place of `bin/`. The
archive embeds the built console, so it never serves the placeholder page, and
includes `THIRD_PARTY_NOTICES.txt` with the third-party license notices.

The bill of materials lists every Go module the binaries link and every
frontend package the console bundles:

    jq '.components[] | select(.scope == "required") | {name, version, purl}' ../hometower-v0.1.1-sbom.cdx.json

## 1. Check the toolchain

    go version        # 1.27.0 or newer
    node --version    # 22.13 or newer on Node 22, or Node 24 or newer
    (cd web && pnpm --version)  # 12.11.2, pinned in web/package.json
    jq --version      # required by make test
    make --version
    bash --version    # 4 or newer for the repository checks

Run these commands from the repository root. Use GNU make and install
`jq` for the release checks in `make test`. Release packaging also uses
GNU tar, GNU `date` and `sha256sum`. On macOS, use a newer Bash for the
repository scripts. The full Makefile checks run on Linux in CI, while
native macOS and Windows CI runs Go vet, tests and builds.

## 2. Build

    make build

This installs the frontend dependencies from the npm registry on the first
run, builds the React console, embeds it into the Go binaries and writes:

    bin/hometowerd
    bin/hometower-mcp

## 3. Run the checks

    make test

A serial run builds the frontend, checks translations, types and lint, and
runs the frontend tests. It then checks Go formatting, runs `go vet`,
`go test ./...` and the acceptance tests, verifies dependency licenses and
NOTICE, scans tracked files and reachable Git history for privacy patterns,
checks relative documentation links, and runs the release, pre-push and
dependency audit script self-tests. With dependencies cached, the tests use
synthetic data and loopback services. `make dependency-audit` separately
queries the public advisory services.

## 4. Start the demo console

    make demo

Open `http://127.0.0.1:8080` in a browser. To use another loopback port:

    HOMETOWER_ADDR=127.0.0.1:9090 make demo

The console shows a demo banner, the emergency stop state, the keyring probe
result, three synthetic devices, the approval queue and the redacted audit
log. Press Ctrl+C to stop it.

## 5. Walk through the first experience

In a second terminal:

    make demo-client

The demo client runs the two channels side by side on one in-memory demo
engine. The MCP client channel speaks JSON-RPC over stdio and may only call
the four read-only tools; the operator console channel is a temporary loopback
console that decides the approvals, revokes a grant, engages the emergency stop
and reads the audit trail.

## 6. Start the local console

    bin/hometowerd --mode local --addr 127.0.0.1:8080

The local console keeps its ledger outside the repository. The directory is
chosen in this order: `--data-dir`, then `$XDG_DATA_HOME/hometower`, then the
default user data directory. The console binds a loopback address only.

> **Trust boundary:** TCP loopback (`127.0.0.1`) has no per-user OS
> authentication, so any local process running as your user can reach the
> console. HomeTower v0.1.0 is intended for single-user trusted workstations;
> the MCP method isolation boundary is not multi-user OS account isolation.

If no secure system keyring is available, the console still starts and says so:
every real takeover action is refused until a keyring is available. HomeTower
never falls back to a plaintext credential file.

## 7. Take over one device

1. **Register** the device: alias, address, port (22 by default) and the
   restricted account name. It starts in `pending_verify`; nothing is probed
   or trusted.
2. **Probe** the host key. HomeTower shows the algorithm and the SHA-256
   fingerprint, and sends no credential.
3. **Confirm** the fingerprint after you compared it with the device itself,
   over a channel you trust. HomeTower generates the device key and stores it in
   the system keyring, and shows the takeover guide.
4. **Install** the exact public key line the guide shows, in the restricted
   account of the device. On an SSH device whose host key you already
   confirmed, the local console can install the key using a password over
   pinned SSH. The password is single-use by default. For root, you may
   select **Remember this device’s root password on this computer**. After
   password and key verification, it stays in the OS keyring across restarts.
   Only select this option on a private computer. Reuse requires a separate
   choice each time you install a key. Regular reconnects still use the key.
5. **Verify** from the console. The read-only verification pins the host key,
   authenticates with the device key and checks the OS with fixed read-only commands. Only a
   verified device becomes `managed` and `online`.

A device name is only a hint. Correct the OS in the wizard or device details.
For a managed device, the selected OS has to match a fresh SSH check.
If the pre-install check disagrees with the selected OS, no key is installed.

After confirming the fingerprint for a standard SSH device, you can also
look up a local SSH profile. Select a matching profile and confirm installation.
This option needs a literal Host entry with explicit HostName and User, the
same port, an unencrypted IdentityFile directly under `~/.ssh/` specified
with that prefix, and an exact, unhashed address and key in known_hosts.
Wildcards, Include, Match, proxies and symlinks are unsupported. If no profile
matches, use the manual public-key option. The original key stays in place.
Subsequent connections use only HomeTower's own device key.

Use [wireless pairing](android-pairing.md) for Android 11+. New `adb-tls`
bindings pin the device certificate public key and use mutual TLS. Legacy `adb-tcp` is
an explicit opt-in, unencrypted LAN-only exception for trusted devices such as
Android TV and projectors.

A host key that differs from the binding aborts the connection and shows both
fingerprints. The binding is never overwritten: probe again and confirm
explicitly.

### OpenWrt and iStoreOS routers

In **Discovery** or **Add device**, confirm the firmware in the router's
own settings. Its name and vendor only suggest a match. A web login alone
does not establish SSH access. A different router has its own account.
For stock firmware without SSH, keep using the manufacturer's interface.

- Prefer a dedicated account and standard SSH where available.
- For a router using **Dropbear with root**, choose **Use OpenWrt settings**
  yourself. Check LAN access and the SSH port in System → Administration
  (typically 22). Do not enable WAN access. Root has full device privileges.
- Probe and compare the fingerprint over a trusted channel. In LuCI, add
  the complete line under SSH Keys, keeping every option. If root password
  authentication is already allowed, you may instead enter the current
  device password in the local console once. Never send it to an agent.
- Verify the connection. HomeTower checks the Dropbear server banner, uid 0,
  OpenWrt release file, and the restricted key in the existing
  `/etc/dropbear/authorized_keys` location. See the [OpenWrt 22.03 key layout](https://github.com/openwrt/openwrt/blob/openwrt-22.03/package/network/services/dropbear/patches/100-pubkey_path.patch).
  The automatic path needs standard BusyBox tools including sha256sum
  and mktemp, plus support for restricted Ed25519 keys. Custom paths
  and incompatible firmware are unsupported. Keep all key restrictions.
- Local revocation uses the saved profile. If cleanup is pending, remove
  only the matching marked key in LuCI and confirm its removal separately.
  Agent permissions remain a separate decision. Disk checks use KiB
  blocks and service status uses procd via ubus and jsonfilter.

To remove the saved password, choose **Forget password** in device details
or the wizard and confirm. This leaves the remote account and its SSH key
unchanged. Forget the old copy before saving a replacement. If cleanup is
pending, unlock the OS keyring and retry removal.

Schema 12 adds only a retention marker. Existing devices keep their original
SSH layout and start without a remembered password. An old
registration never changes profile based on a scan. For an existing entry
with the wrong layout, check for leftover keys before registering again.

## 8. Revoke

Revoking removes the local authorization first, then tries to remove exactly
the device key from the remote account. If the device is offline or the
removal cannot be confirmed, the device stays **remote cleanup pending**: the
console shows manual removal instructions, local access stays refused, and the
pending state is cleared only by the review action that confirms the removal.

## 9. Automatic LAN discovery

Discovery is on by default in local mode and is never reachable in demo mode.
In local mode:

    bin/hometowerd --mode local

To start with discovery paused:

    bin/hometowerd --mode local --discovery=false

While paused, choose a directly connected private IPv4 network in **Discovery network**.
The selection narrows neighbor lookup and binds multicast sockets to the selected
local address. The OS still controls routing. A missing selection fails the scan
until that address returns or you choose another network. Existing records stay
visible. The choice resets on controller restart. Start with discovery paused if
you need to select a network before the first scan.

**Device changes** shows up to 40 recent events. New discovery records, returns
and three consecutive missed rounds are observations only. A possible address
change requires matching hostname, service and hardware prefix. Check the host
key yourself. No address or grant is transferred. Online and offline refer to
managed status changes observed while the console is open. The discovery feed
is in memory and clears on network change or restart. Read marks last for the
current page. The feed does not trigger network checks.

While enabled, HomeTower runs an immediate background scan on startup and a
gentle refresh every 30 seconds. A scan combines expanded mDNS/DNS-SD answers,
SSDP/UPnP M-SEARCH with a direct same-sender HTTP description GET (proxy-free,
redirect-refusing and bound to the responder IP), the operating system's
existing ARP/neighbor table, reverse DNS, a NetBIOS node status query and short
TCP connect checks for SSH (22) and ADB (5555). Discovery never sends a
protocol banner, never authenticates, never pairs and never connects to a
device automatically.

You can also trigger a scan immediately from the console or with
`POST /api/local/discovery/scan`. A discovered device is only a hint: it never
pairs, never connects and never becomes a device on its own. You can ignore a
device, mark it unsupported, or add it to HomeTower. A new device starts
in `pending_verify` and still requires host key confirmation.

Open **Connection map** from the home screen to find a device by name, IP
or group. Select a device to view its readings and recent activity, start
setup, or open **Device settings**. Select an agent and a device before
opening the permissions editor to preselect both without changing access.
Filters affect the map only. **Check all** still covers every eligible device.

## 10. Let an agent inspect a managed device (M2)

The four read-only base tools can now run against a managed device, through a
per client credential. Demo mode exposes exactly those four tools; local mode
adds three opt-in onboarding/discovery tools (`discovered_devices`,
`onboarding_guide`, `request_onboarding`) that stay disabled by default for
each client, plus `connection_check`, `file_read`, `file_download`, `config_update`, `change_status`
and [`system_health`](mcp-contract.md#system-health), plus `command_run`, `request_access` and `access_status` for sixteen local tools in total. `connection_check` reports the authenticated client,
self-check results and a shared preview of visible devices and allowed
operations. The console client list can copy MCP configuration without
including any token, run local self-checks and
previews, and pause or revoke each client independently. File actions are
available only for small ordinary UTF-8 text files registered by the owner for
Linux SSH devices, using an opaque path-free `file_ref`; `file_read` and
`file_download` are granted separately and old grants never gain them. Opt-in
tools use random, per-client, 30-minute `lead_ref` handles and strict
agent-safe projections. In ask mode, approvals are single-use. A consumed
explicit request id stays rejected, and a fresh inspection opens a new
approval after a previous one is consumed, expired, denied or canceled:

1. In **MCP clients**, select **Copy config for agent**. Paste the JSON into
   your local agent’s MCP settings, merging the `hometower` server with any
   existing entries. Reconnect and call `connection_check` from the agent.
   Use the same OS account as HomeTower and unlock the system keyring.
   The first copy saves the default credential in the keyring. Later copies
   use that same connection and permissions. Keep the adapter next to
   `hometowerd` or on PATH. The configuration can include a local path.
   If the console address changes, use the original address or revoke the
   old connection and copy again. A new identity needs fresh grants.

   For a second agent use **Set up another agent manually** to keep permissions
   separate. Store its one-time token in a file only you can read, then enter the absolute
   file path in MCP instructions or replace the placeholder in the template.
   The optional field stays in the browser and never reads the file. Never paste a token into
   chat, a config or the command line.
2. **Grant actions** for that client on one device, under *Per client, per
   device grants*. A device without a grant is invisible to the client.
3. **Set the preset whitelist** of the device, under *Preset inspection
   whitelists*: the mount points and the service identifiers that may ever be
   queried. Anything else is refused before an approval is opened and before
   any connection is made.
4. **Manual alternative only.** Start the adapter in local mode.

       bin/hometower-mcp --mode local --server http://127.0.0.1:8080 --token-file /path/to/token

   The address must be a loopback address. There is no `--token` flag: the
   token comes from `--token-file` or from `HOMETOWER_CLIENT_TOKEN`.
5. **Choose read permissions** for the selected client and device. Uncheck
   an operation to block it. For each enabled read, choose to ask every time,
   allow for one hour or one day, or always allow. Set a mode for each named
   service. Review the selected names before saving. New or re-added services
   require approval. Timed grants stop working at their deadline. Existing
   grants retain their previous behavior on upgrade. For one-time requests,
   check the device, caller and arguments in the local approval queue.
   All changes to configuration files still require local confirmation.

A minimal, dependency free standard MCP client is included:

    python3 examples/standalone-mcp-client/client.py \
      --bin bin/hometower-mcp --mode local \
      --server http://127.0.0.1:8080 --token-file /path/to/token --auto

See [examples/standalone-mcp-client/README.md](../examples/standalone-mcp-client/README.md).

## 11. Try the console API by hand

With the console running:

    curl -s http://127.0.0.1:8080/api/status
    curl -s http://127.0.0.1:8080/api/devices
    curl -s http://127.0.0.1:8080/api/audit

Mutating calls need the local session token from `/api/session`:

    TOKEN=$(curl -s http://127.0.0.1:8080/api/session | sed -n 's/.*"csrfToken":"\([^"]*\)".*/\1/p')
    curl -s -X POST http://127.0.0.1:8080/api/emergency-stop \
      -H "X-HomeTower-CSRF: $TOKEN" -H 'Content-Type: application/json' -d '{}'

The local mode uses the same token and the same guards under `/api/local`.

## 12. Clean up

    make clean      # also removes dist/

See [docs/troubleshooting-and-uninstall.md](troubleshooting-and-uninstall.md)
if something does not work, and for how to remove the ledger and the keyring
entries of the local mode.

## File change pilot

1. Use a verified Linux SSH device with a trusted restricted account. Prepare a private local filesystem directory named `hometower-pilot` (0700) and a non-sensitive regular `.json` or `.txt` file (0600) directly inside it. Require the account to own both. No links, extended attributes or group changes. All writers must take an exclusive flock on the directory. Without these guarantees leave changes disabled. The remote host needs /usr/bin/python3 and the existing file reading utilities.
2. Register the canonical path in the local file panel. Enable proposals only for that registration. Existing references stay read-only. Read the file, edit it or select a local UTF-8 file up to 32 KiB and preview the changes. JSON must parse. The owner needs no agent.
3. For an agent, grant `config_update` separately from read and download on the device. Review the scope carefully. It covers all opted-in files on that device. Refresh File changes and approvals, check the client and device codes, file reference, diff, policy and expiration, then deny or confirm once.
4. A conflict requires a fresh preview. Check the service independently after verified read-back. Preview restore creates a new request which needs another confirmation. After a disconnect, stop or unknown result inspect the actual file before any further action. Never retry blindly.

Keep the controller data directory private. The `blobs` subdirectory contains plaintext originals and proposals outside the SQLite backup. Protect it when moving the installation and remove it when retiring the data.

### Manage system services locally

Open Device settings → System services on a managed Linux SSH device.
Load the list on demand. Linux lists loaded systemd service units, including
inactive ones. OpenWrt lists executable init scripts and checks individual
procd states on demand. Only names accepted by the service policy appear.
Use Agent access → allowed items to review the device service whitelist.
Changing that shared list may affect existing read grants. No agent receives
service control. Check status, choose an available action, review the exact
device and service, then confirm once. Use an isolated test service first.
The SSH account must already have permission. Protected services are read-only.

### System logs and processes

In Device settings on a managed Linux SSH device, select System logs or Processes
and refresh. The full views are local and on demand. Separately granted MCP tools
can return filtered log and process data and submit eligible process proposals. The log view shows up to 100 recent lines visible to the SSH
account (journalctl or OpenWrt logread). Severity is estimated from keywords.
Redaction is best effort. Check for private data before sharing. Clear the view
when finished. Audit records omit log bodies, command lines and process names.

The process view shows up to 1,000 entries from /proc, with PID, UID, state and
resident memory. R means runnable, S sleeping, D uninterruptible wait, T stopped
and Z zombie. Refresh a snapshot older than five minutes before acting.
OpenWrt, root, system accounts and selected critical processes are read-only.
For eligible processes of the SSH user, Python 3 at /usr/bin/python3 and Linux
pidfd support are required. Review the target and confirm once within 60 seconds.
SIGTERM can lose unsaved work. An exit is reported only after verification.
Refresh after an uncertain result. There is no automatic retry or forced kill.

### Reading SSH connection status

A managed binding remains in place when a device sleeps. The console and MCP
use recent SSH inspection and service-panel results. Network timeouts during
dial or an unreachable host or network indicate offline from this console.
A refused connection or inconclusive handshake does not prove the device is
offline. A failed command after successful authentication can still show online.
Cached answers never extend freshness. A fresh successful connection restores
online status without a separate scan.

Live status is kept in memory for twice the shortest scheduled interval
(minimum 10 minutes, maximum one hour, with battery throttling taken into
account). On-demand status lasts 10 minutes. After restart, old enrollment
records and a schedule in retry backoff cannot establish that a device is
online. Unconfirmed devices can be checked with an immediate inspection.

### SFTP file manager

On a managed Linux SSH device, open Device settings, then SFTP file manager.
This local owner tool starts at the SSH account's home on demand. The remote
server must support the SFTP subsystem. Some Dropbear installations do not.
HomeTower does not install packages or fall back to shell commands.

Browse folders, search the current listing, create folders, upload, download
and rename regular files. Up to 1,000 visible entries are shown per folder.
Transfers and file renames are limited to 8 MiB per file. Hidden names,
symbolic links and registered configuration paths are excluded from transfers.
Keep registered configuration changes in the existing review and restore flow.
Only the local owner can use this panel. No MCP access is granted.

Edit UTF-8 text up to 256 KiB with consistent LF or CRLF endings. Review the
original and draft before saving. Uploading a duplicate regular filename
offers a separate overwrite confirmation. Delete applies to a single regular
file, never a directory. Choose Folder backups in the same folder to restore
a version under its original name, even if the file has since been deleted.
Replacing a file requires the OpenSSH POSIX rename extension. HomeTower checks
the current bytes again and stops on conflicts. A failed or uncertain operation
may still have created a backup.

Before a deletion or replacement, HomeTower saves a verified copy on the
remote device in the same directory as a hidden .hometower-v1- file (0600).
These plaintext files consume space until manually removed. Keep independent
backups. Only the newest 1,000 copies per folder are shown. Names exceeding
159 UTF-8 bytes cannot be backed up. The checksum detects corruption but does
not authenticate a backup against malicious changes on the remote device.
Restoration recovers contents, not ownership, timestamps, ACLs or hard links.
A missing file is recreated with mode 0600. Use this only for ordinary data
files in private directories, never credentials, executable or shared files.

Each change requires one local confirmation within 60 seconds. Uploads use a
temporary file and standard SFTP rename, followed by read-back verification.
An interrupted transfer may leave a hidden temporary file. Refresh and inspect
the destination before retrying any uncertain result. Use trusted, private
directories only. SFTP v3 path checks cannot prevent another writer from
replacing a directory during the operation. Audit records exclude names,
paths, contents and confirmation tokens.

### Web SSH terminal

In Device settings on a managed Linux SSH device, choose Web SSH terminal.
Check the account and address before confirming within 60 seconds. Only the
local owner console can open a session. No terminal route is available to MCP.
The session uses a separate connection with the stored device key and pinned
host identity. It never installs keys, changes SSH settings or tries a password.

**Commands immediately have the full privileges of the remote login account.**
This includes root privileges for a root login. File manager restrictions,
automatic backups and per-operation approvals do not apply to shell commands.
Disconnecting or using emergency stop cannot undo changes or guarantee that a
detached remote process has exited.

HomeTower's standard device key disallows PTY allocation. Where the SSH server
permits a shell without a PTY, type one command per line and press Enter.
The working directory persists. Avoid password prompts, interactive editors and
full-screen tools in this mode. When PTY is permitted, the interactive screen
supports resizing and mobile control keys. Devices that deny shell requests
cannot open a terminal.

One active terminal per device. Closing the panel, reloading the page, emergency
stop, five minutes without input or the 30-minute session limit disconnects it.
The local audit records the session, not its input or output. The remote machine
may keep its own shell history and logs. Use only trusted devices.
