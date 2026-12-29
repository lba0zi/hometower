# On-demand platform checks in v0.3.0

Open a managed device in the local console and select **Check capabilities**.
This panel performs no background probing. It does not start discovery, create
grants, install software, or change the device. Results describe the current
login session. A detected tool may still require privileges to perform a task.

| Device | Capabilities and limits |
| --- | --- |
| Linux, NAS or router with Linux SSH | Check for Python, Python 3, systemd runtime directory, systemctl, journalctl, logread, ps, df, tar, uptime and SFTP. Continue to use the standard Linux panels for operations. |
| macOS SSH | Logical processors, RAM and uptime from sysctl, available commands and SFTP. Inspect launchctl jobs visible to the SSH account. A missing PID means the job was not running at the time of the read. |
| Windows OpenSSH | Logical processors, RAM and uptime using PowerShell and CIM. List service names and states with Get-Service. Requires a compatible OpenSSH shell with PowerShell available. |
| Android ADB over TLS | Reuse an already trusted device identity and certificate pin. Inspect processor count, memory and uptime. List or download individual exports from the dedicated folder described below. Plain ADB TCP has no access to this panel. |

## Desktop service and file management

The local owner can use **System services** and **SFTP file manager** on
managed macOS and Windows SSH devices. The capability check stays read-only.
The controller validates the displayed SSH account, address, port, platform,
host fingerprint, device update time, inspection revision and policy version.
If owner codes are configured, each desktop request consumes its own code.
Every mutation requires a preview and a separate single-use confirmation
within 60 seconds. File data and paths stay out of the audit note.
A lost connection or emergency stop after dispatch can leave the outcome
unknown. Check the remote state before trying again.

### Services

1. Load the service list. Add the exact service identifier to the device's
   service allowlist in the vault. Listing a service grants no control.
2. Select **Check status** on its allowlist entry. Start a stopped service,
   or stop or restart a running one. Review the device, name and operation.
3. Confirm once. HomeTower checks the state again, sends the operation once,
   then checks the resulting state. Startup settings stay unchanged.

macOS lists jobs visible to the SSH session. Controls target loaded,
third-party jobs in the **system** domain only. HomeTower checks the exact
job with `launchctl print`, uses `kickstart` to start, `kill SIGTERM` to stop
and `kickstart -k` to restart. A KeepAlive policy may relaunch a stopped job.
Windows uses the exact service name from `Get-Service` and PowerShell
`Start-Service`, `Stop-Service` or `Restart-Service` without forcing dependent
services to stop. The SSH account must already have the required privileges.
SSH, HomeTower, Apple system jobs and selected critical Windows services are
protected. These controls do not extend Agent permissions.

### Files

Open the file manager to browse the SSH home. Create folders or text files,
upload, download, rename, copy, move or delete individual files, and edit
UTF-8 text up to 256 KiB. Files are limited to 8 MiB. Folder ZIP downloads
are limited to 1,000 entries and 8 MiB in total. Select **Refresh** to reload
a folder after a change.

HomeTower verifies an encrypted backup in the same remote folder before
overwriting or deleting a file. Use **Folder backups** to compare text,
restore an encrypted version or review a retention cleanup. Recovery needs
both the controller data directory and its keyring. Backups cover file
contents only. Keep independent copies of important data.

The server must report canonical absolute paths, reliable ownership and file
modes, and support private staging. Before writing any bytes, HomeTower
checks that the open staging handle reports a regular file with mode
`0600`. Overwriting requires the OpenSSH POSIX rename extension and
matching file owner, group and mode before publication. Unsupported operations fail closed. Use a private
home without concurrent writers. Links, hidden entries, unsafe names,
Windows drive roots and device names, and sensitive folders such as Library
and AppData are blocked. Alternate roots and devices with registered
configuration paths are excluded. Windows servers with incompatible
permission mappings may be unable to use the file manager.

## Android exports

On Android, create **Download/HomeTower** in primary shared storage on the
device and place only files intended for export there. The browser is flat.
Use ASCII letters, digits, underscores and hyphens, starting with a letter
or digit, with at most 64 characters before the lowercase extension
(.txt, .csv, .json or .log). Downloads are limited to 64 KiB per file.
The directory must resolve to /storage/emulated/0/Download/HomeTower.
The device must offer the shell tools for the selected operation. There is
no pairing-code exchange or access to app-private storage in this panel.

Each request uses local management authentication, the configured owner
check, the displayed device revision and host pin, a serialized operation
and a durable audit record. A pause, stop, credential change, failed audit
or policy change blocks the read or discards the result. The audit note
contains neither file paths nor contents. The panel is unavailable to MCP.

Tests use isolated SSH and ADB TLS servers, synthetic command responses,
an in-memory SFTP tree and a simulated browser. Native Windows, macOS,
Android devices, OEM firmware and real pairing dialogs remain unverified.
