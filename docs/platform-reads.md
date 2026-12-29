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

Desktop file access is confined to the SFTP home directory. Only visible,
unprotected ordinary files up to 8 MiB can be downloaded. Unsafe path segments,
links, drive roots and Windows device names are blocked. The server must
return canonical absolute paths and reliable file modes. If a device has
registered configuration paths, this additional browser refuses access.
Service names are filtered to supported identifiers. Lists show up to 1,000
entries. No service controls or file writes are available in this panel.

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
