# SSH registration and device keys

These controls are local to the owner. No Agent receives a key or a new permission.

## Discovery

Pause discovery before selecting a directly attached private IPv4 interface. Enter up to eight non-overlapping canonical CIDRs inside that interface separated by commas to narrow the source filter, or leave it blank to keep the interface range. The filter does not enumerate addresses. It does not prevent other devices on the link from seeing multicast requests. Choosing a different interface immediately clears the previous subnet filter. If the selected link disappears, discovery fails closed. Apply an interval of 30 to 86400 seconds while paused. The controller saves the current scope, interval, last summary, twelve recent selections and forty recent changes in the local discovery sidecar included in offline backups. Choose a recent selection to switch interfaces. Only one selected interface is active at once. A saved pause, unavailable selected interface or startup with `-discovery=false` keeps discovery paused until explicitly enabled. A damaged settings file blocks startup to avoid silently widening the scope. Restoring an ignored candidate returns it to review and preserves any corrections. A restored candidate outside the current scope still appears in history.

New and moved candidates appear in the discovery activity list. A possible IP change is a suggestion only. Review candidates with the same address or hostname and the same transport hint. Explicitly choose which one to keep, then confirm the merge. Only empty alias and group fields are filled from the other candidate. The other candidate remains in the ignored list. Restoring it does not undo copied display fields. This action cannot combine managed devices, transfer grants or establish trust.

## Import

Under Discover devices, paste up to 50 rows, one per SSH account, in this order.

```text
Lab,lab.example,operator,22,linux,Workshop
Studio,studio.example,operator,2222,macos,Workshop
```

Use simple comma-separated fields with no quoting. Port, platform and group are optional trailing fields. The port defaults to 22 and platform to Linux. Never paste credentials. Check the preview before registering. Duplicate SSH endpoints, including those in existing records, prevent the entire batch. The controller commits registration and audit together. Every row still requires independent host key verification. No connection is opened by import.

## One-time identity

After confirming the host key independently, open the SSH profile section of the setup guide on a standard SSH target. Select a trusted private key file up to 32 KiB and supply its passphrase when required. The browser submits the key to the local controller on explicit confirmation. The controller uses it only to install and verify a separate restricted HomeTower key. It does not persist the imported private key or the passphrase. Keep using manual installation if you do not want to send a private key through your browser. This option does not run external SSH configuration commands or support jump hosts.

## Credential maintenance

In Discover devices, choose Device credentials. Check the account and pinned fingerprint before verifying a new address or port. A successful login with the existing managed key and pinned host identity is required before the controller changes the endpoint, clears any saved root password and cancels unused approvals. A mismatched host leaves the current address intact. Review endpoint-bound settings after the change. A different host identity needs separate verification in the setup guide.

For an already managed root account, choose Update stored password. The controller checks the supplied password through a pinned SSH login without dispatching remote commands. It then saves the password to the local system keyring and verifies it by reading it back. A login failure preserves the previous credential. A failed or interrupted keyring update may leave a cleanup marker. In that case forget the stored password and repeat the update. This does not change the remote password.

## Rotation and recovery

Under Discover devices, open Device credentials. Verify the managed account, address and host fingerprint. Keep independent access to that account while rotating. Allow the controller to write its authorized key list and make two SSH logins. The existing entry must be a single restricted HomeTower entry. Rotation installs a second restricted key using a compare-and-swap write, verifies a separate pinned login and reads the list again before removing the former entry. It checks the rewritten bytes, changes the device reference, cancels unused approvals and deletes the previous keyring credential. On the same account and host, a saved root password is rebound to the verified new key locally. Review any settings tied to the previous key, including authorized directories. Existing SSH sessions may remain connected.

After an interruption, inspect the device and operation log. Refresh the console. Confirm rotation again only to resume a pending operation after checking the current key state. Recovery metadata lives in the system keyring. Do not delete those entries or restore an old controller database during rotation. Changing the binding is blocked while recovery is pending. If revoking an interrupted device, check that **both** keys have been removed. Manually verify removal if the controller cannot complete it. An emergency stop cannot undo a remote write already dispatched.

## Pinned SSH gateway and per-target connect timeouts

Set `HOMETOWER_SSH_ROUTES` in the local controller's launch environment to a JSON array of up to 64 distinct endpoints. Restart the controller to change it. Loopback example with illustrative placeholders for the gateway key and local signing identity fingerprints, both obtained independently from their owners.

```json
[
  {"target":"127.0.0.20:22","timeoutSeconds":8},
  {"target":"127.0.0.23:22","timeoutSeconds":10,"jump":"127.0.0.2:22","user":"operator","hostKey":"SHA256:REPLACE_GATEWAY_FINGERPRINT","identity":"SHA256:REPLACE_AGENT_KEY_FINGERPRINT"}
]
```

Use canonical private or loopback IPv4 addresses and explicit ports. The first row sets a direct dial timeout. The second uses one gateway with a pinned host key and one public key identity selected from the local Unix SSH agent via `SSH_AUTH_SOCK`. No keys or agent sockets are forwarded. Grant the gateway account forwarding only to the intended destination. Destination login, host confirmation and key pinning still apply independently. The gateway can see the destination and connection timing. Verify the destination fingerprint independently even on the first probe.

The configured timeout is 1–60 seconds, subject to any shorter operation deadline. A matching gateway route never falls back to direct dialing on failure. **Unlisted endpoints, hostnames and changed addresses use direct connections.** Use network controls if direct connections must be prohibited. Update routes before changing an address. Invalid configuration prevents local startup. Settings are external to controller backups.
