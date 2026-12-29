# SSH registration and device keys

These controls are local to the owner. No Agent receives a key or a new permission.

## Discovery

Pause discovery before selecting a directly attached private IPv4 interface. Enter a canonical CIDR inside that interface to narrow the source filter, or leave it blank to keep the interface range. The filter does not enumerate addresses. It does not prevent other devices on the link from seeing multicast requests. Choosing a different interface immediately clears the previous subnet filter. If the selected link disappears, discovery fails closed. Apply an interval of 30 to 86400 seconds while paused. Scope and interval reset at controller restart. Restoring an ignored candidate returns it to review and preserves any corrections. A restored candidate outside the current scope still appears in history.

## Import

Under Discover devices, paste up to 50 rows, one per SSH account, in this order.

```text
Lab,lab.example,operator,22,linux,Workshop
Studio,studio.example,operator,2222,macos,Workshop
```

Use simple comma-separated fields with no quoting. Port, platform and group are optional trailing fields. The port defaults to 22 and platform to Linux. Never paste credentials. Check the preview before registering. Duplicate SSH endpoints, including those in existing records, prevent the entire batch. The controller commits registration and audit together. Every row still requires independent host key verification. No connection is opened by import.

## One-time identity

After confirming the host key independently, open the SSH profile section of the setup guide on a standard SSH target. Select a trusted private key file up to 32 KiB and supply its passphrase when required. The browser submits the key to the local controller on explicit confirmation. The controller uses it only to install and verify a separate restricted HomeTower key. It does not persist the imported private key or the passphrase. Keep using manual installation if you do not want to send a private key through your browser. This option does not run external SSH configuration commands or support jump hosts.

## Rotation and recovery

Under Discover devices, open Device credentials. Verify the managed account, address and host fingerprint. Keep independent access to that account while rotating. Allow the controller to write its authorized key list and make two SSH logins. The existing entry must be a single restricted HomeTower entry. Rotation installs a second restricted key using a compare-and-swap write, verifies a separate pinned login and reads the list again before removing the former entry. It checks the rewritten bytes, changes the device reference, cancels unused approvals and deletes the previous keyring credential. Review any settings tied to the previous key, including authorized directories. Existing SSH sessions may remain connected.

After an interruption, inspect the device and operation log. Refresh the console. Confirm rotation again only to resume a pending operation after checking the current key state. Recovery metadata lives in the system keyring. Do not delete those entries or restore an old controller database during rotation. Changing the binding is blocked while recovery is pending. If revoking an interrupted device, check that **both** keys have been removed. Manually verify removal if the controller cannot complete it. An emergency stop cannot undo a remote write already dispatched.
