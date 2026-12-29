# Owner verification and audit retention

## Additional verification for local actions

This is an optional possession check for the local controller. It assumes a private OS account. Someone who controls that account or the service settings could disable the check. Keep the codes separate from the browser and from the verifier directory.

1. Stop the controller. In a private terminal run `hometowerd owner-codes "$NEW_CODES_DIR"` with a new absolute directory under a trusted private parent outside the data directory. On Windows restrict the parent ACL to your account first.
2. Store the 24 codes in a separate password manager or on paper. They are printed once. Never paste them into chat, command arguments, logs or Agent configuration. An unused verifier is an empty file without a matching .used marker. The controller exclusively creates this marker before removing the verifier. Never delete the markers. A failed request may spend a code. Do not sync or restore verifier directories. Restoring an older copy can re-enable used codes.
3. Set the controller's launch environment variable `HOMETOWER_OWNER_CODES` to that absolute path. Start in local mode. Missing or unsafe configured directories fail startup. Without this setting, the existing local confirmation flow applies.
4. For a protected request the console asks for one code and resends the same request once. A code is spent on admission even if the action later fails. Never retry an uncertain write before checking the result. A directory with no unused verifiers denies protected requests. Before exhausting the codes, repeat the setup with a fresh directory and restart with the updated path. Do the same if codes are lost.

The check covers actions such as granting access, approving requests, opening a terminal, confirming service and file operations, enabling schedules and resetting an emergency stop. An already open terminal or scheduled operation does not ask for a code for each command. Stopping operations and revoking access remain available. An Agent cannot supply the code to approve its own proposal.

## Read quotas and local evidence

A read rule can grant 1, 5 or 10 calls. Each admitted call consumes a slot, including a cache hit or failed execution. Changing the count deliberately starts a new allowance. Group selection captures the eligible members visible at review time. There is no automatic grant to future group members. Check each device's effective grant. In the audit timeline, select permission changes and narrow by client or device. The console shows the latest 200 events. Filtered exports omit notes.

By default audit events are retained. Back up the stopped controller before opting in to deletion. Set `HOMETOWER_AUDIT_DAYS` to 30–3650 days. At each local startup, the controller prunes older completed records in a transaction and records the number removed. It preserves interrupted and pending rows, incomplete results and associated request groups, including any with recent activity. Retained events determine usage statistics. SQLite reuses released pages, so the file may not immediately shrink. Removing the setting stops future pruning. Restoring deleted evidence requires the original backup.
