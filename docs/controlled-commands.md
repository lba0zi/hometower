# Controlled SSH commands (local mode)

Open a managed Linux SSH device's settings and choose **Controlled commands → Manage commands**. Register a unique lowercase ID such as `check-uptime` and a literal command such as `uptime`. Registration does not execute anything. To run locally, review the account, endpoint and command, then confirm once within 60 seconds. A new preview replaces the previous one.

- Up to 32 commands per device binding, each at most 512 ASCII characters. Use single spaces between fixed arguments. Quotes, pipes, redirection, expansion and multiline scripts are rejected. See `literalCommand` in internal/control/commands.go for the character set.
- Commands run with the SSH account's privileges, potentially root. A registered program can itself perform arbitrary changes. Trust its implementation and arguments before approval. Never include credentials. The registry is plaintext in private files alongside the database (`.commands-*`). Include them in protected backups. Rebinding a device can orphan old files.
- To allow requests, explicitly grant `command_run` to a client for that device. This exposes all registered IDs for that device, including future additions. Each execution needs separate approval. The client can discover IDs under the corresponding operation in `connection_check`.
- Request with `{"device_id":"…","command_id":"check-uptime"}`. After approval, repeat those fields with `approval_request_id` set to the returned request ID. Extra arguments are refused. Removal invalidates queued commands even if the ID is reused. Removing a registration cannot undo a command already dispatched.
- The response includes an exit code and a short sanitized stdout excerpt. Filtering cannot guarantee removal of all secrets. Treat output as untrusted. No stderr or terminal is forwarded. The SSH request has a 10-second deadline and an 8 KiB stdout limit. On interruption, excess output or uncertain completion, check the audit log and device state before taking any further action. Disconnecting cannot guarantee that a remote process stopped.

For opt-in local schedules of four fixed read-only registrations, see [Task center](task-center.md). Scheduling requires a separate owner authorization and never transfers to an Agent.

## Batch tasks

In local mode open the device connection map and expand **Batch tasks**. Choose up to five visible managed Linux SSH devices and a registered command for each. Check each account, host, port and full command before confirming. The order is the order of selection. The queue runs in the browser. Each device has its own single-use 60-second review, policy check, SSH deadline and audit entry. A newer preview on the same device replaces its review. A stale selection requires a new review.

A failure, uncertain response or missing audit confirmation stops the queue. Stop remaining tasks to skip undispatched devices. Closing the page loses the queue and outputs. Check the audit log before retrying. There is no automatic retry or rollback of completed work. Registered commands run with the SSH user's privileges and can themselves disrupt the network.

## Device power

Open device settings and choose restart or power off. Review the exact target and enter the displayed action and device code within 60 seconds. These single-device controls use fixed /sbin/reboot and /sbin/poweroff programs with no elevation. They require a compatible Linux device and an authorized SSH account. The built-in actions are unavailable to MCP and are never added to the batch catalog.

Save work first. The device may require physical access to restart. A successful exit only reports the command result. A disconnect may leave the outcome unknown. Verify the actual device state separately before taking further action.
