# Task center and schedules

In local mode, open **Tasks**. On narrow screens use the additional navigation menu. Devices must already be managed and unpaused. Selecting a device or template never opens SSH.

## Read-only batches

Choose a group and select up to 32 devices. The daily health, weekly storage, hourly service and daily combined templates use the existing inspection scope of each device. Configure mounts and specific services in device settings first. A combined check runs the available checks on each selected device. The group filter captures only the current selection. Devices joining the group later are never added automatically.

Set parallelism from 1 to 4. With stop on failure, workers finish requests already sent and skip remaining targets. Canceling signals running work and prevents further dispatch. An interrupted operation has an uncertain result. Inspect the audit trail before repeating it. The local controller runs one batch at a time across owner and Agent requests. Closing the page leaves controller jobs running.

The history holds the last 100 batches, including Agent reads. Search by task ID, plan ID, client code or device code. Each row reports progress, per-device state and result codes. Use the task ID to look up associated audit entries. Detailed readings are available through normal device inspection history. Command output and file contents stay out of the task history. The pending counter opens the approval view. A separate change review is available under registered files.

## Schedules

- Each controller supports 32 plans. An interval of 5–10080 minutes repeats at a fixed elapsed interval. Enter a local start date within 366 days or leave it blank to wait one interval. For a single run, set an explicit future start and an interval of 0. The browser converts the chosen time to an instant. A daily elapsed interval can change local wall time at daylight-saving transitions.
- The controller checks every five seconds. An overdue plan may run less than a minute late. Later occurrences are counted as skipped. Busy queues, battery holds and backoff can delay work within that minute. Skipped runs are never replayed in a burst. A deadline is advanced on disk before dispatch. Interrupted jobs stay in history after restart.
- Pausing or removing the plan cancels its current batch. Resuming skips past occurrences. An expired single run cannot be resumed. Emergency stop suspends all plans. Review each plan before explicitly resuming it. Pausing network discovery does not pause schedules.
- Plans bind to exact devices, policy and inspection revisions. A changed binding or scope suspends the plan at the next check. Create a new plan to use a different scope.
- Optional desktop notifications work while the task center is open and browser permission is granted. Notifications include the task ID and completion state. They omit targets, command output and file contents.
- With owner verification enabled, creation, resumption and snapshot download each require a fresh owner code. Pausing, canceling and removing work remain available without a code. Clients cannot create owner schedules through MCP.

## Scheduled snapshots and registered commands

Select one managed Linux SSH device. Choose **Configuration backup** or **Scheduled read-only command**, adjust the start and interval, then confirm with the device code, a space and the displayed registration ID. Review the connection account and target before authorizing automatic runs. Existing registrations confer no scheduling authority by themselves.

A weekly configuration backup reads only one registered UTF-8 text file of up to 32 KiB. The controller retains the most recent successful copy per plan in the private `.plans` file, encrypted using AES-GCM with a per-purpose key derived from the device backup key in the OS keyring. A failed run leaves the previous copy intact. Download the plaintext copy to trusted storage before removing the plan, deregistering the file or changing device credentials. Removing a plan removes its copy from the live schedule. Old offline archives may still contain copies. Restoring a file remains a separate manual operation.

A daily command plan accepts only an existing registration matching one of these exact strings.

- `/usr/bin/uptime`
- `/usr/bin/uname -a`
- `/usr/bin/df -h`
- `/usr/bin/free -m`

Check availability and trust the program on the target before scheduling. The worker rechecks the command revision and full text. Removing and recreating a registration does not inherit a schedule. The task history records outcome only. This feature does not grant Agent access. Other commands still require manual review. See [controlled commands](controlled-commands.md).

## Interactive service and configuration batches

Select up to five Linux SSH devices. Service previews use each device's allowlist. Each service action requires a separate 60-second confirmation on its own row. A failure or unknown result stops further confirmations. A newer preview replaces a previous ticket.

Configuration distribution uses registered files opted into change proposals. Choose one per target, enter shared UTF-8 content, inspect the originals and submit proposals. Unchanged content is skipped. Each submission includes the reviewed content digest and creates a pending change for local review. Approve or reject each separately. Interrupting the queue does not withdraw earlier proposals. Review the pending changes before resubmitting. Closing the page loses the interactive queue. Neither service mutations nor configuration writes can be scheduled.

See [offline controller backups](controller-backup.md) for protecting the controller directory and recovering it with the matching system keyring.
