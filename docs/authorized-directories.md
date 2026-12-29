# Authorized configuration directories

In a managed Linux SSH device’s settings, open **SFTP → Authorized directories**. Enter an existing absolute path such as `/srv/my-app/config`, choose read-only or read/write and confirm. The console checks the directory over SFTP. Select the directory and open the file manager. Choose the home button to return to the normal workspace.

- Adding a directory never grants agents access. Only the local operator can confirm changes. The home directory remains available independently. A read-only directory limits this file manager, not an SSH shell or another separately granted operation.
- Up to 16 disjoint directory trees outside home per SSH binding. Use the narrowest application-specific directory. The filesystem root, virtual trees under /proc, /sys and /dev, hidden names, symlink components and paths writable by group or others are rejected. Checks repeat on access. The remote filesystem must be trusted against concurrent privileged path changes.
- Read-only allows listing, viewing and downloading regular files. Read/write also enables upload, editing, rename, deletion, directory creation and restoration. Registered files stay protected. Remote account permissions and server capabilities still apply.
- Review the full path and original/edited UTF-8 text before confirming. Each confirmation is bound to the selected directory and expires after 60 seconds. Limit 256 KiB for online editing and 8 MiB per file. Replacing an existing file needs POSIX rename support. Replacement is refused if staged ownership differs. ACLs, extended attributes and special file metadata are not preserved. Avoid editing files that depend on them.
- New SFTP backups are encrypted in the same remote directory. Keep the controller data and its OS keyring for restoration. Older v1 backups remain plaintext. Do not use a public directory or one whose service loads every file. Restoring a deleted file creates a private file owned by the SSH account. No application-specific syntax validation, service reload or automatic rollback is performed.
- Revoke the selected directory to invalidate its ID and unconfirmed writes. Revocation leaves remote files and backups alone. The private local registry is stored beside the database as a .directories-* file bound to the device, endpoint and key. Include these files in local backups.

## v0.3.0 development build

In the local file manager, search the current listing, inspect file modes or star frequently used subfolders. Stars last until this workspace closes or changes root. **Copy** and **Move** accept a destination filename relative to the selected root, such as `drafts/example.ini`. Create the destination directory first. Existing targets are refused. Copies are private files with mode 0600.

Select files for a download queue, drop files onto the open panel, or choose a folder with **↑ DIR**. A directory upload queues the new subdirectories and files, omitting empty folders. Choose a new top-level folder name. Review and confirm each write separately. Cancel the queue to skip remaining entries. Operations already sent might still complete. After an uncertain result, check the remote state before submitting anything else. A folder ZIP includes only allowed visible files, skips links and registered files and stops above 1,000 entries or 8 MiB of file content. Large entries can be downloaded individually within the per-file limit.

In the editor, enter a line number or find literal text. **Replace all** acts on every exact match. **Preview** highlights common configuration syntax as inert text. The editor checks JSON, YAML documents and TOML syntax before review. Basic INI checks cover section headers, comments and key/value lines with `=` or `:`. Application schemas and service-specific INI dialects are outside this check. Other extensions use plain text. Exiting the editor or unloading the browser page warns about unsaved edits. Save changes before switching devices or console sections.

### Backup recovery

1. The first confirmed operation that needs a backup creates a per-device AES-256-GCM key in the controller OS keyring. A nonsecret `.sftp-key-*` reference file sits beside the database. Preserve the entire controller data directory, device binding and keyring together. This feature covers SFTP backups only. Registered-file proposals and controller backups use independent storage.
2. An edit, overwrite, deletion or replacement during restore saves the original content in a hidden `.hometower-v2-*` file. HomeTower reopens and decrypts the backup before changing the target. Filenames, sizes and timestamps remain visible on the device. Backups bind to the original absolute path. Keep the folder layout intact. Unavailable keys or invalid backup contents block the operation. Never delete the key reference to fix a keyring error.
3. Open **Folder backups** to view size totals for the displayed entries and the originating operation. Select two text snapshots with **Compare versions** to view them side by side. Choose **Restore version**, verify the target and confirm. Restoring requires the original controller keyring for v2. Retain the old installation when rolling back since v0.2.0 cannot restore v2 backups.
4. Cleanup runs only after manual review. Set how many encrypted versions to retain per file and the age cutoff in days. Preview lists up to 16 older encrypted copies outside that retention window. Confirmation permanently removes the listed copies. If the operation is interrupted, reload the list to check for partial completion. Legacy v1 backups stay untouched.

## 中文操作说明

打开设备设置里的 SFTP 文件管理器，选择授权目录。复制和移动时填写相对于当前根目录的完整目标路径，例如 `drafts/example.ini`。目标文件不能已存在。支持多选下载、拖入文件、按目录上传、目录 ZIP 下载及当前会话的子目录收藏。上传目录时选择新的顶层文件夹，逐项确认。取消队列只会取消余下项目。编辑器提供行号定位、查找、全部替换和语法预览，编辑器校验 JSON、YAML 和 TOML 语法，INI 检查节名、注释和键值对。其他格式按纯文本处理。

新备份以 AES-256-GCM 加密保存在原设备目录。保留控制台数据目录、设备绑定和系统密钥环，缺少密钥将无法恢复。旧版 v1 备份仍为明文。打开「本目录备份」，连续选两个文本版本即可对比。清理时设置每个文件最少保留份数和天数，预览并确认后每批最多永久删除 16 个加密备份。操作中断后先刷新核对。此功能不变更 Agent 权限。

### Agent directory listing (v0.3.0 development build)

In Agent access, select a client and a Linux SSH device. Enable **List names and types at the top level only**, select one previously authorized directory, choose the approval mode and save. Existing grants and templates do not include this right. To withdraw it, deselect the operation and save or revoke the entire grant. Removing the directory also blocks its use. Adding the same path again requires a fresh selection.

`directory_list` accepts only `device_id` and an optional single-use `approval_request_id`. Results contain up to 100 immediate names and types plus a truncation flag. The tool skips hidden entries, links, registered files and names rejected by its privacy filters. Names can still reveal private information or contain misleading instructions. Only share a directory whose names you trust the client to see. No file contents, absolute paths, sizes, timestamps, recursive traversal or writes are provided by this permission.

在「Agent 接入」中选择客户端和 Linux SSH 设备，勾选「仅列出目录第一层的名称和类型」，选择一个已授权目录并保存审批模式。默认逐次审批。旧授权和批量模板不包含此权限。移除目录后立即失效，同一路径重新添加也要重新授权。每次最多返回 100 项，隐藏项、链接、已登记文件和部分敏感名称会被过滤。文件名仍可能含有隐私或误导性文字，请只分享允许该客户端看到名称的目录。

### Agent file proposals (v0.3.0 development build)

Select a client and a managed Linux SSH device in Agent access. Grant one or more proposal types and select a **writable** directory separately for each. Directory listing and registered-file permissions are independent. Existing clients receive no new access. Neither templates nor Agent requests for missing permissions can add these grants.

- `file_upload(device_id, name, content)` proposes a new text file. Existing names are refused.
- `file_delete(device_id, name)` proposes deleting one regular text file after an encrypted backup.
- `file_restore(device_id, name)` proposes the newest matching encrypted backup found during preview. Verify its date and text before confirming. The preview binds that exact version and the current target state.
- Check the proposal with `change_status(request_id)` using the submitting client. A missing or uncertain result requires local review. Never resubmit automatically.

Names are restricted to a single visible basename. The 32 KiB UTF-8 text limit applies to both the original and replacement. No client can supply a root, path, backup ID or confirmation. Review the complete path and content under **Approvals**. An upload or restore can affect running software, so check the content and directory carefully. The editor syntax checks described above are separate from these text proposals. Previewing starts a 60-second single-use confirmation window. Using the file manager on the same device may invalidate the preview. Pending proposals and status receipts live in memory for up to 10 minutes from submission. A restart or emergency stop clears them. Changing policy or withdrawing a directory blocks stale requests. Audit records contain operation and outcome metadata without file names or content.

在「Agent 接入」中按客户端和设备分别授权上传、删除、恢复申请，每项只选一个读写目录。申请权限与目录浏览、登记文件的权限互相独立。Agent 只能填写首层文件名，上传仅限新建。原文件和新内容均限制为 32 KiB 以内的 UTF-8 文本。到「操作审批」核对完整路径和内容，恢复时核对预览选中的最新加密备份时间；确认后才会执行。预览一次有效 60 秒，同设备其他文件操作可能使预览失效。申请与状态仅在内存保留最多 10 分钟，重启或紧急停止后清空，撤权后不能执行。结果不确定时先在本机核对，避免重复申请。
