# Offline controller backups

These commands are available in the v0.3.0 development build. Use a dedicated, trusted controller directory on a local filesystem. Stop the controller, close terminal sessions and finish approvals first. Keep the matching programs, service settings and OS keyring available. The controller and backup creator take the same exclusive lock. **Older controllers do not take this lock**, so stop those manually before creating an archive. Do not copy live SQLite files, delete journal files or bypass the lock.

## Create, verify and restore

Use an existing private passphrase file outside the controller directory, or pipe the output of your password manager. Supply one line of 12–1024 bytes and keep it available independently of the archive. HomeTower refuses terminal input to avoid echoing passphrases. It never accepts a passphrase on the command line.

```sh
hometowerd backup create --data-dir "$DATA_DIR" --file "$BACKUP" < "$PASSPHRASE_FILE"
hometowerd backup verify --file "$BACKUP" < "$PASSPHRASE_FILE"
hometowerd backup restore --file "$BACKUP" --data-dir "$NEW_DIR" < "$PASSPHRASE_FILE"
```

Choose a new archive path outside the source directory and a **nonexistent** restore directory under an existing private parent. Restore never overwrites the live directory. Verify decrypts a temporary copy in private storage, runs a ledger check and removes the copy. Reserve adequate memory and temporary disk space. After a crash inspect your temporary directory for leftover private copies before sharing logs or disks.

The archive holds the ledger, registered-file blobs, command, alert and directory registries, and SFTP backup key references. When present, it also stores the following files alongside `hometower.db`.

| File | Restored state |
| --- | --- |
| `hometower.db.discovery` | Selected network and subnet, pause state, interval, recent selections and discovery events. A saved pause or unavailable network keeps discovery paused. |
| `hometower.db.plans` | [Owner schedules](task-center.md), next runs and the latest encrypted local snapshot for each file backup plan that has completed successfully. |
| `hometower.db.tasks` | Task history and recorded outcomes. |

The backup does not query or export the system keyring, remote backups, service files, client configuration or previous migration backups. The archive is sensitive. It includes device metadata, permissions and possible file contents. Only restore your own trusted backups.

A restore recreates historical authorizations and schedules. An older snapshot can restore previously revoked access. Keep Agent clients disconnected and the recovered environment isolated from managed devices until reviewing permissions, queued work, keyring bindings and any remote changes made after the snapshot. Start with `--discovery=false`. This flag pauses discovery only. Existing scheduled inspections are independent. Recover lost SSH credentials by re-verifying host identity and following the enrollment flow. Without the original OS keyring and reference files, encrypted remote SFTP backups and local configuration snapshots cannot be decrypted. The archive passphrase opens the archive only. Re-enrolling a device cannot recreate a lost snapshot key. Restoring this archive never rolls back changes on managed devices.

## Format and limits

The first format uses a random 16-byte salt, Argon2id (64 MiB, three iterations, four lanes) and AES-256-GCM with a random nonce. The authenticated payload contains a bounded tar archive of regular files. Only explicitly supported names are accepted. The current in-memory limit is 128 MiB including tar overhead and at most 16,384 files. Larger installations require a separate full offline backup procedure. SQLite must be in its normal DELETE journal mode, have no outstanding journal and match this controller's schema. Verification checks authentication, entry paths and sizes, required tables, schema and SQLite quick check. It does not validate remote state, every application rule or the availability of keyring credentials.

## 中文操作说明

先停止控制台并完成审批，使用上方三条命令创建、验证和恢复。旧版控制台不识别新的目录锁，必须先手动停止。口令通过标准输入提供，长度为 12 至 1024 字节。归档路径须在数据目录外，恢复目标必须是全新的目录。校验时会在临时目录解密并检查数据库，正常结束后移除临时副本。

备份包含数据库、相关本地登记记录、探测范围和暂停状态（`.discovery`）、定时任务及各文件备份计划最近一次成功的加密快照（`.plans`）和任务历史（`.tasks`）。系统密钥环、启动配置、旧迁移副本和设备端文件需单独保管。恢复后先在隔离环境核对授权、设备绑定、密钥、巡检计划和远端变化。归档口令只能解开备份包。下载计划快照还需要原密钥环中的密钥和匹配的设备、文件登记。密钥环锁定或密钥缺失时无法下载，重新接入设备也不能找回丢失的密钥。旧快照可能恢复已撤销的权限。启动时加 `--discovery=false` 仅暂停自动探测，原有巡检计划仍可能发起连接。

See [offline installation and maintenance](offline-maintenance.md) for verified program updates and recovery.
