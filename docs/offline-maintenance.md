# Offline installation and maintenance

Available in v0.3.0 development builds. Use a trusted copy of `hometowerd` outside the installation you are changing. Run it as the intended desktop user. All subcommands are offline. They do not contact the LAN, start a service, check for online updates, alter the keyring or register startup items.

## First installation

1. Obtain the archive for the controller's OS and CPU. Keep its original filename. Obtain its SHA-256 digest separately from a trusted, authenticated release record. A digest computed from an untrusted download alone cannot establish authenticity. The offline verifier does not check GitHub attestations.
2. In the examples, set `ARCHIVE` to the package path and `PIN` to the 64 hexadecimal digits. Use an absolute, nonexistent `PREFIX` under an existing private directory. Keep the controller's `DATA_DIR` separate. The example commands use POSIX shell syntax. On Windows use the corresponding `.exe` and supply passphrases by redirected input.
3. Check the archive and install. Verification checks the digest, archive entries, both executable identities, matching commit, embedded version, OS and CPU without running the supplied executables.

```sh
hometowerd maintain doctor
hometowerd maintain verify --archive "$ARCHIVE" --sha256 "$PIN"
hometowerd maintain install --prefix "$PREFIX" --archive "$ARCHIVE" --sha256 "$PIN"
"$PREFIX/current/hometowerd" --version
"$PREFIX/current/hometowerd" --mode demo
```

The last command explicitly starts an in-memory demo. Stop it before using local mode. When ready, use a dedicated data directory and start `"$PREFIX/current/hometowerd" --mode local --data-dir "$DATA_DIR" --discovery=false`. Automatic discovery starts paused. Previously configured inspections and plans can still contact devices. Review any imported configuration offline first. Point the MCP client at the matching `current/hometower-mcp` executable. The installer leaves existing shortcuts and client configurations alone.

## Managed updates and recovery

Stop the controller and MCP processes, close terminals, finish approvals and prevent automatic restart. Use a private passphrase file as described in [controller backups](controller-backup.md). Keep sufficient space for the new programs, previous programs, backup and temporary verification copy. These commands accept managed installations with intact files and stable three-part versions. Keep development builds in separate prefixes. Existing manual installations require a new prefix and an independent backup before changing programs.

```sh
hometowerd maintain update --prefix "$PREFIX" --data-dir "$DATA_DIR" --archive "$ARCHIVE" --sha256 "$PIN" < "$PASSPHRASE_FILE"
```

HomeTower stages and rechecks the candidate. It takes the controller lock, creates an encrypted `previous-*.htb`, verifies the archive and ledger, then switches `current`. Program files from the previous release remain beside the backup. A switch error triggers an attempt to restore the previous directory. Inspect the reported paths if the filesystem refuses recovery or power is lost between renames. Check `--version` and review the configuration before restarting. The installer does not test the running application.

For an explicit program downgrade use the older trusted archive and its digest.

```sh
hometowerd maintain rollback --prefix "$PREFIX" --data-dir "$DATA_DIR" --archive "$OLDER_ARCHIVE" --sha256 "$OLDER_PIN" < "$PASSPHRASE_FILE"
```

Rollback takes another backup and only changes programs. Before starting an older release, check database compatibility. Restore the matching pre-update backup to a new directory when needed. Review revoked permissions, device bindings and the OS keyring before using it. An unsupported ledger schema blocks the backup and program switch. Use a matching controller for backup and restore.

## Startup templates and diagnostics

```sh
hometowerd maintain startup --prefix "$PREFIX" --data-dir "$DATA_DIR" --out "$NEW_TEMPLATE"
hometowerd maintain doctor --out "$NEW_REPORT"
```

Both exports require a new filename. Choose a private working directory. Inspect the template before deciding whether to enable it through your OS. Linux exports a systemd user unit, macOS a LaunchAgent plist and Windows a Task Scheduler XML template for an interactive, least-privileged user. Check account selection and logon trigger in the Windows import dialog. Templates bind to loopback with discovery paused. They contain local paths. Exporting one neither installs nor enables it.

The diagnostic report contains build, OS, CPU, supported schema and optional program availability on PATH. Missing external SSH or SFTP tools do not disable the embedded clients. The report omits usernames, paths, environment values, device records and secrets. It does not probe the network, test keyring availability or run detected programs.

## 中文说明

使用安装目录外可信的 `hometowerd` 执行上述命令。先从可信的发布记录独立核对 SHA-256，再用 `maintain verify` 检查原名发行包、平台及两个程序的版本与提交。首次安装选择全新的私有目录，控制台数据单独存放。建议先在 demo 模式熟悉界面。

升级前停止控制台和 MCP，关闭自动重启。仅托管安装的正式三段版本支持更新和回退。程序会在持有控制台锁时创建并验证加密备份，然后切换程序目录。切换失败会尝试还原原目录。断电或文件系统错误后，请核对旧程序和备份位置。程序回退不会覆盖数据库。启动旧版前检查兼容性，必要时将对应备份恢复到新目录，并核对密钥环、设备绑定与授权。

开机启动仅导出当前平台的模板，需用户自行检查并启用。模板仅监听本机回环地址，自动探测暂停，已有巡检和任务仍可能连接设备。诊断报告只检查构建信息、架构和可选程序是否在搜索路径中，不连接设备，不读取凭据。
