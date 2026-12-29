<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hometower-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hometower-lockup-light.svg">
    <img alt="HomeTower" src="docs/assets/hometower-lockup-light.svg" width="380">
  </picture>
</p>

# HomeTower

[English](README.md) | [简体中文](README.zh-CN.md)

**别给你家所有的设备都安装上臃肿的 Agent 客户端了，HomeTower 通过 SSH 帮你管理配置局域网中所有设备。**

<p align="center">
  <a href="https://www.bilibili.com/video/BV1rJ2gzAEZz/">
    <img src="docs/assets/hometower-demo.jpg" width="520" alt="HomeTower 宣传片封面，AI 助手为游戏调优画质"><br>
    <strong>▶ 在 B 站观看 HomeTower 宣传片</strong>
  </a> · 中文 · 1 分 40 秒
</p>

## v0.3.0

[下载正式版 v0.3.0](https://github.com/lba0zi/hometower/releases/tag/v0.3.0)

[发布说明与回退](docs/releases/v0.3.0.md) · [任务中心](docs/task-center.md) · [二次验证](docs/owner-check.md) · [Agent 授权](docs/mcp-contract.md)

Android 可通过[无线调试配对码](docs/android-pairing.md)接入。在 [Windows 和 macOS](docs/platform-reads.md) 上，本机用户可管理 SSH 账号主目录内的文件，控制允许列表中的服务。操作受原账号权限限制，Agent 需单独授权。

可按组发起巡检、设置定时任务，并在本机逐项审阅 Agent 提出的操作。本地模式提供 35 个 MCP 工具，现有客户端的授权范围保持不变。下图使用模拟设备。

![任务中心预览](docs/assets/tasks-zh.png)

## 设备管理

从设备连接图选择设备，查看最近 30 天的资源趋势，按需开启[异常提醒](docs/monitoring.md)。在受管 Linux SSH 设备上，本机所有者可以使用终端、管理服务、查看日志和进程、在[授权目录](docs/authorized-directories.md)内编辑和恢复文件。终端按远端登录账户的权限运行。

在「Agent 接入」核对申请、批量添加只读权限、查看调用统计。批准权限不会执行操作。[登记命令](docs/controlled-commands.md)仍需逐次审批。升级前请先看[备份与回退步骤](docs/releases/v0.3.0.md)。

[模拟设备概览](docs/screenshots/v0.2.0/overview-zh-CN.png) · [权限申请与统计](docs/screenshots/v0.2.0/access-zh-CN.png)

## 痛点与核心思路

家里或工作室的设备越来越杂：NAS、Linux 主机、Windows 电脑、MacBook、Android 电视和平板各管各的。想让 AI 助手帮你看看磁盘、查查服务状态，往往意味着在每台设备上安装常驻 Agent 客户端，或者把私密凭据交出去。

HomeTower 换了个思路：只在你手边的一台主控机上运行单个零依赖二进制，用设备原生的 SSH（以及 Android 上的纯 Go 无线 ADB）统一管理，再通过标准 MCP 协议安全地接入任意 AI Agent。被控设备无需安装任何客户端，凭据也始终留在本机。

## 核心特性

1. **被控设备零安装，主控端单文件跨平台**：Linux、macOS、Windows 上零 CGO 单文件开箱即用，内置 Web 控制台；受管端覆盖 Linux、macOS、Windows（OpenSSH）与 Android（纯 Go 无线 ADB——Android 11+ 使用 `adb-tls` 并固定每台设备的 TLS 公钥，Android TV 与投影仪的旧式 `adb-tcp` 会明确提示为局域网明文通道）。

2. **自动局域网探测与设备识别**：本地模式默认自动温和探测局域网（可一键暂停，或用 `-discovery=false` 以暂停状态启动），融合多服务 mDNS、本机 ARP 邻居表、SSDP/UPnP M-SEARCH 与同源直连 HTTP 描述请求、反向 DNS、NetBIOS 机器名与 570+ 常见厂商 OUI，自动标记隐私随机 MAC，并将已开放 SSH/ADB 且已识别名称的设备置顶展示。发现的设备只是候选提示：探测绝不会自动认证、配对或连接。

3. **Agent 陪跑式零信任接入**：演示模式只暴露 4 个只读工具；本地模式额外注册 3 个可按客户端启用的接入/发现工具（`discovered_devices`、`onboarding_guide`、`request_onboarding`），以及 `connection_check`、`file_read`、`file_download`、`config_update` 和 `change_status`，另有单独授权的 `system_health`，另有 `command_run`、`request_access`、`access_status`，合计 16 个本地工具。只读文件仅支持由所有者在本地登记的 Linux SSH 小型普通 UTF-8 文本文件，使用不含路径的稳定引用，并分别按设备授权 `file_read` 与 `file_download`。接入/发现工具默认对每个 MCP 客户端关闭。手动开启脱敏只读权限后，AI Agent 可拉取经过严格投影、不含 IP/MAC/路径/指纹的设备画像，获取按客户端随机生成且会过期的 `lead_ref` 句柄，生成针对群晖 NAS / Windows / macOS / Linux / Android 的定制接入指南，并发起待本机控制台人工确认的接入申请。设备私钥绝不离开本机操作系统凭据库；核对指纹后，可复制受限公钥命令，或在本机控制台用密码安装公钥。密码默认只用一次，不会写入日志或传给 Agent。只有 root 账号可以选择在本机记住密码。

4. **把安全边界做实**：控制台仅限本机访问（`127.0.0.1`）、拒绝跨源请求；数据库仅保存 Agent 令牌的 SHA-256 哈希，默认连接的令牌由系统密钥环保管；SSH 固定主机密钥，Android 无线 ADB 使用 `adb-tls` 公钥固定（旧式 `adb-tcp` 是仅限可信局域网、需明确启用的明文例外，适用于 Android TV 等设备）。设备凭据一机一密并托管于系统原生凭据库（Windows 凭据管理器 / macOS 钥匙串 / Linux 密钥服务，对应 `secret-tool` 与 `/usr/bin/security`），仅在你主动查找本机 SSH 配置时读取匹配信息，选择并确认接入后才会临时使用对应私钥安装设备公钥；默认固定只读巡检，敏感操作需一次性防重放审批，一键紧急停止可中断进行中的连接；本地 SQLite 操作日志全量脱敏，没有原始命令、输出、凭据或网络地址字段。

5. **10 语种离线 Aurora Bento 控制台**：深浅双主题、零外链、零外部字体，内置 `en`、`zh-CN`、`zh-TW`、`ja`、`ko`、`de`、`fr`、`es`、`pt-BR`、`ru` 十种界面语言，自动检测浏览器语言并支持顶栏切换或 `?lang=<code>`；提供「演示模式（Demo）」与「本地模式（Local）」两种严格隔离的运行模式。

**文件变更**。从修正设备识别、核对指纹到验证接入和查看客户端权限，都可以在控制台完成。Linux SSH 文件变更试点默认关闭。启用后，所有者可以上传或编辑并预览，另行授权的 Agent 可以提议修改、查询自己的请求。写入和恢复均须在本机逐次确认。远端须具备 Python 3 和私有专用目录，无法保证所有写入方遵守目录锁时请保持只读。[发布说明](docs/releases/v0.3.0.md) · [操作与限制](docs/v0.2.0-m3.md) · [合成预览](docs/screenshots/v0.2.0/change-zh-CN.png)

> 已验证与仍待真机验证的范围（macOS、Windows、Android 真机等）见 [docs/compatibility.md](docs/compatibility.md)。

### 管理 Agent 的只读权限

在「Agent 接入」中选择连接和设备，勾选需要的操作。每项可以选择每次询问、允许 1 小时、允许 24 小时或永久授权。取消勾选即可禁止访问。服务状态可以按名称分别设置，以后添加或重新加入白名单的服务仍需逐次批准。限时授权到期即停止。升级保留原有授权，文件写入和恢复仍需在本机确认。

### 智能巡检

打开已接入设备的「详情」→「智能巡检」。默认「按需」，打开页面不会连接设备。点「立即巡检」获取新数据。想定时检查时，选择「节能」「均衡」「实时」或「自定义」，按需勾选磁盘和具体服务，然后点「保存设置」。这些设置只影响本机巡检，不改变 Agent 权限。

Linux 设备报告正在使用电池时，自动巡检至少间隔 30 分钟。电量低于 20% 时暂停，接通电源后点「立即巡检」恢复。设备不提供电量信息时，仍按设定频率检查。对续航敏感的设备建议保留「按需」。

### 通过 SSH 实时巡检

Agent 查询系统或服务时可复用 30 秒内的结果，磁盘查询可复用 2 分钟内的结果。需要最新数据时传入 `"fresh": true`。返回的 `cached` 表示是否使用了缓存，`sampledAtUnixMs` 是原始采样时间。需要单次审批的查询始终重新采样。

在「Agent 接入」中选择连接和已接入的 Linux 设备，勾选「系统健康巡检」后保存。让 Agent 调用 `system_health`，只需传入 `devices_list` 返回的设备 ID。每次采样约一秒，返回 CPU 使用率、负载、运行时间、内存、可用的温度读数、匿名网卡速率、IPv4 路由数量及 DNS 和 DHCP 端口状态。端口有监听不能证明解析正常。根分区用量另需免审批的磁盘读取权限和根挂载点白名单。[查看采样口径](docs/mcp-contract.md#system-health)

### 接入 OpenWrt 或 iStoreOS 路由器

暂停自动探测后，可以在「探测范围」选择本机直连的私有 IPv4 网段。所选网络断开时，探测会报错，历史记录仍会保留。重启后恢复默认范围。如需先选网段，请用 `--discovery=false` 启动。

「设备动态」显示最近 40 条变化。连续三轮未发现只作提醒。已接入设备的上下线以控制台打开期间观察到的连接状态变化为准。疑似换 IP 时请先核对主机指纹，HomeTower 不会自动迁移绑定或授权。切换网段或重启会清空探测动态，已读标记仅在当前页面有效。

在「发现设备」或「添加设备」中，先核实路由器固件和局域网 SSH 端口。使用 Dropbear 和 root 账号时，选择「使用 OpenWrt 设置」，按提示核对指纹。可在路由器后台手动添加整行受限公钥，也可在设备已允许密码登录时，仅在本机输入一次这台设备的 root 密码。不要向 Agent 发送密码。root 拥有完整管理权限，有专用普通账号时优先使用普通 SSH。

如需长期保留密码，请在向导中勾选「在本机记住这台设备的 root 密码」。密码登录和公钥验证均成功后，密码会保存在本机系统密钥环，重启后仍可使用。再次安装公钥时需要主动勾选「本次使用已保存的 root 密码」。日常重连和 Agent 操作仍使用设备密钥。可在设备详情或接入向导中选择「忘记密码」，不会修改路由器密码或删除公钥。更换密码时，先忘记旧密码，再用新密码验证并勾选保存。请勿在共用电脑上启用此选项。

此模式按 OpenWrt 的目录安装、验证和移除密钥。不会因设备名称或厂商自动选择管理员账号。若原厂固件未提供 SSH，请继续使用厂商后台。[接入条件与限制](docs/quickstart.md)

## 快速开始

需要 Go 1.27+、Node.js 22.13+ 与 pnpm 12.11.2；使用发行包则无需这些工具链。在仓库根目录运行：

```sh
# 一键启动演示控制台，打开 http://127.0.0.1:8080
make demo

# 构建 Web 控制台与两个可执行文件：bin/hometowerd、bin/hometower-mcp
make build

# 直接运行主控服务（演示模式或会接触真实设备的本地模式）
./bin/hometowerd --mode demo --addr 127.0.0.1:8080
./bin/hometowerd --mode local --addr 127.0.0.1:8080

# MCP stdio 冒烟测试：应只看到 4 个固定只读工具
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | ./bin/hometower-mcp --mode demo

# 推荐在控制台的「Agent 接入」中点「复制配置给 Agent」，粘贴到本机 Agent 的 MCP 设置后调用 connection_check。
# 如需为其他 Agent 单独配置，可使用下方命令。令牌文件应仅自己可读。
./bin/hometower-mcp --mode local --server http://127.0.0.1:8080 --token-file /path/to/token
```

演示模式只使用合成的 `.example` 设备，不读取真实凭据，也不发起任何外联；本地模式使用系统凭据库与仓库之外的 SQLite 数据库，并默认开启局域网探测。发行包解压后直接运行 `./hometowerd --mode demo --addr 127.0.0.1:8080` 即可。完整的设备接管与 MCP 接入步骤见 [docs/quickstart.md](docs/quickstart.md)。

> **信任边界**：TCP 回环地址（`127.0.0.1`）没有按操作系统用户区分的认证，任何以同一用户运行的本机进程都能访问控制台。HomeTower 面向**单用户可信工作站**；MCP 方法隔离边界不等于多用户操作系统账号隔离。

## 文档导航与开源协议

- [docs/quickstart.md](docs/quickstart.md) — 快速上手与设备接管流程
- [docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md) — 架构与威胁模型
- [docs/mcp-contract.md](docs/mcp-contract.md) — MCP 工具契约
- [docs/compatibility.md](docs/compatibility.md) — 兼容性与验证矩阵
- [docs/troubleshooting-and-uninstall.md](docs/troubleshooting-and-uninstall.md) — 故障排查与完整卸载
- [v0.3.0 使用流程与当前限制（英文）](docs/v0.3.0-development.md)
- [docs/releases/v0.2.0.md](docs/releases/v0.2.0.md) — v0.2.0 发布说明
- [CHANGELOG.md](CHANGELOG.md) — 变更日志
- [SECURITY.md](SECURITY.md) — 漏洞报告流程
- [CONTRIBUTING.md](CONTRIBUTING.md) — 参与贡献

本项目采用 Apache License 2.0 开源，详见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。
