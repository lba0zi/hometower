# HomeTower

[English](README.md) | [简体中文](README.zh-CN.md)

面向「你自己拥有的 Linux、macOS 与 Windows 设备」的本地优先控制平面。

HomeTower 面向管理自有设备的个人与 Homelab 用户，目标是提供一种安全、
可审计的方式，让助手读取设备信息，而不会因为提示词、模型或客户端出错就改动
你的硬件。

## 成熟度：v0.1.0 公开预览版

**这是预览版。** 发布它是为了让项目之外的人可以阅读代码、运行演示并反馈问题。
它不是稳定版：台账结构、控制台与 MCP 契约仍可能变化。请勿指向无法恢复的
基础设施。

- 发布说明见 [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md)。
- 已验证与未验证的完整清单见
  [docs/compatibility.md](docs/compatibility.md)。

### 当前已支持

- **多平台控制器** `hometowerd`：同一个 `CGO_ENABLED=0` 二进制可运行在 Linux、
  macOS 与 Windows 上，使用操作系统密钥库（Linux 通过 `secret-tool` 访问
  Secret Service，macOS 通过 `/usr/bin/security` 访问 Keychain，Windows 使用
  Credential Manager）以及本地 Aurora Bento 控制台。它提供两种严格隔离的模式：
  - `--mode demo`（默认）运行内存演示引擎，只使用合成设备，不碰台账、
    密钥库、网络与任何 SSH 密钥。
  - `--mode local` 运行真实接管：使用仓库之外的 SQLite 台账、系统密钥库，
    以及仅在主动开启时才工作的可选 mDNS 发现。
- **受管设备**：
  - **Linux**：通过受限账户的 SSH 接入，执行固定的 Linux 巡检命令
    （`df` 与 `systemctl`）。
  - **macOS**：通过 SSH 接入，执行固定的 BSD `df` 与 `launchctl` 命令。
  - **Windows**：通过非管理员 OpenSSH 接入，执行固定的 PowerShell 巡检命令，
    台账目录与文件带仅当前用户可访问的 NTFS ACL。
  - **Android**：通过 Wireless ADB 接入。Android 11+ 使用 `adb-tls` 并固定
    每台设备独立的 TLS 证书；Android TV 与投影仪可使用旧式 `adb-tcp`，
    控制台会明确提示该通道是局域网明文（仅可在可信本地网络使用）。
- 设备接管：手动登记、主机密钥或 ADB 证书探测、人工显式确认指纹、每台 SSH
  设备一把 Ed25519 密钥且每台 Android 设备一把 RSA-2048 密钥（私钥只写入
  操作系统密钥库）、固定身份的只读连通验证、撤销，以及明确的「远端待清理」
  状态——只有读回账户文件确认后才会标记为已清理。
- Agent 巡检：逐客户端凭证只保存高熵令牌的 SHA-256 哈希；逐客户端、逐设备
  的授权；每台设备的预设挂载点与服务 ID 白名单；原子消费的一次性审批；
  审计不可写即拒服；急停会主动中断正在执行的受控连接。
- MCP stdio 适配器 `hometower-mcp`：只暴露 4 个固定只读工具
  （`devices_list`、`device_profile`、`disk_usage`、`service_health`），
  任何管理方法一律以 `-32601` 拒绝。
- 可复现的发行产物（由 `make release` 产出）：6 个控制器平台归档
  （`linux-amd64`、`linux-arm64`、`darwin-arm64`、`darwin-amd64`、
  `windows-amd64`、`windows-arm64`）、CycloneDX 1.5 软件物料清单与
  `SHA256SUMS`。

### 规划中、尚未实现

- 多用户账户与台账静态加密。
- 任何会修改设备的工具。HomeTower 完全不暴露写操作工具，这是刻意设计。

## 30 秒快速上手

在已安装 Go 1.24 及以上、Node.js 20 及以上与 pnpm 12 的代码仓库中：

    make demo

用浏览器打开 `http://127.0.0.1:8080`。Aurora Bento 控制台会显示演示横幅、
急停状态、密钥库探测结果、3 台合成设备、审批队列与脱敏审计日志。演示不需要
真实设备、不需要私钥、也不需要任何外部 AI 账号。

MCP 适配器在标准输入上使用按行分隔的 JSON-RPC。一行冒烟测试：

    make build
    echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | ./bin/hometower-mcp --mode demo

应当只看到 4 个工具，且 `demo/approve` 返回 `-32601`。

## 从发行包安装

每次发布都会提供 6 个控制器平台归档、CycloneDX 软件物料清单与
`SHA256SUMS`。校验与解压前，请先把归档、物料清单与 `SHA256SUMS` 放在同一目录。

### Linux 与 macOS（`.tar.gz`）

    # Linux
    sha256sum --check SHA256SUMS
    tar -xzf hometower-v0.1.0-preview-linux-amd64.tar.gz
    cd hometower-v0.1.0-preview-linux-amd64
    ./hometowerd --version

    # macOS（Apple 芯片或 Intel）
    shasum -a 256 --check SHA256SUMS
    tar -xzf hometower-v0.1.0-preview-darwin-arm64.tar.gz
    cd hometower-v0.1.0-preview-darwin-arm64
    ./hometowerd --version

Linux arm64 请使用 `hometower-v0.1.0-preview-linux-arm64.tar.gz`，Intel macOS
请使用 `hometower-v0.1.0-preview-darwin-amd64.tar.gz`。每个归档包含
`hometowerd`、`hometower-mcp`、`LICENSE`、`NOTICE`、`README.md` 与
`README.zh-CN.md`。

### Windows（`.zip`）

在存放归档、物料清单与 `SHA256SUMS` 的目录中打开 PowerShell：

    Get-Content SHA256SUMS | ForEach-Object {
      $hash, $file = $_ -split '\s+', 2
      $actual = (Get-FileHash -Algorithm SHA256 $file.Trim()).Hash.ToLower()
      if ($actual -ne $hash) { throw "$file checksum mismatch" }
    }
    Expand-Archive .\hometower-v0.1.0-preview-windows-amd64.zip -DestinationPath .
    cd .\hometower-v0.1.0-preview-windows-amd64
    .\hometowerd.exe --version

Windows arm64 请使用 `hometower-v0.1.0-preview-windows-arm64.zip`。每个归档包含
`hometowerd.exe`、`hometower-mcp.exe`、`LICENSE`、`NOTICE`、`README.md` 与
`README.zh-CN.md`。

### 从归档运行演示

    ./hometowerd --mode demo --addr 127.0.0.1:8080

Windows 上使用 `.\hometowerd.exe --mode demo --addr 127.0.0.1:8080`。会真正接触
你自己机器的本地模式这样启动：

    ./hometowerd --mode local --addr 127.0.0.1:8080

完整流程见 [docs/quickstart.md](docs/quickstart.md)。

## 演示模式不会做的事

- 不探测局域网，不扫描设备。
- 不读取本机 SSH 密钥、SSH 配置或任何凭据。
- 不访问外部模型或外部账号。
- 不发起任何出站连接，唯一打开的套接字是回环监听。

3 台演示设备使用保留域名 `.example` 与 RFC 5737 文档地址段，永远不会
解析到真实机器。

## 本地模式会做的事

- 只向你登记过、且已确认主机密钥的设备发起 SSH 连接，或向你登记过、且已确认
  身份的 Android 设备发起 Wireless ADB 连接；绝不读取你个人的 `~/.ssh` 或
  `~/.android` 密钥。
- 为每台 SSH 设备生成 Ed25519 密钥、为每台 Android 设备生成 RSA-2048 密钥并
  写入操作系统密钥库，绝不回退到明文凭据存储。
- 在仓库之外写入台账，台账中不含任何私钥。
- 仅在你开启发现时发送一次 mDNS 多播查询。
- 旧式 Android `adb-tcp` 在局域网中不加密；HomeTower 会明确标注为明文通道，
  并在接管前给出警告。

## 安全边界

- HomeTower 以你自己的用户身份运行，不需要 root、不安装系统服务、不占用特权端口。
- 控制台拒绝绑定任何非回环地址；拒绝跨源请求；变更类请求必须携带本地会话
  令牌；不返回任何 CORS 头。
- 审计日志只记录调用方代号、设备代号、动作、审批决定、耗时与结果码，结构上
  没有原始命令、完整输出、凭据、个人目录或网络地址的字段。
- 没有可用的安全系统密钥库时，HomeTower 拒绝一切真实接管操作，绝不回退到
  明文凭据存储。
- 由更新版本写出的台账会被明确拒绝而不是被降级；每次升级在迁移前都会先写
  一份 0600 权限的备份。Windows 上的台账目录与文件带有仅当前用户可访问的
  NTFS ACL。

信任边界是这台机器本身：同一用户下的任何本地进程都能访问回环控制台。详见
[docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md)。

## 兼容性摘要

- 已在 Linux x86_64 上验证：使用 `secret-tool` Secret Service 的控制器、
  本地 mDNS 扫描、真实 OpenSSH 下的 `systemd` 与 `df` 巡检、演示模式、本地
  模式、全部验收测试、Schema 迁移、6 平台发行归档、软件物料清单与校验和。
  Aurora Bento 控制台已在无头 Firefox 中渲染；未使用任何 Chromium 内核浏览器，
  也不声明支持 Chromium。
- 已通过交叉编译、跨操作系统 `go vet` 与隔离回环协议/Mock 套件验证：macOS
  控制器与受管端、Windows 控制器与受管端，以及 Android Wireless ADB
  （`adb-tls` 与 `adb-tcp`）。
- 仍待真实硬件验证：macOS（Keychain、launchd、BSD `df`）、Windows
  （Credential Manager、NTFS ACL、Windows OpenSSH Server、PowerShell）与
  Android 手机、电视和投影仪（`adbd`、无线调试配对、`adb-tcp` 端点）。
  Linux arm64 已交叉编译进发行归档，但尚未在 arm64 硬件上运行。
- 完整矩阵见 [docs/compatibility.md](docs/compatibility.md)。

## 风险提示

- 这是预览版，请勿指向无法恢复的基础设施。
- 离线撤销后仍可能留在设备上的公钥需要你自行清理，控制台会给出精确命令。
- Web 控制台没有登录认证，请保持回环访问，不要通过隧道或反向代理暴露。
- 台账未做静态加密。
- 旧式 Android `adb-tcp` 会在局域网明文传输 ADB 通道，设备支持时请优先使用
  `adb-tls`。

## 反馈与漏洞报告

- 缺陷、疑问与想法：`.github/ISSUE_TEMPLATE` 中的 issue 模板。
- 安全问题：请遵循 [SECURITY.md](SECURITY.md)，不要为漏洞开公开 issue。
- 参与贡献：[CONTRIBUTING.md](CONTRIBUTING.md)。

## 清理与卸载

    make clean       # 删除 bin/、dist/、web/dist 与嵌入的构建产物
    make distclean   # 同时删除 web/node_modules

本地模式还会在仓库之外保留台账目录与密钥库条目。包含密钥库与受管机清理在内的
完整清单见
[docs/troubleshooting-and-uninstall.md](docs/troubleshooting-and-uninstall.md)。

## 目录结构

    cmd/hometowerd         主控服务入口
    cmd/hometower-mcp      MCP stdio 适配器入口
    internal/domain      设备、授权、审批、审计事件
    internal/demo        内存演示引擎与合成 fixture
    internal/audit       脱敏审计记录器
    internal/keyring     密钥库探测、Store 接口与操作系统后端
    internal/sshkey      每设备 Ed25519 密钥与 authorized_keys 行
    internal/adbclient   纯 Go Wireless ADB 传输与 AOSP 公钥编码
    internal/store       SQLite 台账、迁移与备份
    internal/sshclient   固定指纹的 SSH 传输
    internal/discovery   可选发现提供者
    internal/onboarding  接管状态机
    internal/control     M2 巡检闸门
    internal/agentclient 适配器的回环客户端
    internal/executor    各平台的固定只读命令
    internal/testssh     测试用隔离回环 SSH 实例
    internal/testadb     测试用隔离回环 ADB Mock 服务
    internal/server      回环 HTTP 服务与 JSON API
    internal/mcp         JSON-RPC 2.0 / MCP 处理
    internal/webui       嵌入的前端资源
    internal/buildinfo   版本、提交、构建日期与阶段标识
    tools/gen-sbom       CycloneDX 1.5 软件物料清单生成器
    tools/make-zip       Windows 归档用确定性 zip 写入器
    web/                 React + TypeScript + Vite Aurora Bento 控制台
    tests/               验收测试与检查脚本
    examples/demo-client 首次体验演示客户端
    docs/                文档

## 文档

- [docs/quickstart.md](docs/quickstart.md)
- [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md)
- [docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md)
- [docs/compatibility.md](docs/compatibility.md)
- [docs/mcp-contract.md](docs/mcp-contract.md)
- [docs/troubleshooting-and-uninstall.md](docs/troubleshooting-and-uninstall.md)
- [CHANGELOG.md](CHANGELOG.md)
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [SECURITY.md](SECURITY.md)

## 许可证

Apache License 2.0，见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。
