<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hometower-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hometower-lockup-light.svg">
    <img alt="HomeTower" src="docs/assets/hometower-lockup-light.svg" width="380">
  </picture>
</p>

# HomeTower

[English](README.md) | [简体中文](README.zh-CN.md)

**Stop installing bloated AI agent clients on every device at home — HomeTower manages and configures your entire LAN over SSH.**

<p align="center">
  <a href="https://www.bilibili.com/video/BV1rJ2gzAEZz/">
    <img src="docs/assets/hometower-demo.jpg" width="520" alt="HomeTower demo showing an AI assistant tuning game graphics"><br>
    <strong>▶ Watch the HomeTower demo on Bilibili</strong>
  </a> · Chinese · 1:40
</p>

## v0.3.0

[Download HomeTower v0.3.0](https://github.com/lba0zi/hometower/releases/tag/v0.3.0)

[Release notes and rollback](docs/releases/v0.3.0.md) · [Tasks](docs/task-center.md) · [Owner verification](docs/owner-check.md) · [Agent permissions](docs/mcp-contract.md)

Pair an Android device using its [wireless debugging code](docs/android-pairing.md).
For [Windows and macOS](docs/platform-reads.md), the local owner can manage files in the SSH home and control selected services. These controls require the existing account privileges. Agent permissions stay separate.

Review batch results, plan checks and inspect proposed changes before execution. Local mode offers 35 MCP tools. Existing clients keep their current grants. The screenshot uses simulated devices.

![Task center preview](docs/assets/tasks-en.png)

## Managing devices

Select a device to inspect 30 days of resource history or enable [alerts](docs/monitoring.md). On managed Linux SSH devices the local owner can open a terminal, manage services, inspect logs and processes, and edit and restore files in [authorized directories](docs/authorized-directories.md). The terminal runs with the remote login account's privileges.

Review access requests, apply read templates and inspect per-client usage in MCP clients. Granting access runs no operation. [Registered commands](docs/controlled-commands.md) still require individual approval. Read the [backup and rollback instructions](docs/releases/v0.3.0.md) before upgrading.

[Synthetic overview](docs/screenshots/v0.2.0/overview-en.png) · [Access and usage](docs/screenshots/v0.2.0/access-en.png)

## The problem and the idea

A home or studio fills up with mismatched machines: a NAS, Linux hosts, Windows PCs, a MacBook, Android TVs and tablets. Letting an AI assistant check disk usage or service health usually means installing an always-on agent client on every device, or handing over private credentials.

HomeTower takes a different route. Run one zero-dependency binary on a single controller machine you keep close by, manage everything through each device's native SSH (and pure-Go Wireless ADB on Android), and connect any AI Agent safely over the standard MCP protocol. Managed devices install nothing, and credentials never leave your controller.

## Core features

1. **Zero installation on managed devices, one cross-platform controller binary**: A single `CGO_ENABLED=0` binary runs out of the box on Linux, macOS and Windows with the Web Console embedded. Managed devices cover Linux, macOS and Windows over OpenSSH, plus Android over pure-Go Wireless ADB — `adb-tls` with a pinned per-device TLS public key on Android 11+, and legacy `adb-tcp` for Android TV and projectors with an explicit plaintext-LAN warning.

2. **Automatic LAN discovery and device identification**: Local mode gently discovers your LAN by default (pause it with one click or start paused with `-discovery=false`). It combines multi-service mDNS, the local ARP neighbor table, SSDP/UPnP M-SEARCH plus a direct same-sender HTTP description GET, reverse DNS, NetBIOS names and 570+ common vendor OUI prefixes, flags randomized privacy MAC addresses, and pins devices with open SSH/ADB and recognized names to the top. Discovered devices are only hints: discovery never authenticates, never pairs and never connects automatically.

3. **Zero-trust agent onboarding with a human in the loop**: Demo mode exposes exactly four read-only tools; local mode adds three opt-in onboarding/discovery tools (`discovered_devices`, `onboarding_guide`, `request_onboarding`) that stay disabled by default per MCP client, plus `connection_check`, `file_read`, `file_download`, `config_update`, `change_status` and a separately granted `system_health` probe plus `command_run`, `request_access` and `access_status` for sixteen local tools in total. Read-only file access is limited to small ordinary UTF-8 text files registered by the owner for Linux SSH devices, uses opaque path-free references and requires separate per-device `file_read` and `file_download` grants. After you opt a client in, an AI Agent can pull strictly projected device profiles without IPs, MACs, paths or fingerprints, receive opaque random per-client expiring `lead_ref` handles, generate tailored setup guides for Synology NAS / Windows / macOS / Linux / Android, and submit onboarding requests that wait for manual confirmation in the local console. Device private keys never leave the local OS keyring. Once you verify the fingerprint, copy a restricted public-key command or install the key from the local console with a password. Passwords are single-use by default. For root only, you can explicitly remember the password in the OS keyring after verification. Reuse requires a separate choice in the wizard. Choose **Forget password** in device details to remove the local copy. No password is logged or passed to agents.

4. **A security boundary that holds**: The console is local-only (`127.0.0.1`) and refuses cross-origin requests; the ledger stores only token hashes and the default connection uses the system keyring; SSH host keys are pinned and Android Wireless ADB uses `adb-tls` public key pinning (with an explicit opt-in unencrypted LAN-only `adb-tcp` exception for trusted devices such as Android TV). Per-device credentials are generated individually and kept in the native OS credential store (Windows Credential Manager / macOS Keychain / Linux Secret Service via `secret-tool` and `/usr/bin/security`). Only an explicit local setup request can read a matching SSH profile, and its selected key is used for one installation only. Fixed read-only inspection is the default, sensitive actions need one-time replay-proof approval, and an emergency stop cuts running connections; local SQLite operation logs are fully redacted with no fields for raw commands, output, credentials or network addresses.

5. **Offline Aurora Bento console in 10 languages**: Dark and light themes, zero external links and zero external fonts, ten built-in interface languages (`en`, `zh-CN`, `zh-TW`, `ja`, `ko`, `de`, `fr`, `es`, `pt-BR`, `ru`) with automatic browser locale detection plus a top-bar switcher and `?lang=<code>`, and two strictly separated modes — Demo and Local.

**File changes.** Correct a discovery hint, pin the host key, verify access and review each client's permissions. On Linux SSH, the console can preview edits or uploads to opted-in files. An agent with a separate grant can propose changes and check its own requests. Each write and restore needs a fresh local confirmation. The pilot requires Python 3, a private directory and cooperative locking. Leave it disabled if other writers cannot cooperate. [Release notes](docs/releases/v0.3.0.md) · [Synthetic preview](docs/screenshots/v0.2.0/change-en.png)

> See [docs/compatibility.md](docs/compatibility.md) for what is verified and what still awaits real-hardware testing (macOS, Windows, Android devices, and more).

## Read access for agents

Select a client and device in the local console. Enable only the reads you
want, then choose to ask each time, allow for one hour or 24 hours, or always
allow. Service rules apply to exact names. New services require confirmation.
Existing grants keep their behavior on upgrade. File changes and restores
still require local confirmation. See [read permissions](docs/mcp-contract.md#local-read-permissions).

## Smart inspections

Open a managed SSH device's details and choose **Smart inspections**.
**On demand** is the default. Viewing the page does not connect to the
device. **Check now** takes a fresh sample. To schedule checks, choose a
preset or custom intervals, select disks and individual services, then save.
This does not change agent permissions.

When Linux reports battery use, automatic checks wait at least 30 minutes
between rounds. Below 20%, they pause until you charge the device and use
**Check now**. For devices without battery telemetry, choose **On demand**
to avoid background checks. See [inspection behavior](docs/mcp-contract.md#inspection-schedules-and-freshness)
for timing, cache limits and the optional `fresh` argument.

## Quick Start

Requires Go 1.27+, Node.js 22.13+ and pnpm 12.11.2; release archives need none of these. From the repository root:

```sh
# Start the demo console in one step, then open http://127.0.0.1:8080
make demo

# Build the Web Console and both binaries: bin/hometowerd and bin/hometower-mcp
make build

# Run the controller directly (demo mode, or local mode that touches real devices)
./bin/hometowerd --mode demo --addr 127.0.0.1:8080
./bin/hometowerd --mode local --addr 127.0.0.1:8080

# MCP stdio smoke test: you should see exactly 4 fixed read-only tools
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | ./bin/hometower-mcp --mode demo

# Choose Copy config for agent in MCP clients and call connection_check from the agent.
# Manual alternative for a separate identity (use a private token file)
./bin/hometower-mcp --mode local --server http://127.0.0.1:8080 --token-file /path/to/token
```

Demo mode uses only synthetic `.example` devices, reads no real credentials and makes no outbound connections; local mode uses the system credential store and a SQLite database outside the repository, with LAN discovery on by default. From a release archive, run `./hometowerd --mode demo --addr 127.0.0.1:8080` directly. See [docs/quickstart.md](docs/quickstart.md) for the full device takeover and MCP walkthrough.

> **Trust boundary:** TCP loopback (`127.0.0.1`) has no per-user OS authentication. HomeTower is intended for single-user trusted workstations; the MCP method isolation boundary is not multi-user OS account isolation.

## Docs and license

- [docs/quickstart.md](docs/quickstart.md) — quick start and device takeover walkthrough
- [docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md) — architecture and threat model
- [docs/mcp-contract.md](docs/mcp-contract.md) — MCP tool contract
- [docs/compatibility.md](docs/compatibility.md) — compatibility and verification matrix
- [docs/troubleshooting-and-uninstall.md](docs/troubleshooting-and-uninstall.md) — troubleshooting and full uninstall
- [v0.3.0 workflows and limitations](docs/v0.3.0-development.md)
- [docs/releases/v0.2.0.md](docs/releases/v0.2.0.md) — v0.2.0 release notes
- [CHANGELOG.md](CHANGELOG.md) — changelog
- [SECURITY.md](SECURITY.md) — vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) — contributing

Licensed under the Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
