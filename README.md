# HomeTower

[English](README.md) | [简体中文](README.zh-CN.md)

Local-first control plane for the Linux, macOS and Windows machines you own.

HomeTower is built for individuals and homelab users who administer their own
machines and want a safe, auditable way to let an assistant read information
about them. It is designed so that a mistake in a prompt, a model or a client
cannot turn into a change on your hardware.

## Maturity: v0.1.0 public preview

**This is a preview release.** It is published so that people outside the
project can read the code, run the demo and report problems. It is not a
stable release: the ledger schema, the console and the MCP contract may still
change. Do not point it at infrastructure you cannot recover.

- The release notes are in [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md).
- Everything that was and was not verified is in
  [docs/compatibility.md](docs/compatibility.md).

### What works today

- **A multi-platform controller** (`hometowerd`): one `CGO_ENABLED=0` binary for
  Linux, macOS and Windows, backed by the operating system keyring (Secret
  Service through `secret-tool` on Linux, Keychain through `/usr/bin/security`
  on macOS, Credential Manager on Windows) and the local Aurora Bento console.
  It runs in two strictly separated modes:
  - `--mode demo` (the default) runs an in-memory engine on synthetic devices
    and never touches a ledger, a keyring, a network or an SSH key.
  - `--mode local` runs the real takeover against a SQLite ledger outside the
    repository, the system keyring and, only on request, optional mDNS
    discovery.
- **Managed devices**:
  - **Linux** over SSH with a restricted account and the fixed Linux
    inspection commands (`df` and `systemctl`).
  - **macOS** over SSH with the fixed BSD `df` and `launchctl` commands.
  - **Windows** over non-administrator OpenSSH with fixed PowerShell
    inspection commands and an owner-only NTFS ledger ACL.
  - **Android** over Wireless ADB: `adb-tls` for Android 11+ with a pinned
    per-device certificate, and legacy `adb-tcp` for Android TV and projectors
    with an explicit plaintext LAN warning (`adb-tcp` is unencrypted and must
    only be used on a trusted local network).
- Device onboarding: manual registration, host key or ADB certificate
  probing, explicit fingerprint confirmation, one Ed25519 key per SSH device
  and one RSA-2048 key per Android device stored only in the OS keyring,
  read-only verification over a pinned identity, revocation and an explicit
  **remote cleanup pending** state that is never reported as done before the
  account file was read back.
- Agent inspection: per client credentials that store only the SHA-256 hash of
  a high entropy token, per client and per device grants, a preset whitelist
  of mount points and service identifiers, one-time approvals consumed
  atomically, a fail closed audit and an emergency stop that also cuts a
  running connection.
- An MCP stdio adapter (`hometower-mcp`) that exposes exactly four fixed
  read-only tools (`devices_list`, `device_profile`, `disk_usage`,
  `service_health`) and refuses every management method with `-32601`.
- Reproducible release artifacts produced by `make release`: six controller
  archives (`linux-amd64`, `linux-arm64`, `darwin-arm64`, `darwin-amd64`,
  `windows-amd64`, `windows-arm64`), a CycloneDX 1.5 bill of materials and a
  `SHA256SUMS` file.

### What is planned and not implemented

- Multi-user accounts and an encrypted ledger at rest.
- Any tool that changes a device. HomeTower exposes no mutating tool at all, and
  that is deliberate.

## 30-second quickstart

From a checkout with Go 1.24 or newer, Node.js 20 or newer and pnpm 12:

    make demo

Open `http://127.0.0.1:8080` in a browser. The Aurora Bento console shows a
demo banner, the emergency stop state, the keyring probe result, three
synthetic devices, the approval queue and the redacted audit log. Nothing in
the demo needs a real device, a private key or an external AI account.

The MCP adapter speaks newline delimited JSON-RPC on standard input. A one
line smoke test:

    make build
    echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | ./bin/hometower-mcp --mode demo

You should see exactly four tools, and `demo/approve` answered with `-32601`.

## Install from a release archive

Every release publishes six controller archives, the CycloneDX SBOM and
`SHA256SUMS`. Put the archive, the SBOM and `SHA256SUMS` in one directory
before you verify and extract.

### Linux and macOS (`.tar.gz`)

    # Linux
    sha256sum --check SHA256SUMS
    tar -xzf hometower-v0.1.0-preview-linux-amd64.tar.gz
    cd hometower-v0.1.0-preview-linux-amd64
    ./hometowerd --version

    # macOS (Apple silicon or Intel)
    shasum -a 256 --check SHA256SUMS
    tar -xzf hometower-v0.1.0-preview-darwin-arm64.tar.gz
    cd hometower-v0.1.0-preview-darwin-arm64
    ./hometowerd --version

Use `hometower-v0.1.0-preview-linux-arm64.tar.gz` on Linux arm64 and
`hometower-v0.1.0-preview-darwin-amd64.tar.gz` on Intel macOS. Each archive
contains `hometowerd`, `hometower-mcp`, `LICENSE`, `NOTICE`, `README.md` and
`README.zh-CN.md`.

### Windows (`.zip`)

In PowerShell, in the directory that holds the archive, the SBOM and
`SHA256SUMS`:

    Get-Content SHA256SUMS | ForEach-Object {
      $hash, $file = $_ -split '\s+', 2
      $actual = (Get-FileHash -Algorithm SHA256 $file.Trim()).Hash.ToLower()
      if ($actual -ne $hash) { throw "$file checksum mismatch" }
    }
    Expand-Archive .\hometower-v0.1.0-preview-windows-amd64.zip -DestinationPath .
    cd .\hometower-v0.1.0-preview-windows-amd64
    .\hometowerd.exe --version

Use `hometower-v0.1.0-preview-windows-arm64.zip` on Windows arm64. Each archive
contains `hometowerd.exe`, `hometower-mcp.exe`, `LICENSE`, `NOTICE`, `README.md`
and `README.zh-CN.md`.

### Run the demo from the archive

    ./hometowerd --mode demo --addr 127.0.0.1:8080

On Windows use `.\hometowerd.exe --mode demo --addr 127.0.0.1:8080`. The local
mode, which does touch your own machines, starts with:

    ./hometowerd --mode local --addr 127.0.0.1:8080

See [docs/quickstart.md](docs/quickstart.md) for the whole walkthrough.

## What demo mode does not do

- It does not probe your network and does not scan for devices.
- It does not read your SSH keys, your SSH config or any credential.
- It does not contact any external model or account.
- It does not open an outbound connection. The only socket it opens is a
  loopback listener.

The three demo devices use the reserved `.example` domain and RFC 5737
documentation addresses, so they can never resolve to a real machine.

## What local mode does

- It opens an SSH connection only to a device you registered and whose host
  key you confirmed, or a Wireless ADB connection to an Android device you
  registered and confirmed. It never reads your personal `~/.ssh` or
  `~/.android` keys.
- It generates one Ed25519 key per SSH device and one RSA-2048 key per Android
  device, and stores them in the OS keyring. It never falls back to plaintext
  credential storage.
- It writes a ledger outside the repository. The ledger holds no private key.
- It sends one multicast mDNS query only if you switch discovery on.
- Legacy Android `adb-tcp` is unencrypted on the local network; HomeTower labels
  it as plaintext and warns you before you adopt such a device.

## Security boundary

- HomeTower runs as your own user. It needs no root, no system service and no
  privileged port.
- The console refuses to bind anything but a loopback address, refuses cross
  origin requests, requires a local session token on mutating requests and
  sends no CORS header.
- The audit trail records pseudonymous codes, the action, the decision, the
  duration and the result code. It has no field for a raw command, raw output,
  credential, personal path or network address.
- When no secure system keyring is available, HomeTower refuses every real
  takeover action. It never falls back to plaintext credential storage.
- A ledger written by a newer build is refused instead of being downgraded,
  and every upgrade writes a 0600 backup before it migrates. On Windows the
  ledger directory and files carry an owner-only NTFS ACL.

The trust boundary is the machine: any local process running as your user can
reach the loopback console. See
[docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md).

## Compatibility summary

- Verified on Linux x86_64: the controller with `secret-tool` Secret Service,
  a local mDNS scan, real OpenSSH with `systemd` and `df` inspection, the
  demo and local modes, the whole acceptance suite, the schema migration, the
  six-platform release archives, the bill of materials and the checksums. The
  Aurora Bento console was rendered in headless Firefox; no Chromium based
  browser was used and no Chromium support is claimed.
- Verified by cross-compilation, cross-OS `go vet` and isolated loopback
  protocol/mock suites: the macOS controller and managed side, the Windows
  controller and managed side, and Android Wireless ADB (`adb-tls` and
  `adb-tcp`).
- Still pending on real hardware: macOS (Keychain, launchd, BSD `df`), Windows
  (Credential Manager, NTFS ACL, Windows OpenSSH Server, PowerShell) and
  Android phones, TVs and projectors (`adbd`, wireless debugging pairing,
  `adb-tcp` endpoints). Linux arm64 is cross-compiled into a release archive
  but was not run on arm64 hardware.
- See [docs/compatibility.md](docs/compatibility.md) for the full matrix.

## Risks

- This is a preview. Do not point it at infrastructure you cannot recover.
- A device key that is still installed remotely after an offline revocation is
  your responsibility to remove; the console shows the exact command.
- The web console has no authentication. Keep it on loopback and do not expose
  it through a tunnel or a reverse proxy.
- The ledger is not encrypted at rest.
- Legacy Android `adb-tcp` sends the ADB channel in plaintext over the LAN.
  Use `adb-tls` whenever the device supports it.

## Feedback and vulnerability reports

- Bugs, questions and ideas: the issue templates in `.github/ISSUE_TEMPLATE`.
- Security reports: follow [SECURITY.md](SECURITY.md). Please do not open a
  public issue for a vulnerability.
- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).

## Cleanup and uninstall

    make clean       # remove bin/, dist/, web/dist and the embedded build output
    make distclean   # also remove web/node_modules

The local mode also keeps a ledger directory and keyring entries outside the
repository. The full checklist, including the keyring and the managed
machines, is in
[docs/troubleshooting-and-uninstall.md](docs/troubleshooting-and-uninstall.md).

## Repository layout

    cmd/hometowerd         local console entry point
    cmd/hometower-mcp      MCP stdio adapter entry point
    internal/domain      devices, grants, approvals, audit events
    internal/demo        in-memory demo engine and synthetic fixture
    internal/audit       redacted audit recorder
    internal/keyring     keyring probe, Store interface and OS backends
    internal/sshkey      per device Ed25519 keys and authorized_keys lines
    internal/adbclient   pure-Go Wireless ADB transport and AOSP key encoding
    internal/store       SQLite ledger, migrations and backups
    internal/sshclient   pinned SSH transport
    internal/discovery   optional discovery providers
    internal/onboarding  takeover state machine
    internal/control     the M2 inspection gate
    internal/agentclient loopback client of the adapter
    internal/executor    the fixed read-only commands per platform
    internal/testssh     isolated loopback SSH server for tests
    internal/testadb     isolated loopback ADB mock server for tests
    internal/server      loopback HTTP server and JSON API
    internal/mcp         JSON-RPC 2.0 MCP handling
    internal/webui       embedded frontend assets
    internal/buildinfo   version, commit, build date and stage
    tools/gen-sbom       CycloneDX 1.5 bill of materials generator
    tools/make-zip       deterministic zip writer for Windows archives
    web/                 React + TypeScript + Vite Aurora Bento console
    tests/               acceptance tests and check scripts
    examples/demo-client first experience walkthrough
    docs/                documentation

## Documentation

- [docs/quickstart.md](docs/quickstart.md)
- [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md)
- [docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md)
- [docs/compatibility.md](docs/compatibility.md)
- [docs/mcp-contract.md](docs/mcp-contract.md)
- [docs/troubleshooting-and-uninstall.md](docs/troubleshooting-and-uninstall.md)
- [CHANGELOG.md](CHANGELOG.md)
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [SECURITY.md](SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
