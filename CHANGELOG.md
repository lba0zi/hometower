# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-29

### Added

- Android wireless pairing with a per-device identity and a separate pinned verification step.
- Owner-reviewed desktop SFTP changes and selected Windows and macOS service operations.
- Structured MCP tool results for supported clients, optional access request purposes and clearer recovery guidance.
- SSH registration preview, one-time key import, key rotation, discovery filters and ignored candidates.
- Asset and alert controls, resource comparison, inspection tasks and filtered audit export.
- Scoped file operations, encrypted SFTP snapshots and offline controller backup and recovery.
- Nineteen additional local MCP tools including separately authorized diagnostics, directory listing and asynchronous inspection receipts. See the [release notes](docs/releases/v0.3.0.md).
- Reviewed service, process and file proposals, counted reads, optional owner codes and audit retention.
- Scheduled checks, encrypted snapshots, per-device batch review, pinned SSH gateways and managed offline updates.

### Changed

- Source builds require Go 1.27 or later. The ledger remains at schema 15. Back up the data directory before upgrading the controller and MCP adapter together.
- One-time owner codes now use an exclusive claim across processes. Stop older processes before upgrading and generate fresh codes in a new directory after a rollback.

## [0.2.0] - 2026-12-28

### Added

- The device map combines filtering, grouping and connection diagnostics. Resource history lasts 30 days. Optional local alerts record up to 64 transitions per binding.
- Linux SSH owner tools include service management, logs, processes, a terminal, SFTP with scoped directories and recovery, confirmed power actions and sequential batches of up to five devices.
- Clients can request a missing permission and check its status. Owners can review individual requests, add read permissions in batches, inspect usage and configure registered commands. Local mode has 16 tools.
- Per-device SSH inspection schedules default to on demand. Linux power readings can slow or pause automatic checks. Failed checks back off.
- Consecutive inspections can reuse a pinned SSH connection. Agents can request a fresh reading and see when each SSH result was sampled.

- A separately granted [system health probe](docs/mcp-contract.md#system-health) for live, read-only Linux and OpenWrt SSH measurements.
- Discovery corrections, resumable SSH onboarding, client and device pause, connection checks and permission previews.
- Separate per-device grants for registered Linux SSH text reads, downloads and change proposals. The owner can also preview an upload or edit without an agent.
- One local confirmation per change or restore, conflict detection, verified read-back and explicit unknown outcomes. See [release notes](docs/releases/v0.2.0.md).

### Changed

- Schema 15 migrates v0.1.2 with a backup and leaves existing grants unchanged. An SSH service alone no longer implies a server. Demo mode keeps four tools.

## Earlier preview changes

### Added

- **Agent-assisted zero-trust onboarding co-pilot.** Local mode now registers
  three opt-in MCP tools alongside the four original read-only tools:
  `discovered_devices` (redacted LAN leads), `onboarding_guide` (device-specific
  setup guidance for Synology DSM, QNAP QTS, Linux OpenSSH, macOS Remote Login,
  Windows OpenSSH and Android Wireless Debugging / ADB TLS) and
  `request_onboarding` (pending proposal only). The JSON-RPC method allowlist
  stays unchanged and demo mode still exposes exactly four tools.
- **Per-client opt-in permissions.** Each MCP client has
  `allowDiscoveryRead` and `allowOnboardingRequest` flags, both off by default
  (including for existing clients after migration). Operators can set them on
  creation or through the local console capabilities endpoints. Missing scope
  returns an audit-logged `denied_scope`.
- **Pending onboarding proposals (schema v7).** New `onboarding_proposals`
  table with a 15-minute TTL, local-console-only approve/reject endpoints,
  `pending_verify` device registration on approval, and redacted audit events
  for create, approve, reject, expire and cancel. Privileged usernames (`root`,
  `administrator`, `admin`, `system`) are refused. Emergency stop, client
  revocation and disabling `allowOnboardingRequest` immediately cancel pending
  proposals.
- **Local-only one-time password key installer.** Optional secondary tab in the
  takeover wizard (SSH devices after host key confirmation only) and
  `POST /api/local/devices/{id}/install-key`: pinned host key connection,
  password auth with keyboard-interactive fallback, idempotent restricted key
  install, immediate key-based verification, password zeroed in memory and
  never stored, logged or audited. Never exposed on MCP.
- Console UI for pending agent proposals, per-client co-pilot toggles with
  default-off labels, and the one-time password install tab; new keys added to
  all ten locales.

### Fixed

- **Strict MCP privacy projections.** All seven local MCP tools now pass
  through typed agent-safe projections: fallback device names and adopted
  aliases never copy raw addresses, aliases carrying addresses/MACs/paths/
  fingerprints/`user@host` fall back to the device code, `discovered_devices`
  filters only over already-projected fields, `disk_usage` reduces filesystems
  to closed classes (`local-disk`, `network-share`, `virtual-fs`,
  `block-device`) and redacts personal mount paths while preserving standard
  roots, and `service_health` omits free-form descriptions and returns only
  closed status fields. Free-text redaction now covers compressed/full IPv6,
  hyphenated MACs, POSIX and Windows/UNC paths, SSH fingerprints, credentials
  and `user@host` patterns.
- **Opaque expiring discovery refs.** `lead_ref` is now a cryptographically
  random, per-client, 30-minute `ref-` token bound to the client instead of a
  deterministic hash of the device address; cross-client, expired, unknown or
  scope-withdrawn refs are refused uniformly as `not_found`, and request-only
  clients receive only the minimal proposal receipt without discovery metadata.
- **Hardened local transports.** `agentclient` refuses all redirects, ignores
  proxy environment variables and verifies every resolved candidate IP is
  loopback before dialing; SSDP description fetches are bound to the responder
  IP, exclude the controller's own addresses, ignore proxy variables and use
  direct proxy-free transports with a bounded response cap and worker pools.
- **Audit hygiene.** Rejected argument keys, arbitrary tool names and client
  display names no longer reach HTTP/MCP error text or audit rows; unknown
  tools are recorded as `unknown_tool` and cancellation/expiry audit events use
  the generated client code. Grants always serialize `actions` as `[]` (never
  `null`), and saving a grant with no actions returns `invalid_input` / HTTP
  400.
- **Fresh approvals and replay safety.** After a prior approval is consumed,
  expired, denied or canceled, a normal `service_health` inspection opens a
  fresh pending approval with a new request id, while an explicit
  `approval_request_id` pointing at any terminal approval is still rejected;
  concurrent consumption of one approved id lets exactly one caller win.
- **Discovery robustness.** Cached observations keep their actual observation
  time and never renew expiry on a cache read; appliance OS inference no longer
  assigns Windows to printers, routers or generic network appliances from
  SMB/NetBIOS alone; mDNS display labels reject control characters and
  mojibake.
- NAS OS/kind inference now prefers known Linux-based NAS/embedded vendors
  (Synology, QNAP, TrueNAS, Asustor, TerraMaster, UGREEN NAS with SSH/server,
  Raspberry Pi) over Windows hints derived from SMB/NetBIOS, so `HomeNAS` is
  inferred as a Linux server with SSH port 22.

### Security

- Documented the loopback trust boundary explicitly: TCP loopback has no
  per-user OS authentication, so HomeTower v0.1.0 targets single-user trusted
  workstations and MCP method isolation is not multi-user OS account isolation.

## [0.1.2] - 2026-12-22

### Added

- **Exact release artifact verifier.** `make release-check` checks the exact
  eight-file release set, archive paths and modes, and all 12 binaries for
  format, OS, architecture, command, `CGO_ENABLED=0`, semantic version, stage,
  commit and VCS revision. It cross-checks the SBOM against the linked Go
  standard library and modules, requires matching `THIRD_PARTY_NOTICES.txt`
  across archives and runs a Linux amd64 demo smoke test.
- **Validated tagged publication.** Publication requires versioned notes in
  `docs/releases/<tag>.md`, builds the verified peeled commit in a detached
  worktree with workflow revision tools, rechecks the tag object and asset
  digests before uploading, and binds push and manual-dispatch attestations to
  the validated checksum subjects and source identity.
- **Shipped dependency graph and license policy enforcement.** SBOM and notice
  generation follow the six Go package graphs and Vite's emitted module and CSS
  import inventory, including generated browser helpers. `NOTICE` uses
  versioned `ecosystem package version | SPDX expression` rows and the
  license gate validates resolved licenses and `NOTICE` together.
- **Advisory, pre-push and coverage gates.** `make dependency-audit` runs
  pinned govulncheck in package mode with an explicit database across all six
  release targets and pnpm's bulk advisory audit. `make pre-push` runs race
  tests and six-platform vet, `make coverage` enforces the core package
  baseline, and `.githooks/pre-push` checks pushed commits in a temporary
  detached worktree.

### Changed

- **Toolchain and dependencies.** The minimum Go version is 1.26.0,
  `golang.org/x/crypto` is v0.59.0 and `golang.org/x/sys` is v0.50.0.
  Frontend dev tooling pins ESLint 10.17.0, typescript-eslint 8.76.0, jsdom
  29.1.1 and Vite 6.4.6. Development build defaults are `0.0.0-dev` and
  `v0.0.0-dev`.
- **Stricter CI, local checks and documentation.** `make test` now runs the
  frontend build, i18n, typecheck, lint and tests plus license, tracked and
  history privacy scans, Quickstart checks and script self-tests. CI uses Go
  1.27.5 with full history, validates release artifacts bound to the pushed
  commit, and adds coverage and pre-public gates. The privacy scan covers full
  Git metadata and commit messages with redacted diagnostics. Quickstart,
  READMEs, contributing guide and compatibility notes state the real toolchain
  requirements and corrected archive verification steps.

### Fixed

- **Release consistency.** Release archives, stage, binary semantic version and
  SBOM can no longer silently disagree or use stale artifacts for another
  version; historical preview notes and legacy notice handling apply only to
  the exact audited v0.1.0 and v0.1.1 commits.

## [0.1.1] - 2026-12-18

### Security

- **Stage-first `authorized_keys` compare-and-swap and parent checks.** The
  POSIX and Windows CAS helpers now refuse a symlinked or reparse-point `.ssh`
  parent directory, stage standard input into a mode-0600 temporary file and
  verify its exact length and SHA-256 digest before taking the account lock,
  and repeat the parent/directory and old-digest checks immediately before the
  final replacement, so an edit made while input is streaming is preserved and
  reported as `HOMETOWER_AK_CONFLICT`. `ConfirmHostKey` now shares the
  exclusive per-device mutation lease, so a binding cannot commit while an
  install, revoke or device mutation is in flight.
- **Whole-label neutralization and split MCP device schemas.** A discovery
  device name containing any Unix, relative, Windows drive or UNC path
  fragment is replaced as a whole with the neutral `LAN device` label before
  query filtering and output projection in `discovered_devices`,
  `onboarding_guide`, `request_onboarding` and the MCP adapter. Free-text
  sanitization now redacts nested path components and names containing spaces
  or apostrophes, and `devices_list` and `device_profile` use separate closed
  schemas so profile-only fields and local hostnames cannot leak into the list.
- **Durable fail-closed device revocation.** Revocation persists
  `adoption = revoked` first and cancels open approvals and proposals in a
  separate SQLite transaction. If approval cleanup fails, the device stays
  durably revoked with a clear cleanup-pending note and the error is returned;
  cancellation is retried on startup and on the next cleanup retry, and every
  subsequent agent call is immediately denied with zero remote inspections.
- **Strict keyboard-interactive password prompt allowlist.** The one-time
  password is sent only for exact normalized password or passphrase prompts on
  a closed allowlist, including the OpenSSH `<user>'s password` and
  `<user>@<host>'s password` forms. Substring prompts such as one-time
  password, new password, password or PIN, OTP and verification code are
  refused.

## [v0.1.0-preview] - 2026-12-18

### Public preview

- The first public preview. It is published for reading, running the demo and
  reporting problems; it is not a stable release, and the schema, the console
  and the MCP contract may still change.
- Scope of this preview: the M0–M3 milestones, the Aurora Bento console, the
  P1 macOS, P2 Windows and P3 Android platform work, and the P4 six-platform
  release matrix.

### Trial feedback update (2026-12-18)

- **Automatic LAN discovery**: local mode now enables discovery by default
  (`-discovery=false` starts paused) with an immediate background scan and a
  30-second refresh. The new multi-source provider combines expanded
  mDNS/DNS-SD services, the local ARP/neighbor table on Windows, Linux and
  macOS, reverse DNS, NetBIOS NBSTAT and a short SSH/ADB TCP connect check.
  Discovered devices show a friendly name, hostname, vendor from a built-in OUI
  table, OUI-only MAC prefix, device kind, OS hint, protocol hint, service tags
  and discovery sources; leads stay purely informational and merge by IP.
- **Schema version 6** persists the enriched lead fields and keeps older
  ledgers readable through an automatic 0600 backup migration.
- **Console and Chinese UX copy**: the discovery card is now a first-class
  device panel with one-click scan, auto-discovery toggle, per-device cards and
  add/ignore/unsupported actions. Simplified and Traditional Chinese copy was
  rewritten into natural desktop software language and the new keys were added
  to all ten locales.

### Highlights

- **M0 — foundation**: Apache-2.0 open source layout, loopback-only console,
  MCP stdio adapter with four fixed read-only tools, synthetic demo engine and
  redacted audit trail.
- **M1 — device onboarding**: SQLite ledger with migrations and backups,
  per-device keys in the OS keyring, host key probing and confirmation,
  read-only verification, revocation and remote cleanup pending.
- **M2 — agent inspection**: per client credentials storing only a SHA-256
  hash, per client and per device grants, preset whitelists, atomic one-time
  approvals, fail-closed audit and an emergency stop that cuts live calls.
- **M3 — release engineering**: build identity, the reproducible `make release`
  entry point, the CycloneDX 1.5 bill of materials, the dependency license
  gate, the privacy scan and `make pre-public-check`.
- **Aurora Bento Console**: the embedded React + TypeScript + Vite console
  rebuilt as an Aurora Bento command center, rendered in headless Firefox on
  Linux x86_64.
- **P1 — macOS**: platform keyring selection, macOS Keychain backend, schema
  version 5 with OS family and protocol, and macOS SSH onboarding and fixed
  `df` / `launchctl` inspection.
- **P2 — Windows**: Windows Credential Manager backend, owner-only NTFS ACL on
  the ledger, non-administrator Windows OpenSSH onboarding and fixed
  PowerShell `Win32_LogicalDisk` / `Win32_Service` inspection.
- **P3 — Android**: pure-Go Wireless ADB transport with isolated per-device
  RSA-2048 keys, `adb-tls` with a pinned certificate, legacy `adb-tcp` with an
  explicit plaintext LAN warning, fixed `df` / `dumpsys` inspection and mDNS
  Android leads.
- **P4 — release matrix**: `make release` now builds deterministic
  `CGO_ENABLED=0` archives for all six controller platforms (`linux/amd64`,
  `linux/arm64`, `darwin/arm64`, `darwin/amd64`, `windows/amd64`,
  `windows/arm64`), with a pure-Go deterministic zip writer, one CycloneDX 1.5
  SBOM and one `SHA256SUMS`, plus native `macos-latest` and `windows-latest`
  CI jobs.

### Verifying a release

Download the archive, the SBOM and `SHA256SUMS` into one directory, then:

    # Linux
    sha256sum --check SHA256SUMS

    # macOS
    shasum -a 256 --check SHA256SUMS

    # Windows PowerShell
    Get-Content SHA256SUMS | ForEach-Object {
      $hash, $file = $_ -split '\s+', 2
      $actual = (Get-FileHash -Algorithm SHA256 $file.Trim()).Hash.ToLower()
      if ($actual -ne $hash) { throw "$file checksum mismatch" }
    }

### Added in P4 - multi-platform release packaging and CI

- `make release VERSION=<tag>` now cross compiles `hometowerd` and `hometower-mcp`
  with `CGO_ENABLED=0` and `-trimpath` for `linux/amd64`, `linux/arm64`,
  `darwin/arm64`, `darwin/amd64`, `windows/amd64` and `windows/arm64`.
  Unix platforms ship deterministic `.tar.gz` archives; Windows platforms ship
  deterministic `.zip` archives with `hometowerd.exe`, `hometower-mcp.exe`,
  `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.txt`, `README.md`,
  `README.zh-CN.md` and `docs/assets/`.
- `tools/make-zip`: a zero-dependency pure-Go `archive/zip` writer with sorted
  entries, a fixed `SOURCE_DATE_EPOCH` UTC modification time and deterministic
  permissions (`0755` for `.exe`, `0644` for documentation), so the release
  never depends on an external `zip` binary.
- `dist/SHA256SUMS` covers all six archives and the SBOM in deterministic
  sorted order and is verified with `sha256sum --check` before the target
  returns.
- `tests/acceptance/m3_lifecycle_test.go` asserts that all six archives exist,
  match `SHA256SUMS`, and that `windows-amd64.zip` and `darwin-arm64.tar.gz`
  contain the expected binaries and documentation with deterministic modes.
- `.github/workflows/ci.yml` runs `go test -race -count=1 ./...`, cross-OS
  `go vet` for `windows/amd64`, `windows/arm64` and `darwin/arm64`,
  `make build`, `make release` and `make pre-public-check` on `ubuntu-latest`,
  and adds a `cross-os` matrix job running native `go vet ./...`,
  `go test ./...` and `CGO_ENABLED=0 go build ./cmd/hometowerd ./cmd/hometower-mcp`
  on `macos-latest` and `windows-latest`.
- `.github/workflows/release.yml` attests and publishes all six archives, the
  SBOM and `SHA256SUMS`.
- `README.md`, `README.zh-CN.md`, `docs/releases/v0.1.0.md` and
  `docs/compatibility.md` now describe the multi-platform controller, the
  supported managed devices and the release verification commands.

### Added in P3 - Android managed devices over Wireless ADB

- `internal/adbclient`: a pure-Go ADB protocol implementation framing `CNXN`,
  `AUTH`, `OPEN`, `OKAY`, `WRTE`, `CLSE` and `STLS` with bounded payload
  checks, AOSP RSA public key encoding, RSA `AUTH_TOKEN` signing and TLS
  certificate pinning; no third-party module was added.
- `adb-tls` for Android 11+ pins the server certificate fingerprint and
  presents a per-device TLS 1.3 client certificate; `adb-tcp` for legacy
  Android TV and projectors is labeled `adb-tcp-plaintext` / `PLAINTEXT-LAN-ONLY`
  and carries an explicit unencrypted LAN warning in the takeover guide.
- Every Android device gets its own RSA-2048 key in the OS keyring; the ledger
  never holds private key material and `~/.android/adbkey` is never read.
- Fixed Android inspection (`df -k` and `dumpsys activity services <name>`),
  POSIX mount whitelist, approval gate, emergency stop over ADB and mDNS
  `_adb-tls-connect._tcp.local.` / `_adb-tls-pairing._tcp.local.` leads.
- Acceptance tests cover both `adb-tls` and `adb-tcp` lifecycles against
  isolated loopback ADB mock servers (`internal/testadb`).

### Added in P2 - Windows controller host and managed device

- `internal/keyring/wincred*.go`: a Windows Credential Manager backend behind
  a testable seam, calling `CredWriteW`, `CredReadW`, `CredDeleteW` and
  `CredFree` through `golang.org/x/sys/windows` with zero CGO.
- `internal/store/perms_windows.go`: an owner-only NTFS DACL granting access
  only to the current user and SYSTEM, applied to the ledger directory and
  files.
- Windows non-administrator OpenSSH onboarding with the
  `administrators_authorized_keys` warning, UTF-8 without BOM installation and
  atomic key removal.
- Windows read-only inspection through fixed PowerShell
  `Win32_LogicalDisk` and `Win32_Service` commands, drive-letter mount
  whitelist and Windows platform probe.
- The console offers Windows in the manual add selector and renders the
  `Windows · SSH` pill in both languages.

### Added in P1 - cross-platform foundation and macOS

- Platform keyring selection through build tags (`internal/keyring/default_*.go`)
  and a macOS Keychain backend driving `/usr/bin/security -i` over standard
  input so secrets never appear in argv.
- Schema version 5 persists the OS family and device protocol; pre-existing
  devices default to `linux` over `ssh` and the migration leaves a 0600 backup.
- OS family auto detection from `uname -srm`, cross-platform data directory
  resolution, and a macOS takeover guide with Remote Login guidance.
- Platform-aware executor: fixed `env LC_ALL=C df -k -P` and
  `env LC_ALL=C launchctl print system/<label>` commands behind the same strict
  service whitelist, with the approval loop, redaction and emergency stop.
- Cross-compilation of both binaries for `darwin/arm64`, `darwin/amd64` and
  `windows/amd64`.

### Added in the Aurora Bento Console

- The embedded console was rebuilt as the Aurora Bento command center: a
  strict zero-inline-style and zero-external-URL React + TypeScript + Vite
  frontend with the demo console, local takeover view, MCP client management,
  grants, preset whitelists, approval queue, emergency stop and audit state.
- The console was rendered end to end in headless Firefox on Linux x86_64. No
  Chromium based browser was used and no Chromium support is claimed.

### Added in M3 - release engineering

- `internal/buildinfo`: `Version`, `Commit`, `BuildDate` and `Stage` are
  injected with `-ldflags -X`. `hometowerd --version` and
  `hometower-mcp --version` print the version, the stage, the commit and the
  build date.
- `make release VERSION=<tag>`: the single release entry point. It builds the
  binaries with `CGO_ENABLED=0` and `-trimpath`, embeds the current frontend
  build, and writes into `dist/` the reproducible archives, a CycloneDX 1.5
  bill of materials and a `SHA256SUMS` file that is verified with
  `sha256sum --check` before the target returns.
- `tools/gen-sbom`: a dependency free Go program that builds the bill of
  materials from `go list -m -json all`, `web/pnpm-lock.yaml` and the
  installed frontend packages. It separates the components a release ships
  from build time only tooling and from entries whose license could not be
  read on the build machine, and it fails when a shipped component carries an
  unknown or incompatible license.
- `tests/scripts/check-licenses.sh`: the license gate plus a cross-check that
  `NOTICE` names every direct Go module and every shipped frontend package,
  and that every license `NOTICE` states is the license that was actually
  read. It runs in `make test` and in CI.
- `tests/scripts/pre-public-check.sh` and `make pre-public-check`: a read only
  review of the governance files, the pinned workflow actions, the privacy,
  documentation and license checks, the whole commit history and the state of
  the working tree.
- `tests/acceptance/m3_lifecycle_test.go`: a fresh install, an upgrade from a
  version 1 ledger with an automatic 0600 backup, a takeover, three
  revocations, a backup and restore that must not revive anything, a refusal
  to open a newer ledger, and the release archive reproducing the demo from a
  clean temporary directory.
- `.github/workflows/release.yml` builds through `make release`, verifies the
  tag on the remote and on `main`, runs `make test` against the artifacts it
  just built, attests the build provenance and publishes every `v0.1.*` tag as
  a pre-release.

### Added in M2 · agent inspection

- `internal/policy`: high entropy client tokens, their SHA-256 hashes and the
  strict validators for mount points, service identifiers and display names.
- `internal/store` schema version 4: `clients`, `grants`, `device_policies`,
  `policy_state` and an audit probe table, with the same versioned migration
  and automatic backup as before. Only a token hash is ever stored, and a
  value that is not a SHA-256 hex digest is refused.
- `internal/store`: an atomic single use approval consumption, a filtered
  cancellation of every open approval, a monotonic policy counter and an audit
  health check that performs a real write.
- `internal/executor`: the fixed read-only inspection commands (`df -B1 -P` and
  one fixed `systemctl show`), bounded output, strict parsing and sanitizing of
  every remote string.
- `internal/sshclient`: `RunLimited`, which bounds the bytes one command may
  return.
- `internal/control`: the M2 gate. It enforces the emergency stop, a writable
  audit, the credential, the grant, the managed state, the preset whitelist and
  the one-time approval, in that order, and it cuts every running controlled
  connection when the stop is engaged.
- `internal/agentclient` and `hometower-mcp --mode local`: the adapter forwards
  the four fixed tools to the loopback console over a client credential, refuses
  any non loopback address and takes the token from a file or the environment
  only.
- The console agent channel `POST /api/agent/call`, strictly separated from
  `/api/local`: a client credential can never call a management endpoint, and
  the management session token is never accepted on the agent channel.
- New local console endpoints and panels for MCP clients, per device grants,
  preset whitelists, the local approval queue, the emergency stop and the audit
  state.
- `examples/standalone-mcp-client`: a dependency free standard MCP stdio client
  in Python, driven end to end by an acceptance test.
- `internal/testssh`: thread safe execution counters, per command delays and
  injectable output for the fixed inspection commands.
- Acceptance tests covering client isolation, every denial path, the restart
  recovery, the host key change, the locked keyring, the unwritable audit, the
  emergency stop cut, the sensitive output injection and the standalone client.

### Added in M1 · device onboarding

- `hometowerd --mode local`: a real takeover console that is strictly separated
  from the demo mode. A demo instance registers no local route and `internal/demo`
  imports no takeover package.
- `internal/store`: a SQLite ledger outside the repository, with versioned
  schema migrations, a timestamped backup before every upgrade and a restore
  path. The ledger stores a credential reference and the public key only.
- `internal/keyring`: a `Store` interface with a Secret Service backend driven
  by `secret-tool` (the secret travels on standard input, never on the command
  line), an in-process test backend that can simulate a locked or unavailable
  keyring, and an explicit unavailable backend. There is still no plaintext
  fallback.
- `internal/sshkey`: one Ed25519 key pair per device, generated at runtime,
  with a restricted and uniquely marked `authorized_keys` line and a precise
  line removal that never touches another key.
- `internal/sshclient`: a probe that returns the presented host key without
  authenticating, a pinned dial that aborts on a mismatch and returns the
  structured difference, and a read-only probe command.
- `internal/discovery`: an injectable provider interface, a synthetic provider
  for tests, and an optional mDNS provider that is off by default and refuses
  to scan until it is switched on.
- `internal/onboarding`: the takeover state machine, including manual
  registration, probe, explicit confirmation, verification, reconnect,
  revocation, remote cleanup review and an audited manual removal confirmation.
- `internal/testssh`: an isolated loopback SSH server for the tests.
- A local console view in `web/` for registration, discovery leads, the
  takeover guide, the fingerprint change warning, the keyring warning and the
  remote cleanup pending state.
- Acceptance tests against an isolated SSH instance covering the nine M1
  scenarios.

### Added in M0

- Open source foundation: Apache-2.0 license, NOTICE, bilingual README,
  contributing guide, code of conduct, security policy and changelog.
- Unified entry points in the Makefile: `make build`, `make test`,
  `make demo` and `make clean`, used identically by CI.
- `hometowerd`: a loopback only local console that refuses to bind a
  non loopback address, refuses cross origin requests, requires a local session
  token on mutating calls and serves an embedded React console.
- `hometower-mcp`: an MCP stdio adapter speaking JSON-RPC 2.0 and
  exposing exactly four fixed read-only tools: `devices_list`,
  `device_profile`, `disk_usage` and `service_health`.
- Demo engine with three synthetic devices, two isolated demo client
  identities, per action grants, one-time approvals bound to request ID,
  client, device, action, normalized arguments and policy version, emergency
  stop and a redacted audit trail.
- Redacted audit recorder that cannot store a raw command, raw output,
  credential, personal path or network address.
- Static Linux keyring probe that reports demo-only status instead of falling
  back to plaintext credential storage.
- Acceptance tests, a static privacy and credential scan, a Markdown relative
  link check and a demo client that walks through the first experience without
  any external AI account.
- Documentation: quickstart, architecture and threat model, compatibility
  matrix, MCP contract, troubleshooting and uninstall.

### Changed

- `NOTICE` now lists the licenses that were read from the packages themselves,
  including the frontend runtime packages and the build time only tooling.
- The CI workflow also runs `make release` and `make pre-public-check`, so a
  packaging or governance regression is found on a pull request and not on a
  tag.

### Security

- The MCP adapter exposes no management method. It implements only
  `initialize`, `notifications/initialized`, `ping`, `tools/list` and
  `tools/call`; every other method, including the former `demo/*` methods, is
  refused with method not found. Approval, denial, revocation, the emergency
  stop and the audit trail are console-only operations.
- Revoking a grant, or engaging the emergency stop, voids every pending and
  every not yet consumed approved request, and an approval created under
  another policy version can no longer authorize a call.
- The console `Origin` check requires the exact scheme, host and port of the
  request, so a page on another loopback port can no longer reach the API. An
  address without a port is refused.
- Tool arguments reject unknown keys, matching the declared schemas.
- A host key is never trusted silently: the binding is created only by an
  explicit confirmation of the fingerprint the last probe observed, and a
  presented key that differs aborts the connection without overwriting the
  binding.
- Changing the address or the port drops the binding and returns the device to
  `pending_verify`.
- Revocation marks the device revoked and voids every pending or unused
  approval before any network work; a revoked device refuses every connection,
  including after it comes back online.
- Remote cleanup removes only the line whose key material is the device key.
- No private key is ever written to the ledger, the API, the wizard or a log.

### Fixed

- `internal/audit`: a network address glued to a preceding digit, as in a
  truncated remote label, is redacted too. The address pattern no longer
  requires a word boundary.
- `hometowerd --help` and `hometower-mcp --help` print usage and exit
  successfully.
- The privacy scan skips generic CI account names, and its self test now
  plants real-shaped synthetic tokens and asserts that all four rule classes
  fire.
- The CI and release workflows declare Node through a pinned
  `actions/setup-node`, and the release workflow refuses to publish anything
  that is not an existing `v*` tag.

### Notes

- This preview was verified on Linux x86_64: the controller with `secret-tool`
  Secret Service, a local mDNS scan, real OpenSSH with `systemd` and `df`
  inspection, the acceptance suite, the schema migration, and headless Firefox
  rendering of the Aurora Bento console.
- The macOS controller and managed side, the Windows controller and managed
  side, and Android Wireless ADB (`adb-tls`/`adb-tcp`) were verified via
  cross-compilation, cross-OS `go vet` and isolated loopback protocol/mock
  suites. Real macOS, Windows and Android hardware verification is still
  pending; see `docs/compatibility.md`.
- The four read-only tools run against real managed devices through the
  approval gate; no tool mutates a device, and multi-user accounts and an
  encrypted ledger are planned for a later milestone.
