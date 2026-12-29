# Compatibility

This page states what has actually been tested. Anything not listed as
verified is not verified.

## v0.3.0

The controller passed CI on Linux, Windows and macOS. We built and checked amd64 and arm64 archives for all three platforms. We tested installation, upgrade and rollback on Linux amd64.

- **Managed devices.** We tested read-only system, disk and service checks on a Linux ARM64 device. Android pairing and Windows and macOS file and service operations were tested against isolated endpoints. Native managed devices for those three platforms remain unverified.
- **MCP clients.** Orca, Codex CLI, Claude Code and VS Code passed isolated read, denial and revocation checks. Claude Code used local scripted model responses. Cursor CLI and desktop listed the tools. Authenticated Cursor calls remain unverified.

See the [release notes](releases/v0.3.0.md) and [desktop and Android limits](platform-reads.md).

## v0.2.0

Linux amd64 hosted the isolated SSH and ADB tests. macOS and Windows managed devices use their existing inspection paths. Android uses the TLS and legacy TCP fixtures. Only Linux SSH can register files. The optional [change pilot](quickstart.md#file-change-pilot) requires a restricted account, Python 3 and cooperative locking. See [migration and release notes](releases/v0.2.0.md). Earlier milestone entries below describe the capabilities at that time.

## Verified in P1 (cross-platform foundation and macOS support)

Everything in this section was verified on Linux. The macOS controller and
the macOS managed side are **cross-compiled and exercised through isolated
tests on Linux**; no macOS hardware, no real Keychain and no real launchd
were ever used.

| Area | Status | Notes |
| --- | --- | --- |
| Platform keyring selection | Verified | `internal/keyring/default_linux.go`, `default_darwin.go` and `default_other.go` select the backend per build tag, and `NewDefaultStore` is the single entry point wired into `cmd/hometowerd/main.go` |
| macOS Keychain backend | Verified by unit test only | `internal/keyring/keychain.go` drives `/usr/bin/security -i` over standard input; `keychain_test.go` proves the secret never appears in argv, that a multi line PEM round trips byte for byte, and that a locked keychain, a missing item and a missing client are classified |
| Cross-platform data directory | Verified | `resolveDataDirFor` is unit tested for `linux`, `darwin` and `windows`, including the explicit flag, the platform environment variable and the failure without any directory |
| Ledger permissions per platform | Verified | `perms_unix.go` keeps 0600/0700; `perms_windows.go` was a no-op in P1 and carries the real owner-only NTFS ACL since P2 |
| Schema version 7 | Verified | `internal/store/migrate_v5_test.go` upgrades a real older ledger through schema 7, keeps the old data, defaults every pre-existing device to `linux` over `ssh`, adds the enriched lead columns and the opt-in client/proposal tables and leaves a 0600 backup |
| OS family and protocol on the ledger and the API | Verified | `tests/acceptance/p1_macos_test.go`: `POST /api/local/devices` accepts `""`/`linux`/`macos` and `""`/`ssh`, and refuses `android`, an unknown family and every non-SSH protocol with 400. P1 also refused `windows`, which P2 now accepts over `ssh` |
| OS family auto detection | Verified | `Verify` and `Reconnect` read `uname -srm` and record `Darwin` as `macos` and `Linux` as `linux`; an unrecognized answer leaves the recorded family alone |
| macOS takeover guide | Verified | The wizard carries the Remote Login step when the family is `macos` |
| Platform aware executor | Verified | A macOS device runs `env LC_ALL=C df -k -P` (1024 byte blocks converted to bytes, localized header and `-` capacity accepted) and `env LC_ALL=C launchctl print system/<label>` behind the same strict service whitelist; the Linux commands never ran against it |
| macOS approval loop | Verified | Pending, approved, executed once, audited with the request id, an explicit consumed request id rejected, and a fresh inspection opens a new approval after a terminal prior one; nothing runs on any denial |
| macOS output redaction | Verified | Injected key material, a long token, a personal path and an address never appear in the answer or in the audit trail |
| Cross compilation | Verified | `CGO_ENABLED=0` builds of `./cmd/hometowerd` and `./cmd/hometower-mcp` for `darwin/arm64`, `darwin/amd64` and `windows/amd64`, plus cross-OS `go vet` and isolated tests on Linux |
| Real macOS hardware | Not verified | No macOS machine was ever used: no real Keychain, no real launchd job, no real BSD df and no real macOS SSH server |

## Verified in P2 (Windows controller host and Windows managed device)

Everything in this section was verified on Linux. The Windows controller and
the Windows managed side are **cross-compiled and verified via isolated tests
on Linux; real Windows hardware is pending**.

| Area | Status | Notes |
| --- | --- | --- |
| Windows keyring backend | Verified by unit test | `internal/keyring/wincred.go` holds the backend behind a `winCredAPI` seam, so `wincred_test.go` runs on Linux: a real OpenSSH Ed25519 PEM round trips byte for byte under the `hometower/<ref>` target name; an empty secret, a secret larger than `WinCredMaxBlobSize` (2560 bytes, `CRED_MAX_CREDENTIAL_BLOB_SIZE`) and an invalid reference are refused before anything reaches the store; a missing secret is `ErrSecretNotFound`; `Delete` is idempotent; and `ERROR_NOT_FOUND`, `ERROR_ACCESS_DENIED` and `ERROR_NO_SUCH_LOGON_SESSION` map to not found, locked and unavailable |
| Win32 credential calls | Cross-compiled only | `internal/keyring/wincred_windows.go` calls `CredWriteW`, `CredReadW`, `CredDeleteW` and `CredFree` through `golang.org/x/sys/windows` with zero CGO, uses `CRED_TYPE_GENERIC` and `CRED_PERSIST_LOCAL_MACHINE`, always frees the buffer `CredReadW` returned, and proves at compile time that the numeric error codes are the Win32 constants. It was never run on Windows |
| Windows backend selection | Cross-compiled only | `internal/keyring/default_windows.go` probes `advapi32.dll` for the three entry points and wires `NewDefaultStore` to `NewWinCred`; `default_other.go` is now `!linux && !darwin && !windows` |
| Owner-only NTFS ACL | Cross-compiled only | `internal/store/perms_windows.go` resolves the SID of the current process user and the SYSTEM SID, builds an explicit DACL that grants `GENERIC_ALL` to those two trustees only (with both inheritance flags for a directory) and applies it with `DACL_SECURITY_INFORMATION` and `PROTECTED_DACL_SECURITY_INFORMATION`, so inherited entries are removed. A data directory HomeTower created itself is hardened the same way. It was never run on Windows |
| Windows registration | Verified | `POST /api/local/devices` accepts `windows` over `ssh`, and refuses `windows` over ADB, `android` over `ssh` and an unknown family with 400. P3 now accepts `android` over `adb-tls`/`adb-tcp` |
| Windows platform probe | Verified | A Windows device is verified with one fixed read-only PowerShell command that prints `Windows <Version> <Arch>` with UTF-8 output; `uname -srm` never ran against it |
| Windows takeover guide | Verified | The wizard warns about the `administrators_authorized_keys` redirection of Windows OpenSSH and recommends a dedicated non-administrator local account; the install command appends the key as UTF-8 without a BOM and restricts the ACL with `icacls`; the removal command replaces the account file atomically |
| Windows mount whitelist | Verified | Only a drive letter is accepted and it is normalized, so `c:\` and `C:` are one entry; a subdirectory, a UNC path, `..`, a space, a quote, a semicolon and a control character are refused, and a Linux device still refuses a drive letter |
| Windows read-only inspection | Verified | `disk_usage` runs one fixed PowerShell `Win32_LogicalDisk` command and reports exact bytes (`UsedBytes = Size - FreeSpace`); `service_health` validates the identifier with the strict whitelist first and then runs one fixed `Win32_Service` command. Neither the Linux nor the macOS command ever ran against a Windows device |
| Windows approval loop | Verified | Pending, approved, executed once, an explicit consumed request id rejected, and a fresh inspection opens a new approval after a terminal prior one; nothing runs on any denial |
| Windows online revocation | Verified | The device key is removed with the Windows atomic replace (temporary file plus `Move-Item -Force`), the account file is read back and the removal is recorded as `remote_verified`; an unrelated key survives |
| Frontend | Verified | The manual add selector offers Windows, device cards and the wizard render the `Windows · SSH` pill, and the whitelist field states the `/` or `C:` rule in both languages; the TypeScript typecheck and the Vite build pass |
| Cross compilation | Verified | `CGO_ENABLED=0` builds of `./cmd/hometowerd` and `./cmd/hometower-mcp` for `windows/amd64` and `windows/arm64`, plus cross-OS `go vet` and isolated loopback tests on Linux |
| Real Windows hardware | Not verified | No Windows machine was ever used: no real Credential Manager, no real NTFS ACL, no real Windows OpenSSH Server and no real PowerShell; the Windows `arp -a` parser and NetBIOS wire format are unit tested on Linux only |

## Verified in P4 (multi-platform release matrix and native CI)

Everything in this section was verified on Linux x86_64. The macOS and
Windows CI jobs run natively on `macos-latest` and `windows-latest` runners,
but they have not been executed from this workstation; the cross-compiled
archives and the loopback protocol/mock suites are verified locally.

| Area | Status | Notes |
| --- | --- | --- |
| Six-platform release archives | Verified | `make release VERSION=v0.1.0` produces deterministic `CGO_ENABLED=0` archives for `linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`, `windows/amd64` and `windows/arm64` |
| Deterministic Windows zip | Verified | `tools/make-zip` writes sorted entries with a fixed `SOURCE_DATE_EPOCH` UTC time and deterministic modes (`0755` for `.exe`, `0644` for documentation) without an external `zip` binary |
| Checksums and SBOM | Verified | `dist/SHA256SUMS` covers all six archives and the CycloneDX 1.5 SBOM in deterministic sorted order; `sha256sum --check SHA256SUMS` passes |
| Archive contents | Verified | `tests/acceptance/m3_lifecycle_test.go` asserts every archive exists and checks that `windows-amd64.zip` and `darwin-arm64.tar.gz` contain the expected binaries and documentation with the expected modes; release archives include `THIRD_PARTY_NOTICES.txt` |
| Cross-OS `go vet` | Verified | `CGO_ENABLED=0 GOOS=windows GOARCH=amd64`, `windows/arm64` and `darwin/arm64` `go vet ./...` all pass |
| CI matrix | Configured | `.github/workflows/ci.yml` runs `go test -race`, cross-OS `go vet`, `make build`, `make release` and `make pre-public-check` on `ubuntu-latest`, and adds a `cross-os` matrix on `macos-latest` and `windows-latest` |
| Release workflow | Configured | `.github/workflows/release.yml` attests and publishes all six archives, the SBOM and `SHA256SUMS`; the workflow itself was not run here |
| Native macOS and Windows CI execution | Pending | The `cross-os` jobs are defined for GitHub Actions; they have not yet run on real macOS or Windows runners |

## Verified in P3 (Android managed devices over Wireless ADB)

Everything in this section was verified on Linux against isolated loopback
ADB mock servers (`internal/testadb`). **Real Android phone, TV and projector
hardware is pending**: no real Android device, no real `adbd`, no real
Android 11+ wireless debugging pairing dialogue and no real Android TV /
projector network ADB endpoint were ever used.

| Area | Status | Notes |
| --- | --- | --- |
| Pure-Go ADB protocol | Verified by unit and acceptance test | `internal/adbclient` frames `CNXN`, `AUTH`, `OPEN`, `OKAY`, `WRTE`, `CLSE` and `STLS` with bounded payload checks |
| [Android wireless pairing](android-pairing.md) | Verified against loopback mock | The local owner can pair the keyring identity using a temporary port and code through `go-adb/adbpair`. Verification uses the same identity on the separate debugging port. |
| Isolated Android identity | Verified | Every Android device gets its own RSA-2048 key; the private half is PKCS#8 PEM stored only in the OS keyring under `keyring.DeviceRef(deviceID)`, never in SQLite; the test reads the raw ledger and finds no private key. `~/.android/adbkey` is never read or written and the system `adb` daemon is never spawned |
| AOSP public key encoding | Verified by unit test | The 524-byte AOSP `RSAPublicKey` struct (modulus words, `n0inv`, little endian modulus and `rr`, exponent) round trips, `n0inv * n ≡ -1 (mod 2^32)` holds, and the line carries the `hometower:<deviceID>` comment |
| adb-tls (Android 11+) | Verified against loopback mock | `ProbeTLS` performs STLS and captures the SHA-256 fingerprint of the server certificate public key without authenticating. `DialTLS` pins that fingerprint, presents the per-device TLS 1.3 client certificate and completes `CNXN`. Key rotation aborts with a structured mismatch. Legacy certificate pins remain exact. |
| adb-tcp (legacy TV / projector) | Verified against loopback mock | The endpoint is explicitly observed and labeled `adb-tcp-plaintext` / `PLAINTEXT-LAN-ONLY`; `DialTCP` signs the `AUTH_TOKEN` with RSA PKCS#1 v1.5 SHA-1 as required by ADB and offers the AOSP public key on first pairing; an untrusted key is refused |
| Android registration | Verified | `POST /api/local/devices` accepts `android` over `adb-tls` or `adb-tcp` only and refuses `android + ssh`, `linux + adb-tls`, `windows + adb-tcp` and other invalid combinations with 400; `username` is optional and defaults to `adb`; `adb-tcp` defaults to port 5555 while `adb-tls` requires an explicit port |
| Android takeover lifecycle | Verified | Probe dispatches to `ProbeTLS` / `ProbeTCP`; confirmation generates the isolated key and returns an Android specific wizard (Android 11+ Wireless Debugging guidance or a prominent plaintext LAN warning for `adb-tcp`); verification runs the fixed `getprop ro.build.version.release && getprop ro.product.model` probe and records `Android <version> (<model>)` |
| Android revocation | Verified | The device is revoked immediately, approvals are voided, the local key is deleted from the keyring, and the device stays `remoteCleanupPending` with an honest note because Android has no protocol for a client to delete its own ADB authorization remotely; only `cleanup/confirm` clears it and records `operator_declared`, never `remote_verified` |
| Android fixed inspection | Verified | `AndroidDiskUsageCommand` is `df -k` and reuses the 1024-byte-block parser (Toybox `1K-blocks`, localized headers and `-` capacity convert to bytes); `service_health` validates the identifier and runs `dumpsys activity services <name>` with bounded parsing of active / inactive / unknown states |
| Android policy gate | Verified | POSIX mount whitelist (`/`, `/data`, `/storage/emulated`, `/sdcard`), one-time approval, replay denial, fail-closed audit, argument/preset checks and output/audit redaction hold identically to SSH devices |
| Emergency stop over ADB | Verified | A delayed ADB call is cut live by `Conn.Close()`, answered and audited as `status_unknown` |
| mDNS Android leads | Verified over loopback UDP | An enabled default scan queries the management services `_ssh._tcp.local.`, `_adb-tls-connect._tcp.local.` and `_adb-tls-pairing._tcp.local.` plus common presence services; answers become leads with their service type and adopting an Android lead pre-selects `android` / `adb-tls` |
| Frontend | Verified | The manual add selector offers Android with an ADB TLS / ADB TCP protocol selector, hides the SSH username, shows the Android platform pill, and puts a warning tone plaintext LAN pill on `adb-tcp`; strict zero inline style and zero external URL are preserved |
| Cross compilation | Verified | `CGO_ENABLED=0` vet/build of `./cmd/hometowerd` and `./cmd/hometower-mcp` for `windows/amd64`, `windows/arm64`, `darwin/arm64` and `darwin/amd64`; `go test` and protocol/mock suites run on Linux |
| Real Android hardware | Not verified | No Android phone, Android TV, projector, `adbd`, pairing dialogue or real wireless debugging endpoint was ever used; `adb-tls` and `adb-tcp` are verified against isolated loopback ADB mock servers only |

## Verified in v0.2.0 M2 (2026-12-22)

Everything here was verified on Linux against loopback mocks, synthetic
documentation addresses and an in-memory keyring. No real LAN scan, real home
device, real credential or MCP external service was used.

| Area | Status | Notes |
| --- | --- | --- |
| Agent management APIs and console UI | Verified | Client create, pause/resume, revoke, per-device/action grants, MCP instructions/config example with token-file placeholder, connection self-check, visible-device/operation preview; no token or path exposed |
| Shared preview vs execution rules | Verified | `connection_check`, `devices_list`, console preview and actual calls share client/device/grant/pause/policy rules |
| Registered read-only files | Verified | Linux SSH only, owner-registered opaque `file_ref`, separate `file_read`/`file_download` grants, 32 KiB cap, UTF-8 text validation, symlink/parent-symlink/traversal/unregistered-ref refusals |
| Audit and content privacy | Verified | File content, file path, client tokens and raw command output never appear in the audit trail; MCP projections exclude paths and credentials |
| Two independent MCP clients | Verified | Two standalone MCP adapter processes: A reads/downloads only when granted, B has status only; overreach, wrong paths, pause/resume, device pause, voided approvals and independent revocation all tested |
| Schema version 9 | Verified | A version 8 ledger upgrades with backup; old client keeps paused=false and registered file references round trip |
| Frontend ten locales | Verified | New M2 keys exist in all ten locales; i18n, typecheck, lint, build, and Vault interaction tests pass |
| Real hardware and network | Not verified | All SSH/file/MCP tests are synthetic or loopback only; M3 write actions are intentionally absent |

## Verified in v0.2.0 M0 and M1 (2026-12-22)

Everything here was verified on Linux against loopback mocks, synthetic
documentation addresses and an in-memory keyring. No real LAN scan, real home
device, real credential or deployed service was used.

| Area | Status | Notes |
| --- | --- | --- |
| Baseline and synthetic fixture | Verified | Work started exactly at `v0.1.2` / `d81a658`; `testdata/v0.2.0-fixtures.json` covers Windows PC, Linux NAS, router, printer, two same-name devices, unknown and two client roles |
| Discovery naming and corrections | Verified | Alias, group, type/OS override, recognition evidence and last discovered time survive rescans; manual additions keep their naming; see `docs/v0.2.0-m0.md` |
| No name/IP auto-merge | Verified | Same-name different-address and same-address different-name observations stay separate leads |
| Printer/router classification | Verified | Unit and fixture assertions keep network appliances off the Windows OS hint |
| Resumable five-step wizard | Verified | Wizard works before and after confirmation, exposes five steps, failure guidance and manual/Agent entry modes |
| Failure handling | Verified | Unreachable port, rejected device key, missing credential, host key change and permission classification return stable codes and platform-specific next steps; an unverified device is never `managed` |
| Device detail and controls | Verified | Detail returns credential status, grants, history, pause/resume, retest, revoke and safe removal; paused devices refuse local and agent calls with `denied_device_paused` |
| Schema version 8 | Verified | A real version 7 ledger upgrades with backup and keeps old data while the new fields round trip |
| Frontend ten locales | Verified | 55 new keys added to all ten locales; i18n check, TypeScript, ESLint, Vite build and web tests pass; key pages exercised with synthetic data in headless Firefox |
| Real hardware and network | Not verified | All device discovery, SSH and UI checks are synthetic or loopback only |

## Verified in M3 (2026-12-18)

| Area | Status | Notes |
| --- | --- | --- |
| Build identity injection | Verified | `-ldflags -X` sets the version, the commit, the build date and the stage; `hometowerd --version` and `hometower-mcp --version` print all four |
| Reproducible release archives | Verified | `make release VERSION=v0.1.0` produces six platform archives, the CycloneDX 1.5 bill of materials and `SHA256SUMS`, and `sha256sum --check` passes |
| Dependency license gate | Verified | `tests/scripts/check-licenses.sh` reads the real license of every shipped component, refuses an unknown or incompatible one and cross-checks `NOTICE` |
| Fresh install, upgrade and restore | Verified | `tests/acceptance/m3_lifecycle_test.go`: a version 1 ledger upgrades to the current schema version 7 with a 0600 backup; a backup and restore keeps the device ledger and the audit trail complete and revives nothing |
| Refusal to downgrade | Verified | A ledger of a newer schema version is refused with an error that names both versions, and the backup restores the previous state |
| Release archive in a clean directory | Verified | The archive is extracted into a temporary directory with a temporary HOME; the demo console and the MCP adapter run from there, and nothing is left behind |
| Public release review | Verified | `make pre-public-check` checks the governance files, the pinned actions, the privacy, documentation and license checks, the whole commit history and the working tree |
| Pinned workflow actions | Verified | Every `uses:` in `.github/workflows/*.yml` is a 40 character commit SHA that was resolved with `git ls-remote` |
| GitHub build provenance | Not run here | The attestation step only runs in the release workflow; no release was published from this machine |

## Verified in M2

| Area | Status | Notes |
| --- | --- | --- |
| Client credentials and per device grants | Verified | `tests/acceptance/m2_agent_test.go`: two clients, two devices, complete isolation; an ungranted device is invisible and unusable |
| Client credential against the management surface | Verified | Every `/api/local` route refuses a request that carries a client credential with 403; the agent endpoint refuses a request without one |
| `disk_usage` against a managed device | Verified | The fixed `env LC_ALL=C df -B1 -P` command runs once and only the whitelisted volumes are returned |
| `service_health` approval loop | Verified | Pending, approved, executed once, audited with the request id, an explicit consumed request id rejected, and a fresh inspection opens a new approval after a terminal prior approval |
| Privacy projections and opaque refs | Verified | All local MCP tools serialize without synthetic IPv4/IPv6, MAC, POSIX/Windows path, UNC, fingerprint or `user@host` markers; `lead_ref` is random, per-client and expiring; typed projections hide aliases, mount paths, raw filesystems and service descriptions |
| Loopback trust boundary | Documented limitation | TCP loopback has no per-user OS authentication; v0.1.0 targets single-user trusted workstations and MCP method isolation is not multi-user OS account isolation |
| Every denial path | Verified | Denied, expired, replayed, changed arguments, revoked grant, changed policy, unconfigured service and post-restart: the managed side execution count stays unchanged |
| Restart recovery | Verified | A pending and an approved but unconsumed approval are canceled when the gate starts |
| Host key change and locked keyring | Verified | The connection stops, the binding is kept and nothing runs |
| Unwritable audit | Verified | Every new call is refused and nothing runs, while the emergency stop and every revocation still take effect and report the audit failure |
| Emergency stop cutting a running call | Verified | A slowed down call is cut, answered `status_unknown` and audited as such; pending approvals are voided and revocation stays available |
| Sensitive output injection | Verified | Synthetic key material, a long token, a personal path and an address injected into the isolated SSH output never appear in the response or in the audit trail |
| Standalone standard MCP client | Verified | `examples/standalone-mcp-client/client.py` drives `bin/hometower-mcp --mode local` as a child process through the whole loop; every management method is refused with -32601 |
| Schema version 4 migration | Verified | `internal/store` upgrades a version 3 ledger, leaves a 0600 backup and keeps the old data |
| Pure Go build | Verified | `CGO_ENABLED=0 go build ./cmd/hometowerd ./cmd/hometower-mcp` succeeds |
| Frontend build | Verified | TypeScript strict typecheck and Vite production build |

## Verified in M1

| Area | Status | Notes |
| --- | --- | --- |
| Linux x86_64, controller | Verified | Built and tested with Go 1.27.5 on Linux x86_64; the controller runs with `secret-tool` Secret Service, a local mDNS scan, real OpenSSH with `systemd` and `df` inspection, and the Aurora Bento console rendered in headless Firefox |
| Linux x86_64, local mode | Verified | Loopback console, SQLite ledger, Secret Service keyring through `secret-tool`, isolated loopback SSH instance, real OpenSSH + `systemd` + `df` inspection |
| Manual registration, probe, confirmation, install, read-only verification | Verified | `tests/acceptance/ssh_onboarding_test.go` against a `127.0.0.1:0` SSH server with runtime generated keys |
| Reconnect of a managed device | Verified | Same isolated instance |
| Host key change refusal | Verified | The connection is aborted, the structured difference is returned and the confirmed binding is kept |
| Locked or unavailable keyring | Verified | Probe, confirmation and verification are refused; no plaintext credential file is produced |
| SQLite persistence and restart | Verified | The device, the confirmed binding and the credential reference survive a restart; the ledger file holds no private key material |
| Online revocation | Verified | Local access is refused at once, exactly the device key is removed remotely, an unrelated key survives |
| Offline revocation and remote cleanup pending | Verified | The device stays refused after it comes back; the review clears the pending state and removes the remote key |
| Demo and local mode separation | Verified | A demo instance serves no local route, a local instance serves no demo route, and `internal/demo` imports no takeover package |
| Audit redaction | Verified | No address, key, raw command or personal path in the stored events |
| Versioned schema migration with backup and restore | Verified | `internal/store` unit tests upgrade a version 1 ledger, leave a timestamped backup and restore it |
| Pure Go build | Verified | `CGO_ENABLED=0 go build ./cmd/hometowerd` succeeds |
| Optional mDNS discovery | Verified | A local mDNS scan was run on Linux x86_64; the query, unicast answer and lead pipeline are also unit tested over a loopback UDP socket |
| Multi-source LAN discovery | Verified by unit tests | `internal/discovery` tests the Windows `arp -a`, Linux `/proc/net/arp` and `ip neigh`, macOS `arp -an` parsers, the OUI vendor table, NetBIOS NBSTAT parsing, reverse DNS/NetBIOS/port-probe enrichment, SSDP M-SEARCH with same-sender description fetching (proxy-free, redirect-refusing), lead merging, cache expiry, bounded worker pools, coalesced scans and the automatic scan lifecycle with injectable fakes; no test opens a real network scan |
| Enriched lead fields on the ledger and the API | Verified | Schema version 6 persists `deviceName`, `vendor`, `macPrefix` (OUI only), `deviceKind`, `osHint`, `protocolHint`, `services` and `sources`; adopting a lead uses the friendly name and hints while still starting in `pending_verify` |
| Frontend build | Verified | TypeScript strict typecheck and Vite production build with Node 26.15.0 and pnpm 12.11.2 |
| Aurora Bento console rendering | Verified | Rendered in headless Firefox on Linux x86_64; no Chromium based browser was used |
| Privacy scan and doc link check | Verified | Both run in `make test`, the privacy scan has a self test |

## Verified in M0

| Area | Status | Notes |
| --- | --- | --- |
| Loopback console API | Verified | Unit tests plus acceptance tests over a real loopback listener |
| MCP stdio adapter | Verified | Unit tests, acceptance tests and a manual stdio run |
| MCP management methods | Refused | The adapter implements only the standard MCP methods; every other method returns method not found |
| Browser rendering of the Aurora Bento console | Verified | Rendered end to end in headless Firefox on Linux x86_64, including the demo shell, local takeover view and agent panels; the loopback API tests cover the data rendering |

## Not verified

| Area | Status | Notes |
| --- | --- | --- |
| Real macOS hardware | Not verified | The macOS controller and managed side are cross-compiled and exercised through isolated tests on Linux only; see the P1 section. No macOS hardware, real Keychain or real launchd was ever used |
| Real Windows hardware | Not verified | The controller and the managed side are cross-compiled and verified via isolated tests on Linux only; see the P2 section. No real Windows host, Credential Manager, NTFS ACL or Windows OpenSSH Server was ever used |
| Real Android hardware | Not verified | The pure-Go Wireless ADB transport and the managed Android side are verified against isolated loopback ADB mock servers on Linux only; see the P3 section. No real Android phone, TV, projector, `adbd`, wireless debugging pairing or real `adb-tcp` endpoint was ever used |
| Linux arm64 runtime | Not verified | Cross-compiled into a release archive and covered by cross-OS vet/build; it has not been run on arm64 hardware |
| Multi user accounts | Not implemented | Planned for a later milestone |
| A real macOS or Windows managed device | Not verified | The Linux managed device was verified with real OpenSSH, `systemd` and `df`; macOS and Windows managed sides are verified against isolated tests and cross-compilation only |

## Dependency policy

The licenses of the shipped components are read from the packages themselves by
`tools/gen-sbom`, and `tests/scripts/check-licenses.sh` refuses anything that is
not permissive and Apache-2.0 compatible. One build time only data package
(`caniuse-lite`, CC-BY-4.0) is not part of the shipped console and is recorded
as a reviewed exception in `NOTICE`.

M0 had no third party Go dependency. M1 adds exactly two direct dependencies:

| Module | Version | License | Why |
| --- | --- | --- | --- |
| `modernc.org/sqlite` | v1.46.0 | BSD-3-Clause | Pure Go SQLite, so `CGO_ENABLED=0` still works |
| `golang.org/x/crypto` | v0.48.0 | BSD-3-Clause | SSH client and server primitives |

Their transitive dependencies are all permissive (BSD-3-Clause, MIT and
Apache-2.0) and are listed in `go.mod` and `go.sum`. The console uses React,
React DOM, TypeScript and Vite, pinned by `web/pnpm-lock.yaml`.

P3 adds **zero** new Go or web dependencies: the ADB framing, AOSP RSA public
key encoding, RSA AUTH signing and TLS certificate pinning are implemented
with the Go standard library only. P4 also adds **zero** new dependencies:
`tools/make-zip` uses only `archive/zip` and the standard library.

## Browser support

The console is a static bundle served from loopback.

- The Aurora Bento console was rendered end to end in headless Firefox on
  Linux x86_64. That is the only browser rendering that has actually been
  checked.
- No Chromium based browser was ever used to render the console. No Chromium
  support is claimed.
