# Contributing to HomeTower

Thanks for helping. This project is a demo foundation today, so the most
useful contributions are review, tests, documentation and small, well scoped
changes.

## Development environment

- Go 1.26 or newer. CI uses Go 1.27.5.
- Node.js 22.13 or newer on the Node 22 line, or Node.js 24 or newer. The frontend uses pnpm 12.11.2, pinned in `web/package.json`.
- Use a current Corepack if you use it to install the pinned pnpm version.
- GNU make and Bash 4 or newer for the repository scripts. The Bash 3.2
  bundled with macOS lacks associative arrays used by the privacy scan.
- GNU tar, GNU `date` and `sha256sum` from GNU coreutils, and `gzip` for release
  packaging. The release recipe uses `/bin/bash`. Use a Linux environment to
  match CI's packaging toolchain. The workflow and release asset self-test
  also use `jq`.

Clone the repository and run `make build` once to fetch the frontend
dependencies.

## Unified entry points

Use the Makefile targets, locally and in CI, instead of ad hoc commands:

| Target | What it does |
| --- | --- |
| `make build` | Builds the web console and compiles `bin/hometowerd` and `bin/hometower-mcp` |
| `make test` | Frontend production build, i18n, typecheck, lint and tests, then Go formatting, vet, Go and acceptance tests, licenses and NOTICE, tracked and history privacy scans with self-test, documentation links, and release, pre-push and advisory script self-tests |
| `make pre-push` | Runs Go race tests and vet for all six release targets |
| `make coverage` | Checks combined unit and loopback acceptance statement coverage for core Go packages against `tests/coverage-baseline.tsv` and writes a text report and coverage profile to `tests/.tmp/` |
| `make dependency-audit` | Checks the Go package graph for each release platform and the full frontend lockfile for known advisories |
| `make release` | Builds six archives, the CycloneDX SBOM and checksums in `dist/` |
| `make release-check` | Verifies the exact asset set, SBOM, notices and checksums, plus the format, architecture, command, version, VCS revision and displayed commit of all 12 binaries. Runs a demo smoke test on Linux amd64 |
| `make demo` | Starts the demo console on a loopback address |
| `make clean` | Removes build and temporary output |

Helpers: `make fmt`, `make web-install`,
`make demo-client`, `make distclean`.

`make demo` and `make test` must never require a real home
network, a private key or an external AI account.

Linux CI runs the full Makefile checks. Native macOS and Windows CI runs
`go vet ./...`, `go test ./...` and a Go build of both commands.

On Linux, run `make pre-push` directly or opt in to the checked-in hook
with `git config --local core.hooksPath .githooks`. That Git setting is
shared by worktrees of the same clone. The hook reads the source object for
each pushed ref, peels tags and runs race tests and cross-platform vet once
per distinct commit in a temporary detached worktree. Deleting refs requires
no check. The hook leaves your working files, index and branch in place and
propagates check failures. Running `make pre-push` directly checks your
current working tree.

The advisory gate uses pinned govulncheck in package mode and pnpm's bulk
advisory endpoint. It checks imported Go packages locally against the Go
vulnerability database and sends frontend dependency names and versions to the
public npm registry. Source, fixtures and environment secrets stay local. A
database or registry error fails the check. The release workflow runs the
gate on the tagged source before attestation and publication.

## Build and release versions

`make build` and `make release` take an explicit `VERSION=vMAJOR.MINOR.PATCH`
with an optional prerelease suffix. With no override they use the release tag
pointing at HEAD, or `v0.0.0-dev` if there is no exact tag. The entire
`v0.1.x` series is published as prerelease, along with versions that carry an
explicit prerelease suffix. If several release
tags point at HEAD, specify the intended version. Archive names and the
`stage` field in `--version` use the leading `v`. The binary's semantic
version and SBOM component version omit it.

Run `make release VERSION=…` followed by `make release-check VERSION=…` for
an explicit version. The checker rejects stale artifacts for a different
version. Rebuild the release or use `make clean` before testing after changing
versions. `make pre-public-check` requires a clean working tree and complete
Git history. The privacy scan checks tracked working-tree text, then scans
reachable commit trees, paths, commit messages, author and committer fields,
ref names, and annotated tag contents for known patterns. Reports identify
the category and, for history, the Git object ID. Binary contents, untracked
files, unreachable objects, reflogs, local Git configuration and arbitrary
personal names or email addresses are outside its coverage.

Publishing requires a version tag on the exact checked-out commit. Put the
notes in `docs/releases/<tag>.md` and start with `# HomeTower <tag>`, optionally
followed by ` — <title>`. Use that tag in concrete artifact names and
`VERSION=...` examples. Earlier versions can appear in the changelog and
upgrade history. The workflow
uses the validator from its own revision, builds the tagged source, verifies
ancestry on `main`, and rechecks the remote tag before publishing. The two
historical preview tags use their original source and lockfiles with the
same artifact and advisory gates. For the original v0.1.0 notes, publication
renders the artifact and build examples with the v0.1.0 tag. Manual
publication attests the workflow revision and the selected source ref, tag
object and peeled commit together with the verified assets.

`make licenses` builds the web console first. The tools use Vite's emitted
module and CSS import inventory and the six Go package graphs to determine required
dependencies. Write each NOTICE dependency row as
`ecosystem package version | SPDX expression`, with four leading spaces.
Build-only entries are included in the SBOM inventory with excluded scope.

## Code style

- Go: `gofmt` clean, `go vet` clean, exported identifiers
  documented, errors wrapped with context, no new dependency without a
  discussion. M0 deliberately has zero third party Go dependencies.
- TypeScript: strict mode, no `any` in the API layer, no inline styles
  (the console ships a strict Content Security Policy).
- Tests live next to the code they cover; cross cutting behaviour lives in
  `tests/acceptance`.
- Comments explain why, not what. Keep them short.

## Translations

The Web Console ships ten built-in languages (English, Simplified and
Traditional Chinese, Japanese, Korean, German, French, Spanish, Brazilian
Portuguese and Russian). The canonical dictionary is
`web/src/i18n/locales/en.ts`; every other locale in
`web/src/i18n/locales/` is typed as `Record<MessageKey, string>`, so
`tsc --noEmit` fails on a missing or extra key. `pnpm run check:i18n` (also
run by `make test`) additionally verifies key parity, non-empty values and
matching `{placeholder}` tokens across all ten locales. When adding a string,
add it to `en.ts` first, then to every locale, keeping placeholders intact.

## Pull request process

1. Open an issue first for anything larger than a small fix.
2. Create a branch, keep the change focused, and make sure
   `make test` passes locally.
3. Fill in the pull request template, including the security impact section
   and the evidence that you ran the checks.
4. A maintainer reviews the change. Security relevant changes need a second
   reviewer.
5. Commits should be small and describe the intent, for example
   `feat(demo): refuse an approval that expired`.

## Adapting a new device type

M0 does not connect to real devices. If you want to prepare a device profile
for a later milestone:

- Describe it in the domain model, not in a transport specific type.
- Never add a real address, a real hostname or a credential to a fixture. Use
  the reserved `.example` domain and RFC 5737 documentation addresses.
- State the adoption state and reachability semantics explicitly.
- Add unit tests for the states that refuse execution.

## Security review requirements

Any change that touches authorization, approvals, the audit recorder, the
keyring probe, the HTTP server or the MCP adapter needs:

- a threat model note in the pull request,
- tests for the refusal path, not only the happy path,
- a check that no secret, personal path or real address can reach a log, an
  API response or a fixture,
- an update of [docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md)
  when a trust boundary changes.

Never commit a private key, a token, a real device identifier or a real log.
The privacy scan in `tests/scripts/privacy-scan.sh` fails the build if
one slips in.
