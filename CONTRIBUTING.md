# Contributing to HomeTower

Thanks for helping. This project is a demo foundation today, so the most
useful contributions are review, tests, documentation and small, well scoped
changes.

## Development environment

- Go 1.26 or newer. CI uses Go 1.27.5.
- Node.js 22.13 or newer on the Node 22 line, or Node.js 24 or newer. The frontend uses pnpm 12.11.2, pinned in `web/package.json`.
- GNU make, Bash and GNU tar for release packaging

Clone the repository and run `make build` once to fetch the frontend
dependencies.

## Unified entry points

Use the Makefile targets, locally and in CI, instead of ad hoc commands:

| Target | What it does |
| --- | --- |
| `make build` | Builds the web console and compiles `bin/hometowerd` and `bin/hometower-mcp` |
| `make test` | Go formatting, vet and tests, frontend i18n, typecheck, lint, unit and component tests, production build, acceptance, licenses, privacy and documentation links |
| `make pre-push` | Runs Go race tests and vet for all six release targets |
| `make coverage` | Checks core Go package statement coverage against `tests/coverage-baseline.tsv` and writes a text report and coverage profile to `tests/.tmp/` |
| `make dependency-audit` | Checks Go dependencies and the full frontend lockfile, including development tools, for known advisories |
| `make release` | Builds six archives, the CycloneDX SBOM and checksums in `dist/` |
| `make release-check` | Verifies the six archives, SBOM, checksums and Linux amd64 binary versions for the requested version |
| `make demo` | Starts the demo console on a loopback address |
| `make clean` | Removes build and temporary output |

Helpers: `make fmt`, `make web-install`,
`make demo-client`, `make distclean`.

`make demo` and `make test` must never require a real home
network, a private key or an external AI account.

On Linux, run `make pre-push` directly or opt in to the checked-in hook
with `git config --local core.hooksPath .githooks`. That Git setting is
shared by worktrees of the same clone. If you already use a hook, add
`make pre-push` to it. The hook runs race tests before vet and propagates
either failure.

The advisory gate uses pinned govulncheck in package mode and pnpm's bulk
advisory endpoint. It checks imported Go packages locally against the Go
vulnerability database and sends frontend dependency names and versions to the
public npm registry. Source, fixtures and environment secrets stay local. A
database or registry error fails the check, so retry after connectivity returns.

## Build and release versions

`make build` and `make release` take an explicit `VERSION=vMAJOR.MINOR.PATCH`
with an optional prerelease suffix. With no override they use the release tag
pointing at HEAD, or `v0.0.0-dev` if there is no exact tag. If several release
tags point at HEAD, specify the intended version. Archive names and the
`stage` field in `--version` use the leading `v`. The binary's semantic
version and SBOM component version omit it.

Run `make release VERSION=…` followed by `make release-check VERSION=…` for
an explicit version. The checker rejects stale artifacts for a different
version. Rebuild the release or use `make clean` before testing after changing
versions. `make pre-public-check` requires a clean working tree and complete
Git history and checks committed trees and full commit messages without
printing matched text.

Publishing requires a version tag on the exact checked-out commit and a
nonblank `docs/releases/<tag>.md` file from that commit. The publishing
workflow also verifies that the commit is on `main` and checks the remote tag
again before publishing.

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
