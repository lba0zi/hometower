## What this changes

Describe the change and why it is needed. Keep it scoped.

## Type of change

- [ ] Bug fix
- [ ] New behaviour inside M0 demo mode
- [ ] Documentation
- [ ] Build, Makefile or CI
- [ ] Test only

## Security impact

Answer every line, even if the answer is "none".

- [ ] This change does not touch authorization, approvals, the audit recorder, the keyring probe, the HTTP server or the MCP adapter.
- [ ] If it does: the refusal path is covered by a test.
- [ ] If it does: the threat model in docs/architecture-and-threat-model.md is updated, or this PR explains why it does not need to be.
- [ ] No secret, personal path, host identifier or real network address can reach a log, an API response, a fixture or a document.
- [ ] No new outbound network access, no new file access outside the repository, no new credential storage.

## Review evidence

- [ ] make test passes locally (paste the tail of the output below).
- [ ] make build passes locally.
- [ ] New behaviour has a test; a refusal path has a test.
- [ ] Documentation matches the behaviour, and planned features are still described as planned.

## Notes for the reviewer

Anything that needs a second look, and anything you could not verify.

## Test output

    paste the tail of make test here
