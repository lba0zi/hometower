# Security policy

## Scope

HomeTower M0 is a demo foundation. It runs entirely on synthetic data: it does
not probe your network, does not read your SSH keys, does not contact any
device and does not call an external model. The security controls that exist
today are described in [docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md).

## Supported versions

| Version | Status | Notes |
| --- | --- | --- |
| 0.1.x (M0) | Supported | Demo foundation, loopback console and MCP adapter |

## Reporting a vulnerability privately

Please do not open a public issue for a security problem.

Use **GitHub Private Vulnerability Reporting** on this repository: open the
repository, go to the **Security** tab and choose **Report a vulnerability**.
The report is visible only to the maintainers.

Include, if you can:

- the affected component (`hometowerd`, `hometower-mcp`, the web console or a library)
- the exact version or commit
- a minimal reproduction that uses demo mode only
- the impact you believe it has

Never include a real credential, a private key, a host identifier or a real
device log in a report. Synthetic fixtures are enough.

## What to expect

- Acknowledgement within 7 days.
- Initial triage and severity assessment within 14 days.
- A fix or a mitigation plan, agreed with the reporter, before public
  disclosure.
- Credit to the reporter in the advisory, unless the reporter prefers to stay
  anonymous.

## Disclosure

We ask for coordinated disclosure: please give us a reasonable window to ship
a fix before publishing details. We publish an advisory through GitHub
Security Advisories once a fix is available.

## Hardening notes for users

- The console binds a loopback address only and refuses anything else.
- Any local process running as your user can reach the loopback console. Treat
  the machine as the trust boundary and do not run untrusted code on it.
- The MCP client identity in M0 is a demo fixture, not authentication.
