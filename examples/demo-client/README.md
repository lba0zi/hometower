# Demo client

This example drives the M0 first experience through two clearly separated
channels that share one in-memory demo engine. It needs no external AI
account, no real device and no credential.

Run it from the repository root after a build:

    make build
    make demo-client

The two channels:

- **MCP client channel**: newline delimited JSON-RPC 2.0 over a real `io.Pipe`
  pair against `internal/mcp`. It can only call the four fixed read-only
  tools.
- **Operator console channel**: a temporary loopback console (`internal/server`)
  reached over HTTP with the local CSRF token. It is the only channel that
  decides an approval, revokes a grant, engages the emergency stop or reads
  the audit trail.

What it does:

1. initializes the MCP session and lists the four fixed read-only tools
2. lists the devices the demo client is authorized to see
3. reads a disk summary for an authorized device
4. requests a service health check, which needs a one-time approval
5. the operator denies the request on the console, which blocks the call
6. the operator opens a fresh request and approves it, and the call runs
7. shows that a consumed approval cannot be replayed
8. the operator revokes the grant, and calls are blocked
9. the operator engages the emergency stop, and new calls are blocked
10. prints the redacted audit trail read from the console

It then starts `bin/hometower-mcp` over stdio and proves that every management
method (`demo/approve`, `demo/deny`, `demo/revoke`, `demo/emergency_stop`,
`demo/request`, `demo/approvals`, `demo/audit`, `demo/status`) is refused with
method not found.

Nothing is sent over the network and no SSH key is read.
