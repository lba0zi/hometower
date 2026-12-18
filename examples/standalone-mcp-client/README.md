# Standalone MCP client

A minimal, dependency free MCP client that talks to `hometower-mcp` over stdio.

It uses the Python 3 standard library only and speaks nothing but standard MCP
JSON-RPC 2.0: `initialize`, `notifications/initialized`, `tools/list` and
`tools/call`. It has no HomeTower specific method at all.

## Run the built-in walkthrough

Start the local console and create a client, a grant and a preset whitelist
first; see [docs/quickstart.md](../../docs/quickstart.md).

    python3 client.py \
      --bin bin/hometower-mcp --mode local \
      --server http://127.0.0.1:8080 \
      --token-file /path/to/token --auto

The client prints the `initialize` answer, the tool list, and then
`devices_list`, `device_profile` and `disk_usage` for every granted device.

## Drive it step by step

Without `--auto` the client reads one JSON request per line on stdin and
prints one JSON response per line on stdout, so an operator or a test can
interleave an approval with a call:

    {"tool": "devices_list", "arguments": {}}
    {"tool": "service_health", "arguments": {"device_id": "dev-...", "service": "demo-agent"}}
    {"method": "tools/list"}

A `method` step sends a raw JSON-RPC method, which is how the refusal of every
management method can be observed: they all answer with the standard error
code `-32601`.

## What it proves

- The adapter is reachable by a plain standard MCP client, with no HomeTower
  specific SDK and no privileged channel.
- The client can only ask. Approving, revoking, stopping and reading the ledger
  stay in the loopback console.
- The token never appears on a command line: it is read from a file.
