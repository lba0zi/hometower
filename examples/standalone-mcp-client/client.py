#!/usr/bin/env python3
"""Minimal standalone MCP stdio client for HomeTower.

It speaks nothing but standard MCP JSON-RPC 2.0 over stdio:
initialize, notifications/initialized, tools/list and tools/call.

It uses the Python standard library only.

Two ways to drive it:

  * --auto runs a fixed read-only walkthrough and prints every result;
  * without --auto it reads one JSON request per line on stdin and prints
    one JSON response per line on stdout, so a test or an operator can
    interleave an operator approval with a call.

A line on stdin is either
  {"tool": "disk_usage", "arguments": {"device_id": "..."}}
or a raw method call
  {"method": "tools/list"}
"""

import argparse
import json
import os
import subprocess
import sys


class MCPClient:
    """One MCP server process, driven over newline delimited JSON-RPC."""

    def __init__(self, command):
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.next_id = 0

    def send(self, payload):
        self.process.stdin.write(json.dumps(payload) + "\n")
        self.process.stdin.flush()

    def request(self, method, params=None):
        self.next_id += 1
        payload = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.send(payload)
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError("the MCP server closed the connection")
        return json.loads(line)

    def notify(self, method, params=None):
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self.send(payload)

    def initialize(self):
        response = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "hometower-standalone-client", "version": "0.2.0"},
            },
        )
        self.notify("notifications/initialized")
        return response

    def call_tool(self, name, arguments):
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def close(self):
        try:
            self.process.stdin.close()
        except Exception:
            pass
        try:
            self.process.wait(timeout=5)
        except Exception:
            self.process.kill()


def payload_of(response):
    """Return the decoded text payload of a tools/call response."""
    result = response.get("result") or {}
    for item in result.get("content") or []:
        if item.get("type") == "text":
            try:
                return json.loads(item["text"])
            except Exception:
                return {"raw": item.get("text")}
    return response


def main():
    parser = argparse.ArgumentParser(description="Standalone MCP stdio client for HomeTower")
    parser.add_argument("--bin", default="bin/hometower-mcp", help="path of the hometower-mcp binary")
    parser.add_argument("--mode", default="local", help="adapter mode: local or demo")
    parser.add_argument("--server", default=os.environ.get("HOMETOWER_SERVER", "http://127.0.0.1:8080"))
    parser.add_argument("--token-file", default="", help="file holding the client token")
    parser.add_argument("--auto", action="store_true", help="run the built-in read-only walkthrough")
    args = parser.parse_args()

    command = [args.bin, "--mode", args.mode]
    if args.mode == "local":
        command += ["--server", args.server]
        if args.token_file:
            command += ["--token-file", args.token_file]

    client = MCPClient(command)
    try:
        print(json.dumps(client.initialize()), flush=True)
        print(json.dumps(client.request("tools/list")), flush=True)

        if args.auto:
            listed = client.call_tool("devices_list", {})
            print(json.dumps(listed), flush=True)
            devices = payload_of(listed).get("data", {}).get("devices", [])
            for device in devices:
                device_id = device.get("deviceId")
                print(json.dumps(client.call_tool("device_profile", {"device_id": device_id})), flush=True)
                print(json.dumps(client.call_tool("disk_usage", {"device_id": device_id})), flush=True)
            return 0

        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                step = json.loads(line)
            except Exception:
                print(json.dumps({"error": "the input line is not valid JSON"}), flush=True)
                continue
            if "tool" in step:
                response = client.call_tool(step["tool"], step.get("arguments") or {})
            elif "method" in step:
                if step.get("notification"):
                    client.notify(step["method"], step.get("params"))
                    continue
                response = client.request(step["method"], step.get("params"))
            else:
                response = {"error": "a step needs a tool or a method"}
            print(json.dumps(response), flush=True)
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())
