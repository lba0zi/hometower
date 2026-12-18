// Command demo-client drives the M0 first experience through two clearly
// separated channels.
//
//   - the MCP client channel: newline delimited JSON-RPC 2.0 over a real
//     io.Pipe pair against internal/mcp, which can only call the four fixed
//     read-only tools;
//   - the operator console channel: a temporary loopback console (HTTP plus
//     the local CSRF token) that is the only place where an approval can be
//     decided, a grant revoked, the emergency stop engaged or the audit log
//     read.
//
// Both channels share one in-memory demo engine, so the walkthrough shows the
// real separation of privileges: the MCP side can ask, the console side
// decides. The script finishes by driving the shipped bin/hometower-mcp binary
// over stdio and proving that it refuses every management method.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/demo"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/mcp"
	"github.com/lba0zi/hometower/internal/server"
	"github.com/lba0zi/hometower/internal/webui"
)

// mcpChannel is the MCP client side: it writes JSON-RPC requests and reads
// the responses.
type mcpChannel struct {
	in     io.Writer
	out    *bufio.Reader
	nextID int
}

type toolResult struct {
	OK         bool           `json:"ok"`
	ResultCode string         `json:"resultCode"`
	Decision   string         `json:"decision"`
	RequestID  string         `json:"requestId"`
	Message    string         `json:"message"`
	Data       map[string]any `json:"data"`
}

type auditEvent struct {
	ID         string `json:"id"`
	ClientCode string `json:"clientCode"`
	DeviceCode string `json:"deviceCode"`
	Action     string `json:"action"`
	Decision   string `json:"decision"`
	ResultCode string `json:"resultCode"`
	DurationMS int64  `json:"durationMs"`
}

// consoleChannel is the operator side: loopback HTTP with the local session
// token. It is the only channel allowed to change an approval, a grant or
// the emergency stop.
type consoleChannel struct {
	base   string
	token  string
	client *http.Client
}

func main() {
	bin := flag.String("bin", "bin/hometower-mcp", "path to the hometower-mcp binary used for the privilege check")
	client := flag.String("client", "client-a", "demo client identity: client-a or client-b")
	flag.Parse()

	if err := run(*bin, *client); err != nil {
		fmt.Fprintln(os.Stderr, "demo-client: "+err.Error())
		os.Exit(1)
	}
}

func run(bin, client string) error {
	identity := domain.ClientID(client)
	if !identity.Known() {
		return fmt.Errorf("unknown demo client %q: use client-a or client-b", client)
	}

	// One engine, two channels.
	engine, err := demo.NewEngine()
	if err != nil {
		return err
	}

	mcpSide, stopMCP, err := startMCPChannel(engine, identity)
	if err != nil {
		return err
	}
	defer stopMCP()

	operator, stopConsole, err := startConsoleChannel(engine)
	if err != nil {
		return err
	}
	defer stopConsole()

	fmt.Printf("MCP client channel: JSON-RPC over stdio (identity %s)\n", identity)
	fmt.Printf("operator console channel: %s (loopback, CSRF token required)\n", operator.base)

	checks := 0
	expect := func(label string, ok bool) error {
		if !ok {
			return fmt.Errorf("expectation failed: %s", label)
		}
		checks++
		return nil
	}
	step := func(title string) { fmt.Printf("\n== %s\n", title) }

	step("initialize")
	info, err := mcpSide.call("initialize", map[string]any{
		"protocolVersion": mcp.ProtocolVersion,
		"clientInfo":      map[string]any{"name": "hometower-demo-client", "version": "0.1.0"},
	})
	if err != nil {
		return err
	}
	serverInfo := info["serverInfo"].(map[string]any)
	fmt.Printf("server: %s %s\n", serverInfo["name"], serverInfo["version"])
	if err := expect("initialize returns a server name", serverInfo["name"] == mcp.ServerName); err != nil {
		return err
	}

	step("tools/list")
	list, err := mcpSide.call("tools/list", nil)
	if err != nil {
		return err
	}
	tools := list["tools"].([]any)
	names := make([]string, 0, len(tools))
	for _, raw := range tools {
		names = append(names, raw.(map[string]any)["name"].(string))
	}
	fmt.Printf("tools: %s\n", strings.Join(names, ", "))
	if err := expect("four fixed read-only tools", len(names) == 4); err != nil {
		return err
	}

	step("devices_list: only authorized devices are visible")
	visible, err := mcpSide.tool("devices_list", nil)
	if err != nil {
		return err
	}
	devices := visible.Data["devices"].([]any)
	healthDevice := ""
	for _, raw := range devices {
		entry := raw.(map[string]any)
		fmt.Printf("device %s (%s) reachability=%v\n", entry["code"], entry["hostname"], entry["reachability"])
		for _, action := range entry["actions"].([]any) {
			if action.(string) == "service_health" && healthDevice == "" {
				healthDevice = entry["deviceId"].(string)
			}
		}
	}
	if err := expect("at least one visible device", len(devices) > 0); err != nil {
		return err
	}

	step("disk_usage: allowed by the grant, no approval needed")
	first := devices[0].(map[string]any)["deviceId"].(string)
	disk, err := mcpSide.tool("disk_usage", map[string]any{"device_id": first})
	if err != nil {
		return err
	}
	fmt.Printf("result code: %s\n", disk.ResultCode)
	if disk.OK {
		for _, raw := range disk.Data["volumes"].([]any) {
			volume := raw.(map[string]any)
			fmt.Printf("  %v %v%% used\n", volume["mount"], volume["usedPercent"])
		}
	}
	if err := expect("disk_usage is allowed for an authorized device", disk.OK); err != nil {
		return err
	}

	if healthDevice == "" {
		fmt.Println("\nno device grants service_health to this client, skipping the approval walkthrough")
	} else {
		args := map[string]any{"device_id": healthDevice, "service": "demo-agent"}

		step("service_health: needs a one-time approval")
		pending, err := mcpSide.tool("service_health", args)
		if err != nil {
			return err
		}
		fmt.Printf("result code: %s, request: %s\n", pending.ResultCode, pending.RequestID)
		if err := expect("the first call is pending", pending.ResultCode == "approval_pending"); err != nil {
			return err
		}

		step("the operator denies the request on the console")
		if err := operator.decide(pending.RequestID, false); err != nil {
			return err
		}
		denied, err := mcpSide.tool("service_health", args)
		if err != nil {
			return err
		}
		fmt.Printf("result code: %s\n", denied.ResultCode)
		if err := expect("a denied request blocks the call", denied.ResultCode == "denied_approval_denied"); err != nil {
			return err
		}

		step("the operator opens a fresh request and approves it on the console")
		requestID, err := operator.request(identity, healthDevice, "demo-agent")
		if err != nil {
			return err
		}
		fmt.Printf("console opened %s\n", requestID)
		if err := operator.decide(requestID, true); err != nil {
			return err
		}
		allowed, err := mcpSide.tool("service_health", args)
		if err != nil {
			return err
		}
		fmt.Printf("result code: %s, decision: %s\n", allowed.ResultCode, allowed.Decision)
		if err := expect("the approved call runs", allowed.OK); err != nil {
			return err
		}

		step("replaying the same call is blocked")
		replay, err := mcpSide.tool("service_health", args)
		if err != nil {
			return err
		}
		fmt.Printf("result code: %s\n", replay.ResultCode)
		if err := expect("a one-time approval cannot be replayed", replay.ResultCode == "denied_approval_replayed"); err != nil {
			return err
		}

		step("the operator revokes the grant on the console")
		if err := operator.revoke(identity, healthDevice); err != nil {
			return err
		}
		revoked, err := mcpSide.tool("disk_usage", map[string]any{"device_id": healthDevice})
		if err != nil {
			return err
		}
		fmt.Printf("result code: %s\n", revoked.ResultCode)
		if err := expect("a revoked grant blocks the call", revoked.ResultCode == "denied_grant_revoked"); err != nil {
			return err
		}
	}

	step("the operator engages the emergency stop on the console")
	if err := operator.emergencyStop(true); err != nil {
		return err
	}
	blocked, err := mcpSide.tool("devices_list", nil)
	if err != nil {
		return err
	}
	fmt.Printf("result code: %s\n", blocked.ResultCode)
	if err := expect("emergency stop blocks new calls", blocked.ResultCode == "blocked_emergency_stop"); err != nil {
		return err
	}
	if err := operator.emergencyStop(false); err != nil {
		return err
	}

	step("redacted audit trail, read from the console")
	events, err := operator.audit()
	if err != nil {
		return err
	}
	for i := len(events) - 1; i >= 0 && i >= len(events)-8; i-- {
		encoded, err := json.Marshal(events[i])
		if err != nil {
			return err
		}
		var event auditEvent
		if err := json.Unmarshal(encoded, &event); err != nil {
			return err
		}
		fmt.Printf("  %s caller=%s device=%s action=%s decision=%s result=%s %dms\n",
			event.ID, event.ClientCode, event.DeviceCode, event.Action, event.Decision, event.ResultCode, event.DurationMS)
	}
	if err := expect("the audit trail is not empty", len(events) > 0); err != nil {
		return err
	}

	fmt.Printf("\nwalkthrough finished: %d checks passed\n", checks)

	step("bin/hometower-mcp refuses every management method")
	refused, err := checkAdapterRefusesManagement(bin, client)
	if err != nil {
		return err
	}
	fmt.Printf("%s refused %d management methods with method not found\n", bin, refused)
	return nil
}

// startMCPChannel runs the MCP adapter on real pipes, exactly as a client
// would drive it over stdio.
func startMCPChannel(engine *demo.Engine, identity domain.ClientID) (*mcpChannel, func(), error) {
	adapter := mcp.New(engine, identity)
	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- adapter.Serve(ctx, inReader, outWriter) }()

	stop := func() {
		cancel()
		_ = inWriter.Close()
		_ = outReader.Close()
		select {
		case err := <-done:
			if err != nil {
				fmt.Fprintln(os.Stderr, "demo-client: MCP channel: "+err.Error())
			}
		case <-time.After(5 * time.Second):
			fmt.Fprintln(os.Stderr, "demo-client: the MCP channel did not stop")
		}
	}
	return &mcpChannel{in: inWriter, out: bufio.NewReader(outReader)}, stop, nil
}

// startConsoleChannel starts a temporary loopback console on the same engine.
func startConsoleChannel(engine *demo.Engine) (*consoleChannel, func(), error) {
	assets, err := webui.Assets()
	if err != nil {
		return nil, nil, err
	}
	srv, err := server.New(server.Config{
		Addr:     "127.0.0.1:0",
		Engine:   engine,
		Keyring:  keyring.Status{Backend: "none", DemoOnly: true, Reason: "demo client"},
		Web:      assets,
		WebBuilt: webui.Built(),
	})
	if err != nil {
		return nil, nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, listener) }()

	stop := func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				fmt.Fprintln(os.Stderr, "demo-client: console channel: "+err.Error())
			}
		case <-time.After(10 * time.Second):
			fmt.Fprintln(os.Stderr, "demo-client: the console channel did not stop")
		}
	}

	return &consoleChannel{
		base:   "http://" + listener.Addr().String(),
		token:  srv.Token(),
		client: &http.Client{Timeout: 5 * time.Second},
	}, stop, nil
}

func (c *consoleChannel) do(method, path string, body any) (int, map[string]any, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(server.CSRFHeader, c.token)
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	out := map[string]any{}
	if len(bytes.TrimSpace(payload)) > 0 {
		if err := json.Unmarshal(payload, &out); err != nil {
			return resp.StatusCode, nil, fmt.Errorf("cannot decode %q: %w", payload, err)
		}
	}
	if resp.StatusCode >= 300 {
		return resp.StatusCode, out, fmt.Errorf("%s %s failed with %d: %v", method, path, resp.StatusCode, out["error"])
	}
	return resp.StatusCode, out, nil
}

func (c *consoleChannel) request(client domain.ClientID, deviceID, service string) (string, error) {
	_, payload, err := c.do(http.MethodPost, "/api/approvals", map[string]any{
		"client":   string(client),
		"deviceId": deviceID,
		"action":   string(domain.ActionServiceHealth),
		"args":     map[string]any{"service": service},
	})
	if err != nil {
		return "", err
	}
	approval, ok := payload["approval"].(map[string]any)
	if !ok {
		return "", errors.New("the console returned no approval")
	}
	requestID, _ := approval["requestId"].(string)
	if requestID == "" {
		return "", errors.New("the console returned no request id")
	}
	return requestID, nil
}

func (c *consoleChannel) decide(requestID string, approve bool) error {
	verb := "deny"
	if approve {
		verb = "approve"
	}
	_, _, err := c.do(http.MethodPost, "/api/approvals/"+requestID+"/"+verb, map[string]any{})
	return err
}

func (c *consoleChannel) revoke(client domain.ClientID, deviceID string) error {
	_, _, err := c.do(http.MethodPost, "/api/grants/revoke", map[string]any{
		"client": string(client), "deviceId": deviceID,
	})
	return err
}

func (c *consoleChannel) emergencyStop(engage bool) error {
	path := "/api/emergency-stop/reset"
	if engage {
		path = "/api/emergency-stop"
	}
	_, _, err := c.do(http.MethodPost, path, map[string]any{})
	return err
}

func (c *consoleChannel) audit() ([]any, error) {
	_, payload, err := c.do(http.MethodGet, "/api/audit", nil)
	if err != nil {
		return nil, err
	}
	events, ok := payload["events"].([]any)
	if !ok {
		return nil, errors.New("the console returned no audit events")
	}
	return events, nil
}

// checkAdapterRefusesManagement drives the shipped binary over stdio and
// proves that it answers every management method with method not found.
func checkAdapterRefusesManagement(bin, client string) (int, error) {
	cmd := exec.Command(bin, "--client", client)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return 0, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	rpc := &mcpChannel{in: stdin, out: bufio.NewReader(stdout)}
	if _, err := rpc.call("initialize", map[string]any{"protocolVersion": mcp.ProtocolVersion}); err != nil {
		return 0, err
	}

	refused := 0
	for _, method := range []string{
		"demo/approve", "demo/deny", "demo/revoke", "demo/emergency_stop",
		"demo/request", "demo/approvals", "demo/audit", "demo/status",
	} {
		response := rpc.raw(method, map[string]any{
			"requestId": "apr-000001",
			"deviceId":  "dev-demo-1",
			"engage":    true,
		})
		errObj, ok := response["error"].(map[string]any)
		if !ok {
			return refused, fmt.Errorf("%s must be refused by %s, got %v", method, bin, response)
		}
		code, _ := errObj["code"].(float64)
		if int(code) != mcp.CodeMethodNotFound {
			return refused, fmt.Errorf("%s must be refused with method not found, got %v", method, errObj)
		}
		fmt.Printf("  %s -> error %d %v\n", method, int(code), errObj["message"])
		refused++
	}
	return refused, nil
}

// raw sends one request and returns the whole response, error object
// included.
func (c *mcpChannel) raw(method string, params any) map[string]any {
	c.nextID++
	request := map[string]any{"jsonrpc": "2.0", "id": c.nextID, "method": method}
	if params != nil {
		request["params"] = params
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		panic(err)
	}
	if _, err := io.WriteString(c.in, string(encoded)+"\n"); err != nil {
		panic(err)
	}
	line, err := c.out.ReadBytes('\n')
	if err != nil {
		panic(err)
	}
	var response map[string]any
	if err := json.Unmarshal(line, &response); err != nil {
		panic(fmt.Errorf("cannot decode %q: %w", line, err))
	}
	return response
}

func (c *mcpChannel) call(method string, params any) (map[string]any, error) {
	response := c.raw(method, params)
	if raw := response["error"]; raw != nil {
		return nil, fmt.Errorf("%s failed: %v", method, raw)
	}
	result, ok := response["result"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s returned no result object", method)
	}
	return result, nil
}

func (c *mcpChannel) tool(name string, args map[string]any) (toolResult, error) {
	params := map[string]any{"name": name}
	if args != nil {
		params["arguments"] = args
	}
	result, err := c.call("tools/call", params)
	if err != nil {
		return toolResult{}, err
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		return toolResult{}, fmt.Errorf("%s returned no content", name)
	}
	text, ok := content[0].(map[string]any)["text"].(string)
	if !ok {
		return toolResult{}, fmt.Errorf("%s returned no text content", name)
	}
	var out toolResult
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return toolResult{}, err
	}
	return out, nil
}
