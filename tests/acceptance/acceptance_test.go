// Package acceptance holds the M0 acceptance tests.
//
// They exercise the shipped behaviour end to end: demo isolation, client
// isolation, one-time approvals, emergency stop and audit redaction, over both
// the loopback console API and the MCP stdio adapter.
package acceptance

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/demo"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/mcp"
	"github.com/lba0zi/hometower/internal/server"
	"github.com/lba0zi/hometower/internal/webui"
)

func newEngine(t *testing.T) *demo.Engine {
	t.Helper()
	engine, err := demo.NewEngine()
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return engine
}

func TestDemoModeIsolation(t *testing.T) {
	engine := newEngine(t)

	for _, device := range engine.Devices() {
		if !demo.IsDocumentationAddr(device.Address) {
			t.Fatalf("device %s must use a documentation address, got %q", device.ID, device.Address)
		}
		if !strings.HasSuffix(device.Hostname, ".example") {
			t.Fatalf("device %s must use a reserved hostname, got %q", device.ID, device.Hostname)
		}
	}

	if len(domain.Actions()) != 4 {
		t.Fatalf("M0 exposes exactly four tools, got %d", len(domain.Actions()))
	}
	for _, action := range domain.Actions() {
		if !action.ReadOnly() {
			t.Fatalf("action %q must be read-only", action)
		}
	}

	// A demo instance cannot be pointed at a routable interface.
	if err := server.ValidateLoopbackAddr("0.0.0.0:8080"); !errors.Is(err, server.ErrNonLoopbackAddr) {
		t.Fatalf("a routable bind address must be refused, got %v", err)
	}
	if err := server.ValidateLoopbackAddr("203.0.113.10:8080"); err == nil {
		t.Fatal("a non loopback address must be refused")
	}
}

func TestToolResultsAndAuditCarryNoAddresses(t *testing.T) {
	engine := newEngine(t)
	res := engine.Call(domain.ClientA, domain.ActionDeviceProfile, map[string]any{"device_id": "dev-demo-1"})
	if !res.OK {
		t.Fatalf("device_profile failed: %+v", res)
	}
	encoded, err := json.Marshal(res.Data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, forbidden := range []string{"192.0.2.10", "address", "hostKey", "private"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("tool result leaked %q: %s", forbidden, encoded)
		}
	}

	events, err := json.Marshal(engine.AuditEvents())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, forbidden := range []string{"192.0.2.10", "demo-node-1.example", "/home/"} {
		if strings.Contains(string(events), forbidden) {
			t.Fatalf("audit leaked %q: %s", forbidden, events)
		}
	}
}

type rpcClient struct {
	t      *testing.T
	reader *bufio.Reader
	writer io.Writer
	nextID int
}

func newRPCClient(t *testing.T, in io.Writer, out io.Reader) *rpcClient {
	t.Helper()
	return &rpcClient{t: t, reader: bufio.NewReader(out), writer: in, nextID: 0}
}

// raw sends one request and returns the whole JSON-RPC response, error
// object included.
func (c *rpcClient) raw(method string, params any) map[string]any {
	c.t.Helper()
	c.nextID++
	request := map[string]any{"jsonrpc": "2.0", "id": c.nextID, "method": method}
	if params != nil {
		request["params"] = params
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		c.t.Fatalf("marshal: %v", err)
	}
	if _, err := io.WriteString(c.writer, string(encoded)+"\n"); err != nil {
		c.t.Fatalf("write: %v", err)
	}
	line, err := c.reader.ReadBytes('\n')
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	var response map[string]any
	if err := json.Unmarshal(line, &response); err != nil {
		c.t.Fatalf("decode %q: %v", line, err)
	}
	return response
}

func (c *rpcClient) call(method string, params any) map[string]any {
	c.t.Helper()
	response := c.raw(method, params)
	if response["error"] != nil {
		c.t.Fatalf("%s failed: %v", method, response["error"])
	}
	result, ok := response["result"].(map[string]any)
	if !ok {
		c.t.Fatalf("unexpected result: %v", response["result"])
	}
	return result
}

func (c *rpcClient) tool(name string, args map[string]any) demo.CallResult {
	c.t.Helper()
	result := c.call("tools/call", map[string]any{"name": name, "arguments": args})
	content := result["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	var out demo.CallResult
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		c.t.Fatalf("decode tool result: %v", err)
	}
	return out
}

func startAdapter(t *testing.T, client domain.ClientID) (*rpcClient, *demo.Engine, func()) {
	t.Helper()
	engine := newEngine(t)
	adapter := mcp.New(engine, client)

	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- adapter.Serve(ctx, inReader, outWriter) }()

	cleanup := func() {
		cancel()
		_ = inWriter.Close()
		_ = outReader.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the adapter did not stop")
		}
	}
	return newRPCClient(t, inWriter, outReader), engine, cleanup
}

func TestDualClientIsolationOverMCP(t *testing.T) {
	clientA, _, stopA := startAdapter(t, domain.ClientA)
	defer stopA()
	clientB, _, stopB := startAdapter(t, domain.ClientB)
	defer stopB()

	listA := clientA.tool("devices_list", nil)
	listB := clientB.tool("devices_list", nil)
	if !listA.OK || !listB.OK {
		t.Fatalf("devices_list must succeed: %+v %+v", listA, listB)
	}
	devicesA := listA.Data["devices"].([]any)
	devicesB := listB.Data["devices"].([]any)
	if len(devicesA) != 2 || len(devicesB) != 1 {
		t.Fatalf("unexpected visibility: %d for client-a and %d for client-b", len(devicesA), len(devicesB))
	}

	denied := clientA.tool("disk_usage", map[string]any{"device_id": "dev-demo-2"})
	if denied.OK || denied.ResultCode != domain.ResultDeniedNotAuthorized {
		t.Fatalf("client-a must not reach the device of client-b: %+v", denied)
	}
	allowed := clientB.tool("disk_usage", map[string]any{"device_id": "dev-demo-2"})
	if !allowed.OK {
		t.Fatalf("client-b must reach its own device: %+v", allowed)
	}
}

func TestSingleUseApprovalOverMCP(t *testing.T) {
	client, engine, stop := startAdapter(t, domain.ClientA)
	defer stop()

	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}

	pending := client.tool("service_health", args)
	if pending.ResultCode != domain.ResultApprovalPending || pending.RequestID == "" {
		t.Fatalf("expected a pending approval, got %+v", pending)
	}
	// The operator approves on the console side, never over the MCP channel.
	if _, err := engine.Approve(pending.RequestID); err != nil {
		t.Fatalf("operator approve: %v", err)
	}

	allowed := client.tool("service_health", args)
	if !allowed.OK {
		t.Fatalf("the approved call must run: %+v", allowed)
	}

	replay := client.tool("service_health", args)
	if replay.OK || replay.ResultCode != domain.ResultDeniedApprovalReplay {
		t.Fatalf("a one-time approval must not be replayable: %+v", replay)
	}

	if _, err := engine.RevokeGrant(domain.ClientA, "dev-demo-1"); err != nil {
		t.Fatalf("operator revoke: %v", err)
	}
	afterRevoke := client.tool("disk_usage", map[string]any{"device_id": "dev-demo-1"})
	if afterRevoke.OK || afterRevoke.ResultCode != domain.ResultDeniedGrantRevoked {
		t.Fatalf("a revoked grant must block the call: %+v", afterRevoke)
	}
}

func TestEmergencyStopOverMCP(t *testing.T) {
	client, engine, stop := startAdapter(t, domain.ClientA)
	defer stop()

	if err := engine.EngageEmergencyStop(); err != nil {
		t.Fatalf("operator engage: %v", err)
	}
	blocked := client.tool("devices_list", nil)
	if blocked.OK || blocked.ResultCode != domain.ResultBlockedEmergencyStop {
		t.Fatalf("emergency stop must block new calls: %+v", blocked)
	}
	if err := engine.ResetEmergencyStop(); err != nil {
		t.Fatalf("operator release: %v", err)
	}
	after := client.tool("devices_list", nil)
	if !after.OK {
		t.Fatalf("calls must work after the release: %+v", after)
	}
}

func TestAuditRecordsEveryMCPCall(t *testing.T) {
	client, engine, stop := startAdapter(t, domain.ClientA)
	defer stop()

	client.tool("devices_list", nil)
	client.tool("disk_usage", map[string]any{"device_id": "dev-demo-2"})

	events := engine.AuditEvents()
	if len(events) < 2 {
		t.Fatalf("expected at least two audit events, got %d", len(events))
	}
	encoded, _ := json.Marshal(events)
	if strings.Contains(string(encoded), "192.0.2.10") {
		t.Fatalf("audit leaked a network address: %s", encoded)
	}
}

type console struct {
	t      *testing.T
	base   string
	token  string
	client *http.Client
	stop   func()
}

func startConsole(t *testing.T) *console {
	t.Helper()
	return startConsoleWithEngine(t, newEngine(t))
}

func startConsoleWithEngine(t *testing.T, engine *demo.Engine) *console {
	t.Helper()
	assets, err := webui.Assets()
	if err != nil {
		t.Fatalf("assets: %v", err)
	}
	srv, err := server.New(server.Config{
		Addr:     "127.0.0.1:0",
		Engine:   engine,
		Keyring:  keyring.Status{Backend: "none", DemoOnly: true, Reason: "acceptance test"},
		Web:      assets,
		WebBuilt: webui.Built(),
	})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, listener) }()

	c := &console{
		t:      t,
		base:   "http://" + listener.Addr().String(),
		token:  srv.Token(),
		client: &http.Client{Timeout: 5 * time.Second},
	}
	c.stop = func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the console did not shut down")
		}
	}
	return c
}

func (c *console) do(method, path string, body any, withToken bool) *http.Response {
	c.t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			c.t.Fatalf("marshal: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		c.t.Fatalf("request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if withToken {
		req.Header.Set(server.CSRFHeader, c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatalf("do: %v", err)
	}
	return resp
}

func (c *console) json(resp *http.Response) map[string]any {
	c.t.Helper()
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(payload, &out); err != nil {
		c.t.Fatalf("decode %q: %v", payload, err)
	}
	return out
}

// The MCP channel carries the four read-only tools and nothing else: every
// management method is refused with method not found, and the engine state is
// unchanged.
func TestMCPRefusesEveryManagementMethod(t *testing.T) {
	client, engine, stop := startAdapter(t, domain.ClientA)
	defer stop()

	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	pending := client.tool("service_health", args)
	if pending.RequestID == "" {
		t.Fatal("the walkthrough needs a pending request")
	}

	methods := []string{
		"demo/approve", "demo/deny", "demo/revoke", "demo/emergency_stop",
		"demo/request", "demo/approvals", "demo/audit", "demo/status",
	}
	for _, method := range methods {
		response := client.raw(method, map[string]any{
			"requestId": pending.RequestID,
			"deviceId":  "dev-demo-1",
			"engage":    true,
			"args":      map[string]any{"service": "demo-agent"},
		})
		errObj, ok := response["error"].(map[string]any)
		if !ok {
			t.Fatalf("%s must be refused, got %v", method, response)
		}
		if code, _ := errObj["code"].(float64); int(code) != mcp.CodeMethodNotFound {
			t.Fatalf("%s must be refused with method not found, got %v", method, errObj)
		}
	}

	if engine.EmergencyStopActive() {
		t.Fatal("a refused method must not engage the emergency stop")
	}
	if approvals := engine.Approvals(); len(approvals) != 1 || approvals[0].Decision != domain.DecisionPending {
		t.Fatalf("a refused method must not create or decide a request: %+v", approvals)
	}
	for _, grant := range engine.Grants() {
		if grant.Client == domain.ClientA && grant.DeviceID == "dev-demo-1" && grant.Revoked {
			t.Fatal("a refused method must not revoke a grant")
		}
	}
}

func TestConsoleRevokeVoidsPendingApproval(t *testing.T) {
	engine := newEngine(t)
	c := startConsoleWithEngine(t, engine)
	defer c.stop()

	created := c.do(http.MethodPost, "/api/approvals", map[string]any{
		"client":   "client-a",
		"deviceId": "dev-demo-1",
		"action":   "service_health",
		"args":     map[string]any{"service": "demo-agent"},
	}, true)
	if created.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", created.StatusCode)
	}
	requestID := c.json(created)["approval"].(map[string]any)["requestId"].(string)

	revoked := c.do(http.MethodPost, "/api/grants/revoke", map[string]any{
		"client": "client-a", "deviceId": "dev-demo-1",
	}, true)
	if revoked.StatusCode != http.StatusOK {
		t.Fatalf("revoke failed with %d", revoked.StatusCode)
	}
	revoked.Body.Close()

	for _, approval := range engine.Approvals() {
		if approval.RequestID == requestID && !approval.Canceled() {
			t.Fatalf("revoking must void the pending request: %+v", approval)
		}
	}

	// The voided request can no longer be approved from the console either.
	late := c.do(http.MethodPost, "/api/approvals/"+requestID+"/approve", map[string]any{}, true)
	late.Body.Close()
	if late.StatusCode != http.StatusConflict {
		t.Fatalf("a voided request must not be approvable, got %d", late.StatusCode)
	}

	res := engine.Call(domain.ClientA, domain.ActionServiceHealth, map[string]any{
		"device_id": "dev-demo-1", "service": "demo-agent",
	})
	if res.OK || res.ResultCode != domain.ResultDeniedGrantRevoked {
		t.Fatalf("the revoked grant must block the call: %+v", res)
	}
}

func TestConsoleEmergencyStopVoidsApprovals(t *testing.T) {
	engine := newEngine(t)
	c := startConsoleWithEngine(t, engine)
	defer c.stop()

	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	pending := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if _, err := engine.Approve(pending.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}

	stop := c.do(http.MethodPost, "/api/emergency-stop", map[string]any{}, true)
	if stop.StatusCode != http.StatusOK {
		t.Fatalf("emergency stop failed with %d", stop.StatusCode)
	}
	stop.Body.Close()

	for _, approval := range engine.Approvals() {
		if !approval.Canceled() {
			t.Fatalf("the emergency stop must void every unused approval: %+v", approval)
		}
	}

	reset := c.do(http.MethodPost, "/api/emergency-stop/reset", map[string]any{}, true)
	if reset.StatusCode != http.StatusOK {
		t.Fatalf("reset failed with %d", reset.StatusCode)
	}
	reset.Body.Close()

	res := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if res.OK {
		t.Fatalf("an approval voided by the emergency stop must never be consumed: %+v", res)
	}
	if res.RequestID == pending.RequestID {
		t.Fatal("the voided approval must not be reused")
	}
}

func TestConsoleRefusesAnotherLoopbackPortOrigin(t *testing.T) {
	c := startConsole(t)
	defer c.stop()

	req, err := http.NewRequest(http.MethodGet, c.base+"/api/devices", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	// Another page on the same machine, but on another port: a different origin.
	req.Header.Set("Origin", "http://127.0.0.1:1")
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for another loopback port, got %d", resp.StatusCode)
	}

	same, err := http.NewRequest(http.MethodGet, c.base+"/api/devices", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	same.Header.Set("Origin", c.base)
	sameResp, err := c.client.Do(same)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	sameResp.Body.Close()
	if sameResp.StatusCode != http.StatusOK {
		t.Fatalf("the console must answer its own origin, got %d", sameResp.StatusCode)
	}
}
func TestConsoleEndToEndOverLoopback(t *testing.T) {
	c := startConsole(t)
	defer c.stop()

	session := c.json(c.do(http.MethodGet, "/api/session", nil, false))
	if session["csrfToken"] != c.token || session["mode"] != "demo" {
		t.Fatalf("unexpected session: %v", session)
	}

	status := c.json(c.do(http.MethodGet, "/api/status", nil, false))
	for _, key := range []string{"networkProbing", "sshKeysRead", "externalModelCall"} {
		if status[key] != false {
			t.Fatalf("%s must be false in demo mode", key)
		}
	}

	devices := c.json(c.do(http.MethodGet, "/api/devices", nil, false))
	list := devices["devices"].([]any)
	if len(list) != 3 {
		t.Fatalf("expected 3 demo devices, got %d", len(list))
	}

	created := c.do(http.MethodPost, "/api/approvals", map[string]any{
		"client":   "client-a",
		"deviceId": "dev-demo-1",
		"action":   "service_health",
		"args":     map[string]any{"service": "demo-agent"},
	}, true)
	if created.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", created.StatusCode)
	}
	approval := c.json(created)["approval"].(map[string]any)
	requestID := approval["requestId"].(string)

	approved := c.do(http.MethodPost, "/api/approvals/"+requestID+"/approve", map[string]any{}, true)
	if approved.StatusCode != http.StatusOK {
		t.Fatalf("approve failed with %d", approved.StatusCode)
	}
	approved.Body.Close()

	stop := c.do(http.MethodPost, "/api/emergency-stop", map[string]any{}, true)
	if stop.StatusCode != http.StatusOK {
		t.Fatalf("emergency stop failed with %d", stop.StatusCode)
	}
	stop.Body.Close()

	statusAfter := c.json(c.do(http.MethodGet, "/api/status", nil, false))
	if statusAfter["emergencyStop"] != true {
		t.Fatal("the console must report the engaged emergency stop")
	}

	audit := c.json(c.do(http.MethodGet, "/api/audit", nil, false))
	encoded, _ := json.Marshal(audit["events"])
	for _, forbidden := range []string{"192.0.2.10", "demo-node-1.example"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("audit leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestConsoleRefusesCrossOriginAndMissingToken(t *testing.T) {
	c := startConsole(t)
	defer c.stop()

	req, err := http.NewRequest(http.MethodGet, c.base+"/api/devices", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Origin", "http://evil.example")
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for a cross origin request, got %d", resp.StatusCode)
	}

	noToken := c.do(http.MethodPost, "/api/emergency-stop", map[string]any{}, false)
	noToken.Body.Close()
	if noToken.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without a token, got %d", noToken.StatusCode)
	}
}

func TestConsoleServesTheConsolePage(t *testing.T) {
	c := startConsole(t)
	defer c.stop()

	resp := c.do(http.MethodGet, "/", nil, false)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if !strings.Contains(strings.ToLower(string(body)), "hometower") {
		t.Fatalf("unexpected page: %s", body)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("the console page must carry security headers")
	}
}
