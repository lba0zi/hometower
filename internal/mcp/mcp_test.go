package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/demo"
	"github.com/lba0zi/hometower/internal/domain"
)

func newServer(t *testing.T, client domain.ClientID) (*Server, *demo.Engine) {
	t.Helper()
	engine, err := demo.NewEngine()
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return New(engine, client), engine
}

func mustJSON(v any) []byte {
	encoded, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return encoded
}

func request(method string, id int, params any) Request {
	req := Request{JSONRPC: "2.0", Method: method}
	if id >= 0 {
		req.ID = json.RawMessage(mustJSON(id))
	}
	if params != nil {
		req.Params = mustJSON(params)
	}
	return req
}

func callResult(t *testing.T, resp *Response) demo.CallResult {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", resp.Error)
	}
	payload := resp.Result.(map[string]any)
	content := payload["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	var out demo.CallResult
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode tool result: %v", err)
	}
	return out
}

func isError(t *testing.T, resp *Response) bool {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", resp.Error)
	}
	return resp.Result.(map[string]any)["isError"].(bool)
}

func TestInitialize(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	resp := srv.Handle(request("initialize", 1, map[string]any{
		"protocolVersion": ProtocolVersion,
		"clientInfo":      map[string]any{"name": "test", "version": "0"},
	}))
	if resp.Error != nil {
		t.Fatalf("initialize failed: %+v", resp.Error)
	}
	payload := resp.Result.(map[string]any)
	if payload["protocolVersion"] != ProtocolVersion {
		t.Fatalf("unexpected protocol version %v", payload["protocolVersion"])
	}
	info := payload["serverInfo"].(map[string]any)
	if info["name"] != ServerName {
		t.Fatalf("unexpected server name %v", info["name"])
	}
}

func TestPing(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	resp := srv.Handle(request("ping", 1, nil))
	if resp.Error != nil {
		t.Fatalf("ping failed: %+v", resp.Error)
	}
}

func TestToolsListExposesFourFixedContracts(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	resp := srv.Handle(request("tools/list", 2, nil))
	tools := resp.Result.(map[string]any)["tools"].([]Tool)
	if len(tools) != 4 {
		t.Fatalf("expected 4 tools, got %d", len(tools))
	}
	want := map[string]bool{"devices_list": false, "device_profile": false, "disk_usage": false, "service_health": false}
	for _, tool := range tools {
		if _, ok := want[tool.Name]; !ok {
			t.Fatalf("unexpected tool %q", tool.Name)
		}
		want[tool.Name] = true
		if tool.InputSchema["type"] != "object" {
			t.Fatalf("tool %q must use an object schema", tool.Name)
		}
		if tool.InputSchema["additionalProperties"] != false {
			t.Fatalf("tool %q must reject unknown arguments", tool.Name)
		}
	}
	for name, seen := range want {
		if !seen {
			t.Fatalf("tool %q missing", name)
		}
	}
}

func TestUnknownToolIsAProtocolError(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	resp := srv.Handle(request("tools/call", 3, map[string]any{"name": "reboot", "arguments": map[string]any{}}))
	if resp.Error == nil || resp.Error.Code != CodeInvalidParams {
		t.Fatalf("expected an invalid params error, got %+v", resp)
	}
}

func TestUnknownArgumentIsRejected(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	resp := srv.Handle(request("tools/call", 4, map[string]any{
		"name":      "disk_usage",
		"arguments": map[string]any{"device_id": "dev-demo-1", "sudo": "true"},
	}))
	res := callResult(t, resp)
	if res.OK || res.ResultCode != domain.ResultInvalidArgs {
		t.Fatalf("an unknown argument must be rejected, got %+v", res)
	}
}

func TestUnknownMethod(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	resp := srv.Handle(request("resources/list", 4, nil))
	if resp.Error == nil || resp.Error.Code != CodeMethodNotFound {
		t.Fatalf("expected method not found, got %+v", resp)
	}
}

// The MCP channel must never carry a management method: approvals, grants,
// the emergency stop and the console state belong to the operator console.
func TestManagementMethodsAreRefused(t *testing.T) {
	srv, engine := newServer(t, domain.ClientA)
	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	pending := callResult(t, srv.Handle(request("tools/call", 1, map[string]any{"name": "service_health", "arguments": args})))
	if pending.RequestID == "" {
		t.Fatal("the walkthrough needs a pending request")
	}

	cases := []struct {
		method string
		params any
	}{
		{"demo/approve", map[string]any{"requestId": pending.RequestID}},
		{"demo/deny", map[string]any{"requestId": pending.RequestID}},
		{"demo/revoke", map[string]any{"deviceId": "dev-demo-1"}},
		{"demo/emergency_stop", map[string]any{"engage": true}},
		{"demo/request", map[string]any{"deviceId": "dev-demo-1", "args": map[string]any{"service": "demo-agent"}}},
		{"demo/approvals", nil},
		{"demo/audit", nil},
		{"demo/status", nil},
		{"admin/approve", map[string]any{"requestId": pending.RequestID}},
	}
	for i, tc := range cases {
		resp := srv.Handle(request(tc.method, 100+i, tc.params))
		if resp == nil || resp.Error == nil || resp.Error.Code != CodeMethodNotFound {
			t.Fatalf("%s must be refused with method not found, got %+v", tc.method, resp)
		}
	}

	// Nothing may have happened on the engine either.
	if engine.EmergencyStopActive() {
		t.Fatal("a refused method must not engage the emergency stop")
	}
	for _, approval := range engine.Approvals() {
		if approval.Decision != domain.DecisionPending {
			t.Fatalf("a refused method must not decide a request: %+v", approval)
		}
	}
	for _, grant := range engine.Grants() {
		if grant.Client == domain.ClientA && grant.DeviceID == "dev-demo-1" && grant.Revoked {
			t.Fatal("a refused method must not revoke a grant")
		}
	}
	if len(engine.Approvals()) != 1 {
		t.Fatalf("a refused method must not open a new request, got %d", len(engine.Approvals()))
	}
}

func TestNotificationHasNoResponse(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	if resp := srv.Handle(Request{JSONRPC: "2.0", Method: "notifications/initialized"}); resp != nil {
		t.Fatalf("a notification must not produce a response: %+v", resp)
	}
	if resp := srv.Handle(request("notifications/initialized", -1, nil)); resp != nil {
		t.Fatalf("notifications/initialized must stay silent: %+v", resp)
	}
}

func TestManagementNotificationIsRefused(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	resp := srv.Handle(request("demo/approve", -1, map[string]any{"requestId": "apr-000001"}))
	if resp == nil || resp.Error == nil || resp.Error.Code != CodeMethodNotFound {
		t.Fatalf("a management method must be refused even without an id, got %+v", resp)
	}
}

func TestInvalidJSONRPCVersion(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	resp := srv.Handle(Request{JSONRPC: "1.0", ID: json.RawMessage("1"), Method: "ping"})
	if resp.Error == nil || resp.Error.Code != CodeInvalidRequest {
		t.Fatalf("expected an invalid request error, got %+v", resp)
	}
}

func TestDevicesListIsolatesClients(t *testing.T) {
	a, _ := newServer(t, domain.ClientA)
	b, _ := newServer(t, domain.ClientB)

	resA := callResult(t, a.Handle(request("tools/call", 1, map[string]any{"name": "devices_list"})))
	resB := callResult(t, b.Handle(request("tools/call", 2, map[string]any{"name": "devices_list"})))
	if !resA.OK || !resB.OK {
		t.Fatalf("devices_list must succeed: %+v %+v", resA, resB)
	}
	devicesA := resA.Data["devices"].([]any)
	devicesB := resB.Data["devices"].([]any)
	if len(devicesA) != 2 || len(devicesB) != 1 {
		t.Fatalf("unexpected visibility: %d and %d", len(devicesA), len(devicesB))
	}
	for _, raw := range devicesA {
		entry := raw.(map[string]any)
		if entry["deviceId"] == "dev-demo-2" {
			t.Fatal("client-a must not see client-b's device")
		}
	}
}

func TestUnauthorizedDeviceIsDenied(t *testing.T) {
	a, _ := newServer(t, domain.ClientA)
	resp := a.Handle(request("tools/call", 1, map[string]any{
		"name":      "disk_usage",
		"arguments": map[string]any{"device_id": "dev-demo-2"},
	}))
	if !isError(t, resp) {
		t.Fatal("an unauthorized call must be an error result")
	}
	res := callResult(t, resp)
	if res.ResultCode != domain.ResultDeniedNotAuthorized {
		t.Fatalf("unexpected result code %q", res.ResultCode)
	}
}

// The operator decisions below are taken on the engine directly, which is
// what the loopback console does. The MCP channel only ever carries the four
// read-only tools.
func TestServiceHealthApprovalReplayAndRevoke(t *testing.T) {
	srv, engine := newServer(t, domain.ClientA)
	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	call := func(id int) *Response {
		return srv.Handle(request("tools/call", id, map[string]any{"name": "service_health", "arguments": args}))
	}

	pending := callResult(t, call(1))
	if pending.ResultCode != domain.ResultApprovalPending || pending.RequestID == "" {
		t.Fatalf("expected a pending approval, got %+v", pending)
	}

	if _, err := engine.Approve(pending.RequestID); err != nil {
		t.Fatalf("operator approve: %v", err)
	}

	ok := callResult(t, call(3))
	if !ok.OK || ok.ResultCode != domain.ResultOK {
		t.Fatalf("approved call must run: %+v", ok)
	}

	replay := callResult(t, call(4))
	if replay.OK || replay.ResultCode != domain.ResultDeniedApprovalReplay {
		t.Fatalf("a consumed approval must not be replayable: %+v", replay)
	}

	second := callResult(t, srv.Handle(request("tools/call", 5, map[string]any{
		"name": "service_health", "arguments": map[string]any{"device_id": "dev-demo-1", "service": "demo-indexer"},
	})))
	if second.RequestID == pending.RequestID {
		t.Fatal("different arguments must need their own approval")
	}

	if _, err := engine.RevokeGrant(domain.ClientA, "dev-demo-1"); err != nil {
		t.Fatalf("operator revoke: %v", err)
	}
	afterRevoke := callResult(t, call(7))
	if afterRevoke.OK || afterRevoke.ResultCode != domain.ResultDeniedGrantRevoked {
		t.Fatalf("a revoked grant must block the call: %+v", afterRevoke)
	}
}

func TestOperatorOpensAFreshApproval(t *testing.T) {
	srv, engine := newServer(t, domain.ClientA)
	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}

	first := callResult(t, srv.Handle(request("tools/call", 1, map[string]any{"name": "service_health", "arguments": args})))
	if _, err := engine.Deny(first.RequestID); err != nil {
		t.Fatalf("operator deny: %v", err)
	}

	opened, err := engine.CreateApprovalRequest(domain.ClientA, "dev-demo-1", domain.ActionServiceHealth, args)
	if err != nil {
		t.Fatalf("operator request: %v", err)
	}
	if opened.RequestID == first.RequestID {
		t.Fatal("a fresh request must get a new identifier")
	}
	if opened.Decision != domain.DecisionPending {
		t.Fatalf("expected a pending request, got %q", opened.Decision)
	}

	if _, err := engine.Approve(opened.RequestID); err != nil {
		t.Fatalf("operator approve: %v", err)
	}
	res := callResult(t, srv.Handle(request("tools/call", 5, map[string]any{"name": "service_health", "arguments": args})))
	if !res.OK {
		t.Fatalf("the fresh approval must authorize the call: %+v", res)
	}
}

func TestDeniedApprovalBlocks(t *testing.T) {
	srv, engine := newServer(t, domain.ClientA)
	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	pending := callResult(t, srv.Handle(request("tools/call", 1, map[string]any{"name": "service_health", "arguments": args})))
	if _, err := engine.Deny(pending.RequestID); err != nil {
		t.Fatalf("operator deny: %v", err)
	}
	res := callResult(t, srv.Handle(request("tools/call", 3, map[string]any{"name": "service_health", "arguments": args})))
	if res.OK || res.ResultCode != domain.ResultDeniedApprovalDenied {
		t.Fatalf("expected denied_approval_denied, got %+v", res)
	}
}

func TestEmergencyStopBlocksCalls(t *testing.T) {
	srv, engine := newServer(t, domain.ClientA)
	if err := engine.EngageEmergencyStop(); err != nil {
		t.Fatalf("operator engage: %v", err)
	}
	res := callResult(t, srv.Handle(request("tools/call", 2, map[string]any{
		"name": "disk_usage", "arguments": map[string]any{"device_id": "dev-demo-1"},
	})))
	if res.OK || res.ResultCode != domain.ResultBlockedEmergencyStop {
		t.Fatalf("expected blocked_emergency_stop, got %+v", res)
	}
	if err := engine.ResetEmergencyStop(); err != nil {
		t.Fatalf("operator release: %v", err)
	}
	res = callResult(t, srv.Handle(request("tools/call", 4, map[string]any{
		"name": "disk_usage", "arguments": map[string]any{"device_id": "dev-demo-1"},
	})))
	if !res.OK {
		t.Fatalf("calls must work after the release: %+v", res)
	}
}

func TestEveryCallIsAudited(t *testing.T) {
	srv, engine := newServer(t, domain.ClientA)
	srv.Handle(request("tools/call", 1, map[string]any{"name": "devices_list"}))
	srv.Handle(request("tools/call", 2, map[string]any{
		"name": "disk_usage", "arguments": map[string]any{"device_id": "dev-demo-2"},
	}))
	events := engine.AuditEvents()
	if len(events) < 2 {
		t.Fatalf("expected at least two audit events, got %d", len(events))
	}
	for _, event := range events {
		if event.ClientCode != "client-a" {
			t.Fatalf("unexpected client code %q", event.ClientCode)
		}
		if strings.Contains(event.Note, "192.0.2") {
			t.Fatalf("audit leaked an address: %+v", event)
		}
	}
}

func TestServeRoundTrip(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	messages := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"devices_list"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"demo/approve","params":{"requestId":"apr-000001"}}`,
		"not json",
	}
	input := bytes.NewBufferString(strings.Join(messages, "\n") + "\n")

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), input, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d: %s", len(lines), out.String())
	}
	var refused Response
	if err := json.Unmarshal([]byte(lines[3]), &refused); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if refused.Error == nil || refused.Error.Code != CodeMethodNotFound {
		t.Fatalf("demo/approve over stdio must be refused, got %+v", refused)
	}
	var parseErr Response
	if err := json.Unmarshal([]byte(lines[4]), &parseErr); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if parseErr.Error == nil || parseErr.Error.Code != CodeParseError {
		t.Fatalf("expected a parse error, got %+v", parseErr)
	}
}

func TestServeStopsOnContextCancel(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := srv.Serve(ctx, bytes.NewBufferString(""), &bytes.Buffer{}); err != nil {
		t.Fatalf("Serve must return nil on a cancelled context, got %v", err)
	}
}

func TestToolResultNeverCarriesAddresses(t *testing.T) {
	srv, _ := newServer(t, domain.ClientA)
	resp := srv.Handle(request("tools/call", 1, map[string]any{
		"name": "device_profile", "arguments": map[string]any{"device_id": "dev-demo-1"},
	}))
	raw := mustJSON(resp.Result)
	for _, forbidden := range []string{"192.0.2.10", "hostKey", "private"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("tool result leaked %q: %s", forbidden, raw)
		}
	}
}
