package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

// privacyMarkers builds the synthetic sensitive markers at runtime so the
// repository itself never contains a literal personal path.
func privacyMarkers() []string {
	backslash := string([]byte{92})
	return []string{
		strings.Join([]string{"192", "0", "2", "55"}, "."),
		"fd12::7",
		strings.Join([]string{"aa", "bb", "cc", "dd", "ee", "ff"}, "-"),
		"C:" + backslash + "Users" + backslash + "alice" + backslash + "secret",
		strings.Join([]string{"", "home", "alice"}, "/"),
		"//alice@nas/share",
		"SHA256:" + "abcdef0123456789",
	}
}

type privacyBackend struct {
	payload string
}

func (b privacyBackend) Call(_ domain.ClientID, action domain.Action, args map[string]any) domain.CallResult {
	res := domain.CallResult{OK: true, Action: action, Client: "cli-test", ResultCode: domain.ResultOK}
	if _, err := domain.NormalizeArgs(action, args); err != nil {
		res.OK = false
		res.ResultCode = domain.ResultInvalidArgs
		res.Decision = domain.AuditDecisionDenied
		res.Message = err.Error()
		return res
	}
	if action == domain.ActionServiceHealth {
		if value, ok := args["approval_request_id"].(string); ok && value == "fail" {
			return domain.CallResult{
				OK: false, Action: action, Client: "cli-test",
				ResultCode: domain.ResultError, Decision: domain.AuditDecisionFailed,
				Message: "failed on " + b.payload,
				Data:    map[string]any{"detail": b.payload},
			}
		}
	}
	p := b.payload
	switch action {
	case domain.ActionDevicesList:
		res.Data = map[string]any{"devices": []any{map[string]any{
			"deviceId": "dev-1", "code": "node-1", "alias": p, "platform": p,
			"adoption": "managed", "reachability": "online", "actions": []any{"devices_list"},
		}}}
	case domain.ActionDeviceProfile:
		res.Data = map[string]any{"device": map[string]any{
			"deviceId": "dev-1", "code": "node-1", "alias": p, "platform": p,
			"adoption": "managed", "reachability": "online", "actions": []any{"devices_list"},
		}}
	case domain.ActionSystemHealth:
		res.Data = map[string]any{"health": map[string]any{"cpuCount": 4, "sampleSeconds": 1, "private": p, "interfaces": []any{map[string]any{"index": 2, "name": p}}}}
	case domain.ActionDiskUsage:
		res.Data = map[string]any{
			"deviceId": "dev-1", "code": "node-1",
			"volumes": []any{
				map[string]any{"mount": p, "filesystem": p, "totalBytes": 100, "usedBytes": 10, "usedPercent": 10},
				map[string]any{"mount": "/", "filesystem": b.payload, "totalBytes": 100, "usedBytes": 10, "usedPercent": 10},
			},
		}
	case domain.ActionServiceHealth:
		res.Data = map[string]any{
			"deviceId": "dev-1", "code": "node-1",
			"service": map[string]any{
				"name": p, "state": "active", "enabled": true, "detail": p,
			},
		}
	case domain.ActionDiscoveredDevices:
		res.Data = map[string]any{"devices": []any{map[string]any{
			"lead_ref": "ref-0123456789abcdef01234567", "device_name": p, "vendor": p,
			"device_kind": p, "os_hint": p, "protocol_hint": p, "services": []any{p},
			"ssh_open": true, "adb_open": false, "randomized_mac": false, "onboarding_status": p,
		}}}
	case domain.ActionOnboardingGuide:
		res.Data = map[string]any{
			"device_name": p, "vendor": p, "os_hint": p, "protocol_hint": p,
			"summary": p, "prerequisites": []any{p}, "console_steps": []any{p},
		}
	case domain.ActionRequestOnboarding:
		res.Data = map[string]any{
			"proposal_id": "prop-0123456789abcdef", "status": p,
			"device_name": p, "vendor": p, "os_hint": p, "protocol_hint": p,
			"expires_at": "2026-12-18T12:15:00Z", "next_step": p,
		}
	}
	return res
}

func assertNoMarkers(t *testing.T, label string, payload []byte, markers []string) {
	t.Helper()
	for _, marker := range markers {
		if strings.Contains(string(payload), marker) {
			t.Fatalf("%s leaked marker %q: %s", label, marker, payload)
		}
	}
}

func callPayload(t *testing.T, srv *Server, name string, args map[string]any) (map[string]any, []byte) {
	t.Helper()
	resp := srv.Handle(Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "tools/call",
		Params:  mustJSON(map[string]any{"name": name, "arguments": args}),
	})
	encoded, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	if resp.Error != nil {
		return map[string]any{"error": resp.Error.Message}, encoded
	}
	result := resp.Result.(map[string]any)
	content := result["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	decoded := map[string]any{}
	if err := json.Unmarshal([]byte(text), &decoded); err != nil {
		t.Fatalf("decode %s payload: %v", name, err)
	}
	return decoded, encoded
}

func TestAllLocalMCPToolsAndErrorsNeverLeakSensitiveMarkers(t *testing.T) {
	markers := privacyMarkers()
	payload := strings.Join(markers, " ")
	srv := NewLocal(privacyBackend{payload: payload})
	if len(srv.Tools()) != 35 {
		t.Fatalf("local mode must expose 35 tools, got %d", len(srv.Tools()))
	}
	argsByTool := map[string]map[string]any{"request_access": {"device_id": "dev-1", "operation": "disk_usage"}, "access_status": {"request_id": "access-xyz"}, "command_run": {"device_id": "dev-1", "command_id": "status"}, "config_update": {"device_id": "dev-1", "file_ref": "file-123456", "content": "abc"}, "change_status": {"request_id": "chg-1234"},
		string(domain.ActionDevicesList):       {},
		string(domain.ActionDeviceProfile):     {"device_id": "dev-1"},
		string(domain.ActionDiskUsage):         {"device_id": "dev-1"},
		string(domain.ActionSystemHealth):      {"device_id": "dev-1"},
		string(domain.ActionServiceHealth):     {"device_id": "dev-1", "service": "demo-agent"},
		string(domain.ActionDiscoveredDevices): {},
		string(domain.ActionOnboardingGuide):   {"os_family": "linux"},
		string(domain.ActionRequestOnboarding): {
			"lead_ref": "ref-0123456789abcdef01234567", "suggested_username": "hometower",
		},
		"resource_history":  {"device_id": "dev-1"},
		"network_status":    {"device_id": "dev-1"},
		"alerts_list":       {"device_id": "dev-1"},
		"services_list":     {"device_id": "dev-1"},
		"file_upload":       {"device_id": "dev-1", "name": "sample.txt", "content": "demo"},
		"file_delete":       {"device_id": "dev-1", "name": "sample.txt"},
		"file_restore":      {"device_id": "dev-1", "name": "sample.txt"},
		"service_control":   {"device_id": "dev-1", "service": "demo-agent", "operation": "restart"},
		"process_terminate": {"device_id": "dev-1", "process_handle": "handle"},
		"directory_list":    {"device_id": "dev-1"},
		"device_hardware":   {"device_id": "dev-1"},
		"system_logs":       {"device_id": "dev-1"},
		"processes_list":    {"device_id": "dev-1"},
		"task_create":       {"device_id": "dev-1", "operation": "system_health"}, "task_cancel": {"task_id": "task-1"}, "task_status": {"task_id": "task-1"},
		string(domain.ActionCapabilities):    {"device_id": "dev-1"},
		string(domain.ActionApprovalStatus):  {"request_id": "req-1"},
		string(domain.ActionCommandList):     {"device_id": "dev-1"},
		string(domain.ActionConnectionCheck): {},
		string(domain.ActionFileRead):        {"device_id": "dev-1", "file_ref": "file-0123456789ab"},
		string(domain.ActionFileDownload):    {"device_id": "dev-1", "file_ref": "file-0123456789ab"},
	}
	for _, tool := range srv.Tools() {
		decoded, encoded := callPayload(t, srv, tool.Name, argsByTool[tool.Name])
		assertNoMarkers(t, tool.Name, encoded, markers)
		data, _ := decoded["data"].(map[string]any)
		switch tool.Name {
		case string(domain.ActionDevicesList):
			devices := data["devices"].([]any)
			entry := devices[0].(map[string]any)
			if entry["alias"] != "node-1" {
				t.Fatalf("an unsafe alias must fall back to the device code: %v", entry["alias"])
			}
		case string(domain.ActionDeviceProfile):
			device := data["device"].(map[string]any)
			if device["alias"] != "node-1" {
				t.Fatalf("an unsafe profile alias must fall back to the device code: %v", device["alias"])
			}
		case string(domain.ActionDiskUsage):
			volumes := data["volumes"].([]any)
			for _, item := range volumes {
				volume := item.(map[string]any)
				fs, _ := volume["filesystem"].(string)
				switch fs {
				case "local-disk", "network-share", "virtual-fs", "block-device":
				default:
					t.Fatalf("filesystem is not a closed safe class: %q", fs)
				}
			}
			first := volumes[0].(map[string]any)
			if first["mount"] != "custom-mount-1" || first["filesystem"] != "network-share" {
				t.Fatalf("unsafe mount/filesystem must be projected to an opaque handle: %v", first)
			}
			second := volumes[1].(map[string]any)
			if second["mount"] != "/" || second["filesystem"] != "network-share" {
				t.Fatalf("standard root is kept while filesystem is classified: %v", second)
			}
		case string(domain.ActionServiceHealth):
			service := data["service"].(map[string]any)
			if _, exists := service["detail"]; exists {
				t.Fatalf("free-form service detail must be omitted: %v", service)
			}
			if service["state"] != "active" || service["healthy"] != true {
				t.Fatalf("unexpected projected service: %v", service)
			}
		}
	}

	// Unknown tool names and unknown argument keys must not echo the caller's
	// arbitrary marker in the JSON-RPC or tool error response.
	marker := markers[0] + "-arbitrary-tool"
	_, encoded := callPayload(t, srv, marker, nil)
	assertNoMarkers(t, "unknown-tool", encoded, markers)
	_, encoded = callPayload(t, srv, string(domain.ActionDevicesList), map[string]any{marker: "true"})
	assertNoMarkers(t, "unknown-argument", encoded, markers)

	// A backend error response is sanitized as well.
	_, encoded = callPayload(t, srv, string(domain.ActionServiceHealth), map[string]any{
		"device_id": "dev-1", "service": "demo-agent", "approval_request_id": "fail",
	})
	assertNoMarkers(t, "tool-error", encoded, markers)
}

func TestFileAndChangeProjectionsExcludePrivateFields(t *testing.T) {
	type row = map[string]any
	file := row{"fileRef": "file-abcdef", "label": "Display", "canPropose": true, "path": "private-marker"}
	device := row{"files": []any{file, nil, row{}}, "operations": []any{row{"action": "config_update", "approvalRequired": true, "available": true, "internal": "private-marker"}, nil}}
	for _, tc := range []struct {
		action domain.Action
		data   row
		want   string
	}{
		{domain.ActionDeviceProfile, row{"device": device}, "file-abcdef"},
		{domain.ActionConnectionCheck, row{"devices": []any{device, nil}, "checks": []any{nil, row{"ok": true, "name": "test", "other": "private-marker"}}}, "config_update"},
		{domain.ActionFileRead, row{"content": "display", "path": "private-marker", "sizeBytes": 7}, "display"},
		{domain.ActionFileDownload, row{"contentBase64": "Zg==", "path": "private-marker"}, "Zg=="},
		{domain.ActionConfigUpdate, row{"requestId": "chg-abc", "status": "pending_approval", "content": "private-marker"}, "pending_approval"},
		{domain.ActionChangeStatus, row{"requestId": "chg-abc", "readBackVerified": true, "before": "private-marker"}, "readBackVerified"},
		{domain.ActionOnboardingGuide, row{"ambiguous": true, "candidates": []any{nil, row{"device_name": "Printer", "lead_ref": "ref-1", "path": "private-marker"}}, "lead_refs": []string{"ref-1"}}, "Printer"},
	} {
		out := projectCallResultPayload(tc.action, domain.CallResult{Action: tc.action, Data: tc.data, Failure: &domain.OperationFailure{Code: "test"}, Outcome: domain.OutcomeDenied})
		encoded, err := json.Marshal(out)
		if err != nil || strings.Contains(string(encoded), "private-marker") || !strings.Contains(string(encoded), tc.want) {
			t.Fatalf("%s: %s", tc.action, encoded)
		}
	}
}

func TestDirectoryProjectionDropsPathsAndMetadata(t *testing.T) {
	rows := []map[string]any{{"name": "demo.ini", "kind": "file", "content": "private", "mode": "600"}, {"name": "目录", "kind": "folder", "path": "/private"}, {"name": "bad", "kind": "link"}}
	for _, name := range append(privacyMarkers(), ".hidden", "secret.ini", "passwords.txt", "a/b", "a\nb", "bad\u202ename", "credential.db", "id_ed25519") {
		rows = append(rows, map[string]any{"name": name, "kind": "file"})
	}
	data := projectData(domain.ActionDirectory, map[string]any{"entries": rows, "path": "/config", "limited": true})
	encoded, e := json.Marshal(data)
	if e != nil || string(encoded) != `{"entries":[{"kind":"file","name":"demo.ini"},{"kind":"folder","name":"目录"}],"limited":true}` {
		t.Fatal(string(encoded), e)
	}
}
