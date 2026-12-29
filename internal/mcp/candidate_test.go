package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

// Check the final MCP projection independently of any filtering at the
// controller. Include ill-typed values and enclosing and nested extra fields.
func TestScopedResponseFields(t *testing.T) {
	type obj = map[string]any
	const extra = "fixture-private-marker"
	point := obj{"at": 1, "last": 2, "max": 4, "min": 1, "count": 5, "mean": 2.2, "path": extra}
	series := obj{"series": obj{"cpu": []any{point}, "rx": []any{nil, point}, "other": []any{point}}, "end": 5}
	cases := []struct {
		action domain.Action
		data   obj
		want   string
	}{
		{domain.ActionServices, obj{"services": []any{nil, "", "test.service", "password=" + extra}}, `{"services":["test.service"]}`},
		{domain.ActionAlerts, obj{"events": []any{false, obj{"metric": extra}, obj{"metric": "cpu", "at": 12, "raised": false, "note": extra}}}, `{"events":[{"at":12,"metric":"cpu","raised":false}]}`},
		{domain.ActionNetwork, series, `{"end":5,"series":{"rx":[{"at":1,"count":5,"last":2,"max":4,"mean":2.2,"min":1}]}}`},
		{domain.ActionHistory, series, `{"end":5,"series":{"cpu":[{"at":1,"count":5,"last":2,"max":4,"mean":2.2,"min":1}],"rx":[{"at":1,"count":5,"last":2,"max":4,"mean":2.2,"min":1}]}}`},
		{domain.ActionCommandList, obj{"commands": []any{"status", "bad id", extra + "/", 3}}, `{"commands":["status"]}`},
		{domain.ActionCommandRun, obj{"output": "healthy", "exitCode": 0, "truncated": false, "command": extra}, `{"exitCode":0,"output":"healthy","truncated":false}`},
		{domain.ActionHardware, obj{"arch": "arm64", "ram": "2048", "cores": "2", "cpu": 3, "serial": extra}, `{"arch":"arm64","cores":"2","ram":"2048"}`},
		{domain.ActionLogs, obj{"logs": []any{1, obj{"text": "sample", "level": "info", "path": extra}}}, `{"logs":[{"level":"info","text":"sample"}]}`},
		{domain.ActionProcesses, obj{"processes": []any{nil, obj{"name": "sample", "rss": 42, "pid": 7, "state": "S", "processHandle": "proc-test", "arguments": extra}}}, `{"processes":[{"name":"sample","pid":7,"processHandle":"proc-test","rss":42,"state":"S"}]}`},
	}
	for _, tc := range cases {
		t.Run(string(tc.action), func(t *testing.T) {
			tc.data["hidden"] = extra
			got, e := json.Marshal(projectData(tc.action, tc.data))
			if e != nil || string(got) != tc.want {
				t.Fatalf("unexpected fields %s, %v", got, e)
			}
		})
	}
	out, _ := json.Marshal(projectData(domain.ActionLogs, obj{"logs": []obj{{"text": "password=" + extra}}}))
	if strings.Contains(string(out), extra) {
		t.Fatal("raw secret in log text")
	}
}

func TestTaskResponseIsolation(t *testing.T) {
	type obj = map[string]any
	for _, op := range []string{"system_health", "disk_usage", "command_run"} {
		for _, action := range []domain.Action{domain.ActionTaskCreate, domain.ActionTaskStatus, domain.ActionTaskCancel} {
			v := projectData(action, obj{"operation": op, "taskId": "task-a", "status": "success", "data": obj{"deviceId": "test", "output": "hidden", "raw": "hidden"}, "private": true})
			_, nested := v["data"]
			encoded, _ := json.Marshal(v)
			if nested != (action == domain.ActionTaskStatus && op != "command_run") || v["taskId"] != "task-a" || strings.Contains(string(encoded), "hidden") || v["private"] != nil {
				t.Fatalf("%s %s: %s", action, op, encoded)
			}
		}
	}
	entries := []any{nil, obj{"kind": "link", "name": "link"}}
	for range 110 {
		entries = append(entries, obj{"kind": "folder", "name": "sample"})
	}
	if got := projectData(domain.ActionDirectory, obj{"entries": entries})["entries"].([]obj); len(got) != 100 {
		t.Fatal("directory bound", len(got))
	}
	caps := projectData(domain.ActionCapabilities, obj{"devices": []any{obj{"operations": []any{obj{"action": "command_run", "commands": []any{"ok", "bad value"}}, obj{"action": "system_health", "commands": []any{"hidden"}}}}}})
	b, _ := json.Marshal(caps)
	if strings.Contains(string(b), "hidden") || strings.Contains(string(b), "bad value") || !strings.Contains(string(b), `"commands":["ok"]`) {
		t.Fatal(string(b))
	}
}

func TestNegotiatedStructuredContent(t *testing.T) {
	server := NewLocal(round2PrivacyBackend{})
	for _, tt := range []struct {
		requested, want string
		structured      bool
	}{
		{"2024-11-05", "2024-11-05", false},
		{"2025-06-18", "2025-06-18", true},
		{"2025-03-26", "2025-03-26", false},
		{"unknown", ProtocolVersion, true},
	} {
		init := server.Handle(request("initialize", 1, map[string]any{"protocolVersion": tt.requested}))
		if init.Result.(map[string]any)["protocolVersion"] != tt.want {
			t.Fatal("protocol negotiation", tt.requested)
		}
		response := server.Handle(request("tools/call", 2, map[string]any{"name": "devices_list", "arguments": map[string]any{}}))
		out := response.Result.(map[string]any)
		structured, ok := out["structuredContent"]
		if ok != tt.structured {
			t.Fatalf("unexpected structured result for %s", tt.requested)
		}
		if ok && string(mustJSON(structured)) != out["content"].([]any)[0].(map[string]any)["text"] {
			t.Fatal("text and structured versions disagree")
		}
		if strings.Contains(string(mustJSON(response)), "hidden-host") {
			t.Fatal("raw host metadata in response")
		}
	}
}
