package acceptance

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
)

// standaloneDriver drives examples/standalone-mcp-client/client.py as a child
// process and speaks its simple line protocol.
type standaloneDriver struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
}

func startStandalone(t *testing.T, args ...string) *standaloneDriver {
	t.Helper()
	// -B keeps the interpreter from writing a __pycache__ directory next to
	// the client, so running the suite can never dirty the working tree.
	cmd := exec.Command("python3", append([]string{"-B"}, args...)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the standalone client: %v", err)
	}
	driver := &standaloneDriver{t: t, cmd: cmd, stdin: stdin, reader: bufio.NewReader(stdout)}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	return driver
}

// read returns the next JSON line the client printed.
func (d *standaloneDriver) read() map[string]any {
	d.t.Helper()
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := d.reader.ReadString(0x0a)
		done <- result{line: line, err: err}
	}()
	select {
	case got := <-done:
		if got.err != nil && strings.TrimSpace(got.line) == "" {
			d.t.Fatalf("the standalone client produced no answer: %v", got.err)
		}
		out := map[string]any{}
		if err := json.Unmarshal([]byte(got.line), &out); err != nil {
			d.t.Fatalf("decode %q: %v", got.line, err)
		}
		return out
	case <-time.After(45 * time.Second):
		d.t.Fatal("the standalone client did not answer in time")
		return nil
	}
}

// step sends one request line and returns the answer.
func (d *standaloneDriver) step(payload map[string]any) map[string]any {
	d.t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		d.t.Fatalf("marshal: %v", err)
	}
	if _, err := d.stdin.Write(append(encoded, 0x0a)); err != nil {
		d.t.Fatalf("write: %v", err)
	}
	return d.read()
}

// callResult decodes the HomeTower payload carried by a tools/call answer.
func (d *standaloneDriver) callResult(response map[string]any) map[string]any {
	d.t.Helper()
	result, ok := response["result"].(map[string]any)
	if !ok {
		d.t.Fatalf("the answer carries no result: %v", response)
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		d.t.Fatalf("the answer carries no content: %v", response)
	}
	text := content[0].(map[string]any)["text"].(string)
	out := map[string]any{}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		d.t.Fatalf("decode the tool payload %q: %v", text, err)
	}
	return out
}

// --------------------------------------------------------------------------
// 9: the standalone standard MCP client drives the local mode end to end
// --------------------------------------------------------------------------

func TestM2StandaloneClientDrivesTheLocalMode(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not available, the standalone client cannot be driven")
	}
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/", "/var"}, []string{"demo-agent"})
	clientID, token := c.newClient("standalone agent")
	c.grant(clientID, deviceID, "device_profile", "disk_usage", "service_health", "system_health")

	// The adapter is built the way an operator would build it.
	bin := filepath.Join(t.TempDir(), "hometower-mcp")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, "./cmd/hometower-mcp")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the adapter: %v: %s", err, out)
	}

	tokenFile := filepath.Join(t.TempDir(), "client.token")
	if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
		t.Fatalf("write the token file: %v", err)
	}

	// The adapter refuses anything but a loopback console.
	refused := exec.Command(bin, "--mode", "local", "--server", "http://203.0."+"113.10:8080", "--token-file", tokenFile)
	if err := refused.Run(); err == nil {
		t.Fatal("a non loopback console address must be refused")
	}

	driver := startStandalone(t,
		filepath.Join("..", "..", "examples", "standalone-mcp-client", "client.py"),
		"--bin", bin,
		"--mode", "local",
		"--server", c.base,
		"--token-file", tokenFile,
	)

	initialize := driver.read()
	result, ok := initialize["result"].(map[string]any)
	if !ok || result["protocolVersion"] == nil {
		t.Fatalf("initialize must answer with a protocol version: %v", initialize)
	}
	listed := driver.read()
	tools, ok := listed["result"].(map[string]any)["tools"].([]any)
	if !ok || len(tools) != 35 {
		t.Fatalf("local mode tools/list must expose 35 tools: %v", listed)
	}
	names := map[string]bool{}
	for _, raw := range tools {
		if entry, isObj := raw.(map[string]any); isObj {
			if name, hasName := entry["name"].(string); hasName {
				names[name] = true
			}
		}
	}
	for _, name := range []string{
		"devices_list", "device_profile", "disk_usage", "service_health",
		"discovered_devices", "onboarding_guide", "request_onboarding",
		"file_upload", "file_delete", "file_restore", "process_terminate", "service_control", "resource_history", "network_status", "alerts_list", "services_list", "directory_list", "device_hardware", "processes_list", "system_logs", "task_create", "task_status", "task_cancel", "device_capabilities", "approval_status", "command_list", "request_access", "access_status", "command_run", "connection_check", "file_read", "file_download", "system_health", "config_update", "change_status",
	} {
		if !names[name] {
			t.Fatalf("tool %q is missing from local mode tools/list: %v", name, listed)
		}
	}

	// Every management method is refused with the standard code.
	for _, method := range []string{"admin/approve", "approvals/approve", "emergency-stop", "clients/create", "audit/read"} {
		answer := driver.step(map[string]any{"method": method, "params": map[string]any{}})
		errorObject, ok := answer["error"].(map[string]any)
		if !ok {
			t.Fatalf("%s must be refused: %v", method, answer)
		}
		if code, ok := errorObject["code"].(float64); !ok || int(code) != -32601 {
			t.Fatalf("%s must be refused with -32601, got %v", method, errorObject)
		}
	}

	petition := driver.callResult(driver.step(map[string]any{"tool": "request_access", "arguments": map[string]any{"device_id": deviceID, "operation": "command_run"}}))
	if petition["ok"] != true {
		t.Fatal(petition)
	}
	ridAccess := petition["data"].(map[string]any)["requestId"]
	statusAccess := driver.callResult(driver.step(map[string]any{"tool": "access_status", "arguments": map[string]any{"request_id": ridAccess}}))
	if statusAccess["ok"] != true || statusAccess["data"].(map[string]any)["status"] != "pending" {
		t.Fatal(statusAccess)
	}
	// devices_list, device_profile and disk_usage run without an approval.
	visible := driver.callResult(driver.step(map[string]any{"tool": "devices_list", "arguments": map[string]any{}}))
	if visible["resultCode"] != "ok" {
		t.Fatalf("devices_list failed: %v", visible)
	}
	devices := visible["data"].(map[string]any)["devices"].([]any)
	if len(devices) != 1 {
		t.Fatalf("the granted device must be visible: %v", devices)
	}
	profile := driver.callResult(driver.step(map[string]any{
		"tool": "device_profile", "arguments": map[string]any{"device_id": deviceID},
	}))
	if profile["resultCode"] != "ok" {
		t.Fatalf("device_profile failed: %v", profile)
	}
	disk := driver.callResult(driver.step(map[string]any{
		"tool": "disk_usage", "arguments": map[string]any{"device_id": deviceID},
	}))
	if disk["resultCode"] != "ok" {
		t.Fatalf("disk_usage failed: %v", disk)
	}
	if target.server.DiskUsageExecCount() != 1 {
		t.Fatalf("disk_usage must run exactly once, got %d", target.server.DiskUsageExecCount())
	}

	target.server.SetOutput(executor.SystemHealthCommand(true), healthReply)
	health := driver.callResult(driver.step(map[string]any{"tool": "system_health", "arguments": map[string]any{"device_id": deviceID}}))
	if health["resultCode"] != "ok" || health["data"].(map[string]any)["health"].(map[string]any)["cpuBusyPercent"] != 30.0 {
		t.Fatalf("unexpected system health: %v", health)
	}

	again := driver.callResult(driver.step(map[string]any{"tool": "system_health", "arguments": map[string]any{"device_id": deviceID}}))
	if health["cached"] != false || again["cached"] != true || health["sampledAtUnixMs"] == nil || again["sampledAtUnixMs"] != health["sampledAtUnixMs"] {
		t.Fatal("MCP freshness metadata", health, again)
	}
	fresh := driver.callResult(driver.step(map[string]any{"tool": "system_health", "arguments": map[string]any{"device_id": deviceID, "fresh": true}}))
	if fresh["cached"] != false || target.server.ExecCountFor(executor.SystemHealthCommand(true)) != 2 {
		t.Fatal("explicit refresh did not sample again", fresh)
	}

	// service_health waits for the one-time approval, then runs once.
	pending := driver.callResult(driver.step(map[string]any{
		"tool": "service_health", "arguments": serviceArgs(deviceID, "demo-agent"),
	}))
	if pending["resultCode"] != "approval_pending" {
		t.Fatalf("service_health must wait for an approval: %v", pending)
	}
	if target.server.ServiceExecCount() != 0 {
		t.Fatal("nothing may run before the approval")
	}
	requestID := stringOf(t, pending, "requestId")
	c.approve(requestID)

	done := driver.callResult(driver.step(map[string]any{
		"tool": "service_health", "arguments": serviceArgs(deviceID, "demo-agent"),
	}))
	if done["resultCode"] != "ok" {
		t.Fatalf("the approved service_health call failed: %v", done)
	}
	service := done["data"].(map[string]any)["service"].(map[string]any)
	if service["name"] != "demo-agent" || service["state"] != "active" {
		t.Fatalf("the service summary is wrong: %v", service)
	}
	if target.server.ServiceExecCount() != 1 {
		t.Fatalf("the approved call must run exactly once, got %d", target.server.ServiceExecCount())
	}

	// A replay through the same client is refused when it names the consumed
	// approval explicitly.
	replayArgs := serviceArgs(deviceID, "demo-agent")
	replayArgs["approval_request_id"] = requestID
	replay := driver.callResult(driver.step(map[string]any{
		"tool": "service_health", "arguments": replayArgs,
	}))
	if replay["resultCode"] != "denied_approval_replayed" {
		t.Fatalf("a replay must be refused: %v", replay)
	}
	if target.server.ServiceExecCount() != 1 {
		t.Fatalf("a replay must never run again, got %d", target.server.ServiceExecCount())
	}
	c.grant(clientID, deviceID, "command_run")
	base := "/api/local/devices/" + deviceID
	version := c.mustGet(base, 200)["inspection"].(map[string]any)["version"]
	target.server.SetOutput("uname -m", "12:34:56 up 23 days, test-arch password=redactme")
	c.mustPost(base+"/commands", map[string]any{"action": "add", "version": version, "id": "check-arch", "text": "uname -m"}, 200)
	self := driver.callResult(driver.step(map[string]any{"tool": "connection_check", "arguments": map[string]any{}}))
	raw, _ := json.Marshal(self)
	if !strings.Contains(string(raw), "check-arch") || strings.Contains(string(raw), "uname -m") {
		t.Fatal(self)
	}
	args := map[string]any{"device_id": deviceID, "command_id": "check-arch"}
	run := func() map[string]any {
		return driver.callResult(driver.step(map[string]any{"tool": "command_run", "arguments": args}))
	}
	pending = run()
	rid := c.pendingRequest(clientID, deviceID, "check-arch")
	if pending["requestId"] != rid {
		t.Fatal(pending)
	}
	c.approve(rid)
	args["approval_request_id"] = rid
	result = run()
	raw, _ = json.Marshal(result)
	if result["ok"] != true || !strings.Contains(string(raw), "12:34:56 up 23 days, test-arch") || strings.Contains(string(raw), "redactme") {
		t.Fatal(result)
	}
	if run()["ok"] == true || target.server.ExecCountFor("uname -m") != 1 {
		t.Fatal("MCP replay")
	}
}
