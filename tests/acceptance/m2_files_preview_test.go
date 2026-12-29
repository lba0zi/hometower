package acceptance

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
)

func TestM2FileRegistryReadDownloadIsolationAndAudit(t *testing.T) {
	started := time.Now()
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)

	dir := t.TempDir()
	validPath := filepath.Join(dir, "display.json")
	content := "{\"title\":\"Synthetic-config-marker-7f3a\"}\n"
	if err := os.WriteFile(validPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write valid file: %v", err)
	}
	symlinkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(validPath, symlinkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "inside.txt"), []byte("inside\n"), 0o600); err != nil {
		t.Fatalf("write inside: %v", err)
	}
	symlinkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(realDir, symlinkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	bigPath := filepath.Join(dir, "large.txt")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat("A", domain.MaxRegisteredFileBytes+10)), 0o600); err != nil {
		t.Fatalf("write big: %v", err)
	}
	binaryPath := filepath.Join(dir, "binary.bin")
	if err := os.WriteFile(binaryPath, []byte{0xff, 0xfe, 0x00, 'x'}, 0o600); err != nil {
		t.Fatalf("write binary: %v", err)
	}

	register := func(path, label string, want int) map[string]any {
		t.Helper()
		status, payload := c.do(http.MethodPost, "/api/local/devices/"+deviceID+"/files", map[string]any{
			"path": path, "label": label,
		})
		if status != want {
			t.Fatalf("register %q: expected %d, got %d (%v)", label, want, status, payload)
		}
		if want == http.StatusCreated {
			return payload["file"].(map[string]any)
		}
		return payload
	}

	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	target.server.SetFileRoot(root)
	validPath = "/fixture/display.json"
	symlinkPath = "/fixture/link.json"
	escapePath := "/fixture/linkdir/inside.txt"
	bigPath = "/fixture/large.txt"
	binaryPath = "/fixture/binary.bin"
	valid := register(validPath, "Display config", http.StatusCreated)
	ref := stringOf(t, valid, "fileRef")
	if !strings.HasPrefix(ref, "file-") || strings.Contains(ref, "/") || strings.Contains(ref, "display") {
		t.Fatalf("file reference must be opaque and path free: %q", ref)
	}
	if stringOf(t, valid, "label") != "Display config" {
		t.Fatalf("label missing: %v", valid)
	}
	symlinkRef := stringOf(t, register(symlinkPath, "Symlink", http.StatusCreated), "fileRef")
	escapeRef := stringOf(t, register(escapePath, "Directory link", http.StatusCreated), "fileRef")
	bigRef := stringOf(t, register(bigPath, "Large", http.StatusCreated), "fileRef")
	binaryRef := stringOf(t, register(binaryPath, "Binary", http.StatusCreated), "fileRef")

	// Path negatives are refused locally at registration time.
	for _, bad := range []string{"relative.txt", dir + "/../escape.txt", "/etc/shadow", "/proc/self/status"} {
		payload := register(bad, "bad", http.StatusBadRequest)
		if payload["code"] != "invalid_input" {
			t.Fatalf("bad registration %q must be denied as invalid input: %v", bad, payload)
		}
	}
	unsupported := c.mustPost("/api/local/devices", map[string]any{
		"alias": "win-file", "address": "192.0.2.90", "port": 22, "username": "hometower", "osFamily": "windows",
	}, http.StatusCreated)
	unsupportedID := stringOf(t, deviceOf(t, unsupported), "id")
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+unsupportedID+"/files", map[string]any{
		"path": validPath, "label": "not linux",
	})
	if status != http.StatusBadRequest || payload["code"] != "file_unsupported" {
		t.Fatalf("non-Linux file registration must be refused: %d %v", status, payload)
	}

	// The local console can list, read and download without any agent grant.
	listed := c.mustGet("/api/local/devices/"+deviceID+"/files", http.StatusOK)["files"].([]any)
	if len(listed) != 5 {
		t.Fatalf("expected five registered files, got %d", len(listed))
	}
	consoleRead := c.mustGet("/api/local/devices/"+deviceID+"/files/"+ref+"/read", http.StatusOK)
	t.Logf("console onboarding through first file read: %s", time.Since(started))
	if stringOf(t, consoleRead, "content") != content {
		t.Fatalf("console read content mismatch: %v", consoleRead)
	}
	if stringOf(t, consoleRead, "fileRef") != ref {
		t.Fatalf("console read missing fileRef: %v", consoleRead)
	}
	downloadResp := c.rawGet("/api/local/devices/" + deviceID + "/files/" + ref + "/download")
	if downloadResp != content {
		t.Fatalf("console download mismatch: %q", downloadResp)
	}

	// Client A gets profile and read access; client B only profile/status.
	clientA, tokenA := c.newClient("Synthetic Agent A")
	clientB, tokenB := c.newClient("Synthetic Agent B")
	c.grant(clientA, deviceID, "device_profile", "file_read")
	c.grant(clientB, deviceID, "device_profile")

	checkA := c.mustCall(tokenA, "connection_check", nil)
	if checkA["ok"] != true || checkA["outcome"] != "ok" {
		t.Fatalf("client A connection_check failed: %v", checkA)
	}
	checkEncoded, _ := json.Marshal(checkA)
	for _, forbidden := range []string{validPath, dir, "Synthetic-config-marker-7f3a", tokenA} {
		if strings.Contains(string(checkEncoded), forbidden) {
			t.Fatalf("connection_check leaked %q: %s", forbidden, checkEncoded)
		}
	}
	checkData := checkA["data"].(map[string]any)
	devicesA := checkData["devices"].([]any)
	if len(devicesA) != 1 {
		t.Fatalf("client A should see one device: %v", devicesA)
	}
	deviceA := devicesA[0].(map[string]any)
	filesA := deviceA["files"].([]any)
	if len(filesA) != 5 {
		t.Fatalf("connection_check should preview registered files: %v", filesA)
	}
	if _, exists := filesA[0].(map[string]any)["path"]; exists {
		t.Fatalf("connection_check must not expose a path: %v", filesA[0])
	}

	readA := c.mustCall(tokenA, "file_read", map[string]any{"device_id": deviceID, "file_ref": ref})
	if readA["resultCode"] != "ok" || readA["outcome"] != "ok" {
		t.Fatalf("A file_read must succeed: %v", readA)
	}
	readData := readA["data"].(map[string]any)
	if readData["content"] != content || readData["fileRef"] != ref {
		t.Fatalf("A file_read content mismatch: %v", readData)
	}
	if _, exists := readData["path"]; exists {
		t.Fatalf("file_read must never return a path: %v", readData)
	}

	// file_download is separately controlled.
	deniedDownload := c.mustCall(tokenA, "file_download", map[string]any{"device_id": deviceID, "file_ref": ref})
	if deniedDownload["resultCode"] != "denied_not_authorized" || deniedDownload["outcome"] != "denied" {
		t.Fatalf("file_download must be denied without its own grant: %v", deniedDownload)
	}
	if failed, ok := deniedDownload["failure"].(map[string]any); !ok || stringOf(t, failed, "nextStep") == "" {
		t.Fatalf("denied file_download must include actionable nextStep: %v", deniedDownload)
	}
	c.grant(clientA, deviceID, "device_profile", "file_read", "file_download")
	downloadA := c.mustCall(tokenA, "file_download", map[string]any{"device_id": deviceID, "file_ref": ref})
	if downloadA["resultCode"] != "ok" {
		t.Fatalf("A file_download must succeed after grant: %v", downloadA)
	}
	downloadData := downloadA["data"].(map[string]any)
	if downloadData["content"] != content || downloadData["delivery"] != "download" {
		t.Fatalf("download content mismatch: %v", downloadData)
	}
	if encoded, _ := base64.StdEncoding.DecodeString(downloadData["contentBase64"].(string)); string(encoded) != content {
		t.Fatalf("download base64 mismatch: %q", encoded)
	}

	// B has status permission only: content read/download are refused.
	profileB := c.mustCall(tokenB, "device_profile", map[string]any{"device_id": deviceID})
	if profileB["resultCode"] != "ok" {
		t.Fatalf("B device_profile must work: %v", profileB)
	}
	if deviceB := profileB["data"].(map[string]any)["device"].(map[string]any); len(deviceB) != 0 {
		if _, exists := deviceB["files"]; exists {
			t.Fatalf("B without file grants must not see file refs: %v", deviceB)
		}
	}
	for _, action := range []string{"file_read", "file_download"} {
		res := c.mustCall(tokenB, action, map[string]any{"device_id": deviceID, "file_ref": ref})
		if res["resultCode"] != "denied_not_authorized" || res["outcome"] != "denied" {
			t.Fatalf("B %s must be denied: %v", action, res)
		}
	}

	// Arbitrary paths/refs, unknown refs, symlinks, large files and binary
	// content are refused without leaking content.
	for _, tc := range []struct {
		name string
		args map[string]any
		code string
	}{
		{"absolute path as ref", map[string]any{"device_id": deviceID, "file_ref": validPath}, "denied_file_not_allowed"},
		{"unknown ref", map[string]any{"device_id": deviceID, "file_ref": "file-000000000000"}, "denied_file_not_allowed"},
		{"extra path arg", map[string]any{"device_id": deviceID, "file_ref": ref, "path": validPath}, "invalid_args"},
		{"symlink", map[string]any{"device_id": deviceID, "file_ref": symlinkRef}, "denied_symlink"},
		{"directory symlink", map[string]any{"device_id": deviceID, "file_ref": escapeRef}, "denied_symlink"},
		{"large", map[string]any{"device_id": deviceID, "file_ref": bigRef}, "file_too_large"},
		{"binary", map[string]any{"device_id": deviceID, "file_ref": binaryRef}, "file_invalid_content"},
	} {
		res := c.mustCall(tokenA, "file_read", tc.args)
		if res["resultCode"] != tc.code {
			t.Fatalf("%s: expected %s, got %v", tc.name, tc.code, res)
		}
		failure, ok := res["failure"].(map[string]any)
		if !ok || stringOf(t, failure, "nextStep") == "" {
			t.Fatalf("%s: failure must carry nextStep: %v", tc.name, res)
		}
		encoded, _ := json.Marshal(res)
		if strings.Contains(string(encoded), "Synthetic-config-marker-7f3a") {
			t.Fatalf("%s leaked file content: %s", tc.name, encoded)
		}
	}

	// Audit must not store file content, file path or client token.
	audit := c.mustGet("/api/local/audit", http.StatusOK)
	auditText, _ := json.Marshal(audit)
	for _, forbidden := range []string{"Synthetic-config-marker-7f3a", validPath, dir, tokenA, tokenB} {
		if strings.Contains(string(auditText), forbidden) {
			t.Fatalf("audit leaked %q: %s", forbidden, auditText)
		}
	}
	foundRead := false
	for _, item := range audit["events"].([]any) {
		event := item.(map[string]any)
		if event["action"] == "file_read" {
			foundRead = true
			if note, _ := event["note"].(string); strings.Contains(note, "marker") {
				t.Fatalf("audit note leaked content: %v", event)
			}
		}
	}
	if !foundRead {
		t.Fatalf("audit must record a file_read action: %v", audit)
	}

	// Pause / resume client A, pause device, and revoke B independently.
	paused := c.mustPost("/api/local/clients/"+clientA+"/pause", map[string]any{}, http.StatusOK)
	if paused["client"].(map[string]any)["paused"] != true {
		t.Fatalf("client pause must be recorded: %v", paused)
	}
	if status, payload := c.agentCall(tokenA, "connection_check", nil); status != http.StatusForbidden || payload["code"] != "client_paused" {
		t.Fatalf("paused client must be refused: %d %v", status, payload)
	}
	c.mustPost("/api/local/clients/"+clientA+"/resume", map[string]any{}, http.StatusOK)
	if res := c.mustCall(tokenA, "connection_check", nil); res["resultCode"] != "ok" {
		t.Fatalf("resumed client A must work again: %v", res)
	}
	c.mustPost("/api/local/devices/"+deviceID+"/pause", map[string]any{"reason": "maintenance"}, http.StatusOK)
	pausedRead := c.mustCall(tokenA, "file_read", map[string]any{"device_id": deviceID, "file_ref": ref})
	if pausedRead["resultCode"] != "denied_device_paused" {
		t.Fatalf("paused device must refuse file_read: %v", pausedRead)
	}
	c.mustPost("/api/local/devices/"+deviceID+"/resume", map[string]any{}, http.StatusOK)
	if res := c.mustCall(tokenA, "file_read", map[string]any{"device_id": deviceID, "file_ref": ref}); res["resultCode"] != "ok" {
		t.Fatalf("resumed device must allow file_read: %v", res)
	}
	c.mustPost("/api/local/clients/"+clientB+"/revoke", map[string]any{}, http.StatusOK)
	if status, _ := c.agentCall(tokenB, "connection_check", nil); status != http.StatusForbidden {
		t.Fatalf("revoked client B must be refused, got %d", status)
	}
	if res := c.mustCall(tokenA, "file_read", map[string]any{"device_id": deviceID, "file_ref": ref}); res["resultCode"] != "ok" {
		t.Fatalf("revoking B must not affect A: %v", res)
	}

	// Console management endpoints: preview, self-check and instructions do
	// not expose the token or any path.
	preview := c.mustGet("/api/local/clients/"+clientA+"/preview", http.StatusOK)
	if preview["clientState"] != "active" || len(preview["devices"].([]any)) != 1 {
		t.Fatalf("unexpected client preview: %v", preview)
	}
	selfCheck := c.mustGet("/api/local/clients/"+clientA+"/self-check", http.StatusOK)
	if selfCheck["ok"] != true || len(selfCheck["checks"].([]any)) == 0 {
		t.Fatalf("client self-check must pass: %v", selfCheck)
	}
	instructions := c.mustGet("/api/local/clients/"+clientA+"/instructions", http.StatusOK)
	instructionText, _ := json.Marshal(instructions)
	if strings.Contains(string(instructionText), tokenA) || strings.Contains(string(instructionText), validPath) {
		t.Fatalf("instructions leaked a credential or path: %s", instructionText)
	}
	if !strings.Contains(string(instructionText), "--token-file") || !strings.Contains(string(instructionText), "connection_check") {
		t.Fatalf("instructions must explain the token file and self-check: %s", instructionText)
	}

	// Removing the file reference immediately refuses subsequent reads.
	c.doBody(http.MethodDelete, "/api/local/devices/"+deviceID+"/files/"+ref, map[string]any{}, http.StatusOK)
	removed := c.mustCall(tokenA, "file_read", map[string]any{"device_id": deviceID, "file_ref": ref})
	if removed["resultCode"] != "denied_file_not_allowed" {
		t.Fatalf("removed file ref must be refused: %v", removed)
	}
}

func TestM2TwoIndependentMCPClientsEndToEnd(t *testing.T) {
	started := time.Now()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not available")
	}
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/"}, []string{"demo-agent"})

	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "display.json")
	configContent := "{\"title\":\"Synthetic-two-client-marker-9c1e\"}\n"
	if err := os.WriteFile(configPath, []byte(configContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	root, err := filepath.EvalSymlinks(configDir)
	if err != nil {
		t.Fatal(err)
	}
	target.server.SetFileRoot(root)
	configPath = "/fixture/display.json"
	registered := c.mustPost("/api/local/devices/"+deviceID+"/files", map[string]any{
		"path": configPath, "label": "Display config",
	}, http.StatusCreated)["file"].(map[string]any)
	ref := stringOf(t, registered, "fileRef")

	clientA, tokenA := c.newClient("MCP Agent A")
	clientB, tokenB := c.newClient("MCP Agent B")
	c.grant(clientA, deviceID, "device_profile", "file_read")
	c.grant(clientB, deviceID, "device_profile")

	bin := filepath.Join(t.TempDir(), "hometower-mcp")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, "./cmd/hometower-mcp")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build adapter: %v: %s", err, out)
	}
	writeToken := func(token string) string {
		path := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
			t.Fatalf("write token file: %v", err)
		}
		return path
	}
	start := func(tokenFile string) *standaloneDriver {
		driver := startStandalone(t,
			filepath.Join("..", "..", "examples", "standalone-mcp-client", "client.py"),
			"--bin", bin, "--mode", "local", "--server", c.base, "--token-file", tokenFile,
		)
		driver.read() // initialize
		listed := driver.read()
		tools, ok := listed["result"].(map[string]any)["tools"].([]any)
		if !ok || len(tools) != 30 {
			t.Fatalf("MCP client tools/list must expose 30 tools: %v", listed)
		}
		return driver
	}
	driverA := start(writeToken(tokenA))
	driverB := start(writeToken(tokenB))

	call := func(driver *standaloneDriver, tool string, args map[string]any) map[string]any {
		return driver.callResult(driver.step(map[string]any{"tool": tool, "arguments": args}))
	}

	checkA := call(driverA, "connection_check", map[string]any{})
	if checkA["resultCode"] != "ok" {
		t.Fatalf("MCP client A connection_check failed: %v", checkA)
	}
	checkB := call(driverB, "connection_check", map[string]any{})
	if checkB["resultCode"] != "ok" {
		t.Fatalf("MCP client B connection_check failed: %v", checkB)
	}
	// B must not preview file references because it has no file grant.
	deviceB := checkB["data"].(map[string]any)["devices"].([]any)[0].(map[string]any)
	if files, ok := deviceB["files"].([]any); ok && len(files) != 0 {
		t.Fatalf("client B must not see file references: %v", deviceB)
	}

	readA := call(driverA, "file_read", map[string]any{"device_id": deviceID, "file_ref": ref})
	t.Logf("MCP onboarding through first read including adapter build: %s", time.Since(started))
	if readA["resultCode"] != "ok" || readA["data"].(map[string]any)["content"] != configContent {
		t.Fatalf("MCP client A file_read failed: %v", readA)
	}
	downloadDenied := call(driverA, "file_download", map[string]any{"device_id": deviceID, "file_ref": ref})
	if downloadDenied["resultCode"] != "denied_not_authorized" {
		t.Fatalf("MCP client A file_download must be denied before grant: %v", downloadDenied)
	}
	c.grant(clientA, deviceID, "device_profile", "file_read", "file_download")
	downloadA := call(driverA, "file_download", map[string]any{"device_id": deviceID, "file_ref": ref})
	if downloadA["resultCode"] != "ok" || downloadA["data"].(map[string]any)["content"] != configContent {
		t.Fatalf("MCP client A file_download failed after grant: %v", downloadA)
	}
	pathDenied := call(driverA, "file_read", map[string]any{"device_id": deviceID, "file_ref": configPath})
	if pathDenied["resultCode"] != "denied_file_not_allowed" {
		t.Fatalf("MCP client A arbitrary path must be refused: %v", pathDenied)
	}

	readB := call(driverB, "file_read", map[string]any{"device_id": deviceID, "file_ref": ref})
	if readB["resultCode"] != "denied_not_authorized" {
		t.Fatalf("MCP client B file_read must be denied: %v", readB)
	}
	downloadB := call(driverB, "file_download", map[string]any{"device_id": deviceID, "file_ref": ref})
	if downloadB["resultCode"] != "denied_not_authorized" {
		t.Fatalf("MCP client B file_download must be denied: %v", downloadB)
	}
	profileB := call(driverB, "device_profile", map[string]any{"device_id": deviceID})
	if profileB["resultCode"] != "ok" {
		t.Fatalf("MCP client B device_profile must still work: %v", profileB)
	}

	if runtime.GOOS == "linux" {
		target.server.SetFileRoot("")
		testPilot(t, c, target, deviceID, clientA, driverA, driverB, call)
	}
	// Pausing client A invalidates a pending approval and refuses its calls;
	// client B is unaffected.
	c.grant(clientA, deviceID, "device_profile", "file_read", "file_download", "service_health")
	pending := call(driverA, "service_health", map[string]any{"device_id": deviceID, "service": "demo-agent"})
	if pending["resultCode"] != "approval_pending" {
		t.Fatalf("MCP client A service_health must wait for approval: %v", pending)
	}
	requestID := stringOf(t, pending, "requestId")
	c.mustPost("/api/local/clients/"+clientA+"/pause", map[string]any{}, http.StatusOK)
	pausedCall := call(driverA, "connection_check", map[string]any{})
	if pausedCall["resultCode"] != "denied_client_paused" {
		t.Fatalf("paused MCP client A must be refused: %v", pausedCall)
	}
	if stillB := call(driverB, "device_profile", map[string]any{"device_id": deviceID}); stillB["resultCode"] != "ok" {
		t.Fatalf("pausing A must not affect B: %v", stillB)
	}
	c.mustPost("/api/local/clients/"+clientA+"/resume", map[string]any{}, http.StatusOK)
	retried := call(driverA, "service_health", map[string]any{
		"device_id": deviceID, "service": "demo-agent", "approval_request_id": requestID,
	})
	if retried["resultCode"] != "denied_policy_changed" && retried["resultCode"] != "denied_approval_denied" {
		t.Fatalf("approval voided by pause must stay invalid after resume: %v", retried)
	}
	if target.server.ServiceExecCount() != 0 {
		t.Fatalf("no service command may run for a voided approval, got %d", target.server.ServiceExecCount())
	}
	if okA := call(driverA, "connection_check", map[string]any{}); okA["resultCode"] != "ok" {
		t.Fatalf("resumed MCP client A must work: %v", okA)
	}

	// Pausing the device also stops A while B remains offered status access.
	c.mustPost("/api/local/devices/"+deviceID+"/pause", map[string]any{"reason": "maintenance"}, http.StatusOK)
	devicePaused := call(driverA, "file_read", map[string]any{"device_id": deviceID, "file_ref": ref})
	if devicePaused["resultCode"] != "denied_device_paused" {
		t.Fatalf("paused device must refuse MCP file_read: %v", devicePaused)
	}
	c.mustPost("/api/local/devices/"+deviceID+"/resume", map[string]any{}, http.StatusOK)

	// Revoking A is immediate and does not affect B.
	c.mustPost("/api/local/clients/"+clientA+"/revoke", map[string]any{}, http.StatusOK)
	revoked := call(driverA, "connection_check", map[string]any{})
	if revoked["resultCode"] != "denied_client_revoked" {
		t.Fatalf("revoked MCP client A must get denied_client_revoked: %v", revoked)
	}
	if stillB := call(driverB, "connection_check", map[string]any{}); stillB["resultCode"] != "ok" {
		t.Fatalf("revoking A must not affect B: %v", stillB)
	}
}

func (c *localConsole) rawGet(path string) string {
	c.t.Helper()
	req, err := http.NewRequest(http.MethodGet, c.base+path, nil)
	if err != nil {
		c.t.Fatalf("request: %v", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		c.t.Fatalf("GET %s: unexpected status %d", path, resp.StatusCode)
	}
	body := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	for {
		n, readErr := resp.Body.Read(buf)
		body = append(body, buf[:n]...)
		if readErr != nil {
			break
		}
	}
	return string(body)
}
