package acceptance

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/testssh"
)

// ---------------------------------------------------------------------------
// P1: an isolated macOS target
// ---------------------------------------------------------------------------

// newIsolatedMacOS starts a loopback SSH server that emulates a macOS device:
// the read-only probe answers "Darwin 24.3.0 arm64", the fixed macOS df
// command answers 1024 byte blocks and the fixed launchctl command answers a
// system job. Nothing here touches a real device, a real network or a real key.
func newIsolatedMacOS(t *testing.T) *isolatedSSH {
	t.Helper()
	dir := t.TempDir()
	keysPath := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(keysPath, nil, 0o600); err != nil {
		t.Fatalf("seed authorized_keys: %v", err)
	}
	srv, err := testssh.New(testssh.Options{
		AuthorizedKeysPath: keysPath,
		Username:           "hometower",
		Platform:           "Darwin 24.3.0 arm64",
	})
	if err != nil {
		t.Fatalf("start isolated macOS ssh: %v", err)
	}
	t.Cleanup(srv.Close)
	host, port := srv.Host()
	return &isolatedSSH{server: srv, host: host, port: port, keysPath: keysPath}
}

// registerAndManage walks one device from registration to the managed state
// and returns its id. The body is the exact registration payload, so a test
// can state an OS family or leave it out.
func registerAndManage(t *testing.T, c *localConsole, target *isolatedSSH, body map[string]any) string {
	t.Helper()
	added := c.mustPost("/api/local/devices", body, http.StatusCreated)
	id := stringOf(t, deviceOf(t, added), "id")

	probe := c.mustPost("/api/local/devices/"+id+"/probe", map[string]any{}, http.StatusOK)["probe"].(map[string]any)
	wizard := c.mustPost("/api/local/devices/"+id+"/confirm", map[string]any{
		"algorithm":   stringOf(t, probe, "algorithm"),
		"fingerprint": stringOf(t, probe, "fingerprint"),
	}, http.StatusOK)["wizard"].(map[string]any)

	target.install(t, stringOf(t, wizard, "authorizedKeyLine"))
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)
	return id
}

// ---------------------------------------------------------------------------
// 1: auto detection, the macOS commands and the one-time approval
// ---------------------------------------------------------------------------

func TestP1MacOSDeviceIsAutoDetectedAndInspectedWithMacOSCommands(t *testing.T) {
	target := newIsolatedMacOS(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()

	// The device never states a family, so it is registered as a Linux record
	// and the read-only verification has to detect Darwin itself.
	id := registerAndManage(t, c, target, map[string]any{
		"alias": "studio", "address": target.host, "port": target.port, "username": "hometower",
	})

	device := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	if device["osFamily"] != "macos" {
		t.Fatalf("a Darwin device must be detected as macos, got %v", device["osFamily"])
	}
	if device["protocol"] != "ssh" {
		t.Fatalf("the protocol must be ssh, got %v", device["protocol"])
	}
	if !strings.Contains(stringOf(t, device, "platform"), "Darwin 24.3.0 arm64") {
		t.Fatalf("the read-only probe must record the platform: %v", device["platform"])
	}

	// The takeover guide carries the one platform specific step.
	wizard := c.mustGet("/api/local/devices/"+id+"/wizard", http.StatusOK)["wizard"].(map[string]any)
	if stringOf(t, wizard, "osFamily") != "macos" {
		t.Fatalf("the guide must state the family: %v", wizard)
	}
	if !strings.Contains(stringOf(t, wizard, "setupHint"), "Remote Login") {
		t.Fatalf("a macOS guide must explain Remote Login: %v", wizard["setupHint"])
	}

	c.whitelist(id, []string{"/", "/System/Volumes/Data"}, []string{"com.example.backup"})
	clientID, token := c.newClient("mac agent")
	c.grant(clientID, id, "device_profile", "disk_usage", "service_health")

	// disk_usage runs the macOS command and converts 1024 byte blocks to bytes.
	disk := c.mustCall(token, "disk_usage", map[string]any{"device_id": id})
	volumes := disk["data"].(map[string]any)["volumes"].([]any)
	if len(volumes) != 2 {
		t.Fatalf("only the whitelisted volumes may be returned, got %v", volumes)
	}
	for _, item := range volumes {
		entry := item.(map[string]any)
		mount := entry["mount"].(string)
		if mount != "/" && !strings.HasPrefix(mount, "custom-mount-") {
			t.Fatalf("a volume outside the standard closed roots was not projected to an opaque handle: %s", mount)
		}
		if total, ok := entry["totalBytes"].(float64); !ok || total != float64(976490568*1024) {
			t.Fatalf("the 1024 byte blocks must be reported in bytes, got %v", entry["totalBytes"])
		}
	}
	if target.server.MacOSDiskUsageExecCount() != 1 {
		t.Fatalf("disk_usage must run the macOS command exactly once, got %d", target.server.MacOSDiskUsageExecCount())
	}
	if target.server.DiskUsageExecCount() != 0 {
		t.Fatal("the Linux df command must never run against a macOS device")
	}

	// service_health needs a one-time approval and then runs launchctl once.
	pending := c.mustCall(token, "service_health", serviceArgs(id, "com.example.backup"))
	if pending["resultCode"] != "approval_pending" {
		t.Fatalf("the first service_health call must wait for an approval, got %v", pending)
	}
	if target.server.MacOSServiceExecCount() != 0 {
		t.Fatal("nothing may run on the managed device before the approval")
	}

	requestID := stringOf(t, pending, "requestId")
	c.approve(requestID)
	done := c.mustCall(token, "service_health", serviceArgs(id, "com.example.backup"))
	if done["resultCode"] != "ok" || done["ok"] != true {
		t.Fatalf("the approved call must succeed, got %v", done)
	}
	service := done["data"].(map[string]any)["service"].(map[string]any)
	if service["name"] != "com.example.backup" || service["state"] != "active" || service["enabled"] != true {
		t.Fatalf("the launchd summary is wrong: %v", service)
	}
	if target.server.MacOSServiceExecCount() != 1 {
		t.Fatalf("the approved call must run launchctl exactly once, got %d", target.server.MacOSServiceExecCount())
	}
	if target.server.ServiceExecCount() != 0 {
		t.Fatal("the systemctl command must never run against a macOS device")
	}

	// A replay of the consumed approval is refused and runs nothing.
	replayArgs := serviceArgs(id, "com.example.backup")
	replayArgs["approval_request_id"] = requestID
	if code := c.callCode(token, "service_health", replayArgs); code != "denied_approval_replayed" {
		t.Fatalf("a replay must be refused, got %s", code)
	}
	if target.server.MacOSServiceExecCount() != 1 {
		t.Fatalf("a replay must never run again, got %d", target.server.MacOSServiceExecCount())
	}

	// The audit trail correlates the executed call with the request id.
	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	found := false
	for _, item := range events {
		entry := item.(map[string]any)
		if entry["requestId"] == requestID && entry["resultCode"] == "ok" {
			found = true
		}
	}
	if !found {
		t.Fatal("the audit trail must correlate the executed call with its request id")
	}
}

// ---------------------------------------------------------------------------
// 2: the registration surface only accepts what this milestone can inspect
// ---------------------------------------------------------------------------

func TestP1DeviceRegistrationValidatesTheOSFamilyAndTheProtocol(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()

	base := func() map[string]any {
		return map[string]any{"alias": "node", "address": "127.0.0.1", "port": 22, "username": "hometower"}
	}

	// An empty family and an empty protocol mean linux over ssh.
	blank := base()
	added := c.mustPost("/api/local/devices", blank, http.StatusCreated)
	device := deviceOf(t, added)
	if device["osFamily"] != "linux" || device["protocol"] != "ssh" {
		t.Fatalf("an unstated platform must default to linux over ssh, got %v", device)
	}

	explicit := base()
	explicit["osFamily"] = "macos"
	explicit["protocol"] = "ssh"
	macOS := deviceOf(t, c.mustPost("/api/local/devices", explicit, http.StatusCreated))
	if macOS["osFamily"] != "macos" || macOS["protocol"] != "ssh" {
		t.Fatalf("a stated macOS family must be kept, got %v", macOS)
	}

	// Windows over ssh is supported since P2 and must be accepted.
	windows := base()
	windows["osFamily"] = "windows"
	windows["protocol"] = "ssh"
	win := deviceOf(t, c.mustPost("/api/local/devices", windows, http.StatusCreated))
	if win["osFamily"] != "windows" || win["protocol"] != "ssh" {
		t.Fatalf("a stated windows family must be kept, got %v", win)
	}

	// A known but unsupported family, and an unknown one, are both refused
	// rather than silently downgraded.
	for _, family := range []string{"android", "plan9"} {
		body := base()
		body["osFamily"] = family
		status, payload := c.do(http.MethodPost, "/api/local/devices", body)
		if status != http.StatusBadRequest || payload["code"] != "invalid_input" {
			t.Fatalf("the os family %q must be refused with 400, got %d %v", family, status, payload)
		}
	}
	for _, protocol := range []string{"adb-tcp", "adb-tls", "telnet"} {
		body := base()
		body["protocol"] = protocol
		status, payload := c.do(http.MethodPost, "/api/local/devices", body)
		if status != http.StatusBadRequest || payload["code"] != "invalid_input" {
			t.Fatalf("the protocol %q must be refused with 400, got %d %v", protocol, status, payload)
		}
	}

	// Nothing refused ever became a device.
	devices := c.mustGet("/api/local/devices", http.StatusOK)["devices"].([]any)
	if len(devices) != 3 {
		t.Fatalf("only the three accepted registrations may exist, got %v", devices)
	}
}

// ---------------------------------------------------------------------------
// 3: injected sensitive macOS output never leaves the gate
// ---------------------------------------------------------------------------

func TestP1MacOSRemoteOutputIsRedacted(t *testing.T) {
	target := newIsolatedMacOS(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()

	id := registerAndManage(t, c, target, map[string]any{
		"alias": "studio", "address": target.host, "port": target.port, "username": "hometower",
		"osFamily": "macos",
	})
	c.whitelist(id, []string{"/"}, []string{"com.example.backup"})
	clientID, token := c.newClient("mac agent")
	c.grant(clientID, id, "disk_usage", "service_health")

	// The synthetic secrets are assembled from fragments so this file never
	// holds the literal patterns the repository privacy scan looks for.
	keyHeader := "-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----"
	keyFooter := "-----END " + "OPENSSH " + "PRIVATE KEY-----"
	personalPath := "/" + "Users/" + "someone/.ssh/id_ed25519"
	privateAddr := "203.0." + "113.7"
	longToken := strings.Repeat("a1B2", 12)
	secretBlob := keyHeader + " " + longToken + " " + keyFooter + " " + personalPath + " " + privateAddr

	// The disk label stays space free so the POSIX columns still parse: what
	// matters is that the remote text never survives into the answer.
	diskSecret := longToken + personalPath + privateAddr
	target.server.SetOutput(executor.MacOSDiskUsageCommand,
		"Filesystem   1024-blocks      Used Available Capacity Mounted on\n"+
			diskSecret+" 976490568 22345678 954144890 3% /\n")
	target.server.SetOutput(executor.MacOSServiceCommandPrefix+"com.example.backup",
		"system/com.example.backup = {\n"+
			"\tpath = "+secretBlob+"\n"+
			"\tstate = running\n"+
			"}\n")

	disk := c.mustCall(token, "disk_usage", map[string]any{"device_id": id})
	pending := c.mustCall(token, "service_health", serviceArgs(id, "com.example.backup"))
	c.approve(stringOf(t, pending, "requestId"))
	service := c.mustCall(token, "service_health", serviceArgs(id, "com.example.backup"))

	for _, payload := range []map[string]any{disk, service} {
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		for _, forbidden := range []string{"PRIVATE KEY", personalPath, privateAddr, longToken} {
			if strings.Contains(string(encoded), forbidden) {
				t.Fatalf("the response leaked %q: %s", forbidden, encoded)
			}
		}
	}

	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, forbidden := range []string{"PRIVATE KEY", personalPath, privateAddr, longToken, "df -k", "df -B1", "launchctl", "systemctl"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("the audit trail leaked %q: %s", forbidden, encoded)
		}
	}
}
