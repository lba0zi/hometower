package acceptance

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshkey"
	"github.com/lba0zi/hometower/internal/testssh"
	"golang.org/x/crypto/ssh"
)

// ---------------------------------------------------------------------------
// P2: an isolated Windows OpenSSH target
// ---------------------------------------------------------------------------

// newIsolatedWindows starts a loopback SSH server that emulates a Windows
// OpenSSH target: the read-only probe answers with the Windows version, the
// fixed PowerShell disk and service commands answer with WMI shaped output
// and the account file is read and replaced with the Windows commands.
// Nothing here touches a real device, a real network or a real key.
func newIsolatedWindows(t *testing.T) (*isolatedSSH, string) {
	t.Helper()
	dir := t.TempDir()
	keysPath := filepath.Join(dir, "authorized_keys")

	other, err := sshkey.Generate()
	if err != nil {
		t.Fatalf("generate unrelated key: %v", err)
	}
	otherLine := string(ssh.MarshalAuthorizedKey(other.Public)) + " someone-else\n"
	if err := os.WriteFile(keysPath, []byte(otherLine), 0o600); err != nil {
		t.Fatalf("seed authorized_keys: %v", err)
	}

	srv, err := testssh.New(testssh.Options{
		AuthorizedKeysPath: keysPath,
		Username:           "hometower",
		Platform:           testssh.DefaultWindowsPlatform,
		WindowsPlatform:    testssh.DefaultWindowsPlatform,
	})
	if err != nil {
		t.Fatalf("start isolated windows ssh: %v", err)
	}
	t.Cleanup(srv.Close)
	host, port := srv.Host()
	return &isolatedSSH{server: srv, host: host, port: port, keysPath: keysPath}, otherLine
}

func windowsBody(target *isolatedSSH) map[string]any {
	return map[string]any{
		"alias": "winbox", "address": target.host, "port": target.port,
		"username": "hometower", "osFamily": "windows", "protocol": "ssh",
	}
}

// ---------------------------------------------------------------------------
// 1: the whole takeover, the Windows inspection commands and the online
// revocation
// ---------------------------------------------------------------------------

func TestP2WindowsDeviceIsTakenOverAndInspectedWithWindowsCommands(t *testing.T) {
	target, otherLine := newIsolatedWindows(t)
	credentials := keyring.NewMemory()
	c := startM2Console(t, t.TempDir(), credentials, m2Options{})
	defer c.stop()

	id := registerAndManage(t, c, target, windowsBody(target))

	device := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	if device["osFamily"] != "windows" || device["protocol"] != "ssh" {
		t.Fatalf("a Windows device must keep its platform: %v", device)
	}
	if device["adoption"] != "managed" {
		t.Fatalf("a verified device must be managed: %v", device)
	}
	if !strings.Contains(stringOf(t, device, "platform"), "Windows") {
		t.Fatalf("the fixed Windows probe must record the platform: %v", device["platform"])
	}
	if target.server.WindowsProbeExecCount() == 0 {
		t.Fatal("the fixed Windows probe must have run")
	}
	if target.server.ExecCountFor("uname -srm") != 0 {
		t.Fatal("the POSIX probe must never run against a Windows device")
	}

	// The guide carries the Windows specific steps.
	wizard := c.mustGet("/api/local/devices/"+id+"/wizard", http.StatusOK)["wizard"].(map[string]any)
	if stringOf(t, wizard, "osFamily") != "windows" {
		t.Fatalf("the guide must state the family: %v", wizard)
	}
	if !strings.Contains(stringOf(t, wizard, "setupHint"), "administrators_authorized_keys") {
		t.Fatalf("a Windows guide must warn about the administrators file: %v", wizard["setupHint"])
	}
	install := stringOf(t, wizard, "installCommand")
	if !strings.Contains(install, "icacls") || !strings.Contains(install, "UTF8Encoding($false)") {
		t.Fatalf("the install command must append UTF-8 without a BOM and restrict the ACL: %q", install)
	}
	if !strings.Contains(stringOf(t, wizard, "removalCommand"), "Move-Item") {
		t.Fatalf("the removal command must replace the file atomically: %v", wizard["removalCommand"])
	}

	c.whitelist(id, []string{"C:"}, []string{"sshd"})
	clientID, token := c.newClient("windows agent")
	c.grant(clientID, id, "device_profile", "disk_usage", "service_health")

	// disk_usage("C:") runs the fixed Windows command and reports exact bytes.
	disk := c.mustCall(token, "disk_usage", map[string]any{"device_id": id, "mount": "C:"})
	if disk["resultCode"] != "ok" {
		t.Fatalf("the whitelisted drive must answer: %v", disk)
	}
	volumes := disk["data"].(map[string]any)["volumes"].([]any)
	if len(volumes) != 1 {
		t.Fatalf("only the requested drive may be returned, got %v", volumes)
	}
	volume := volumes[0].(map[string]any)
	if volume["mount"] != "C:" {
		t.Fatalf("the drive must be reported as C:, got %v", volume["mount"])
	}
	if total, ok := volume["totalBytes"].(float64); !ok || total != 107374182400 {
		t.Fatalf("the size must be exact, got %v", volume["totalBytes"])
	}
	if used, ok := volume["usedBytes"].(float64); !ok || used != 107374182400-53687091200 {
		t.Fatalf("the used bytes must be size minus free space, got %v", volume["usedBytes"])
	}
	if volume["usedPercent"] != float64(50) {
		t.Fatalf("the percentage must be computed, got %v", volume["usedPercent"])
	}
	if target.server.WindowsDiskUsageExecCount() != 1 {
		t.Fatalf("the Windows disk command must run exactly once, got %d", target.server.WindowsDiskUsageExecCount())
	}
	if target.server.DiskUsageExecCount() != 0 || target.server.MacOSDiskUsageExecCount() != 0 {
		t.Fatal("a POSIX df command must never run against a Windows device")
	}

	// A drive outside the whitelist, and a path that is not a drive at all,
	// are refused before anything runs.
	before := target.server.WindowsDiskUsageExecCount()
	for _, mount := range []string{"D:", "C:\\Windows", "\\\\server\\share", "/var", "C:;"} {
		if code := c.callCode(token, "disk_usage", map[string]any{"device_id": id, "mount": mount}); code != "denied_mount_not_allowed" {
			t.Fatalf("the mount %q must be refused, got %s", mount, code)
		}
	}
	if target.server.WindowsDiskUsageExecCount() != before {
		t.Fatal("a refused mount must never reach the managed device")
	}

	// service_health needs a one-time approval and then runs the fixed
	// PowerShell command once.
	pending := c.mustCall(token, "service_health", serviceArgs(id, "sshd"))
	if pending["resultCode"] != "approval_pending" {
		t.Fatalf("the first service_health call must wait for an approval, got %v", pending)
	}
	if target.server.WindowsServiceExecCount() != 0 {
		t.Fatal("nothing may run on the managed device before the approval")
	}

	requestID := stringOf(t, pending, "requestId")
	c.approve(requestID)
	done := c.mustCall(token, "service_health", serviceArgs(id, "sshd"))
	if done["resultCode"] != "ok" || done["ok"] != true {
		t.Fatalf("the approved call must succeed, got %v", done)
	}
	service := done["data"].(map[string]any)["service"].(map[string]any)
	if service["name"] != "sshd" || service["state"] != "active" || service["enabled"] != true {
		t.Fatalf("the Windows service summary is wrong: %v", service)
	}
	if target.server.WindowsServiceExecCount() != 1 {
		t.Fatalf("the approved call must run the Windows command exactly once, got %d", target.server.WindowsServiceExecCount())
	}
	if target.server.ServiceExecCount() != 0 || target.server.MacOSServiceExecCount() != 0 {
		t.Fatal("a POSIX service command must never run against a Windows device")
	}

	// A replay of the consumed approval is refused and runs nothing.
	replayArgs := serviceArgs(id, "sshd")
	replayArgs["approval_request_id"] = requestID
	if code := c.callCode(token, "service_health", replayArgs); code != "denied_approval_replayed" {
		t.Fatalf("a replay must be refused, got %s", code)
	}
	if target.server.WindowsServiceExecCount() != 1 {
		t.Fatalf("a replay must never run again, got %d", target.server.WindowsServiceExecCount())
	}

	// A reconnect keeps the binding and the online state.
	again := c.mustPost("/api/local/devices/"+id+"/reconnect", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if again["online"] != true {
		t.Fatalf("a reconnect must report the device online: %v", again)
	}

	// The online revocation removes exactly the device key with the Windows
	// atomic replace, and the removal is read back.
	result := c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if result["remoteCleanupPending"] != false || result["cleaned"] != true {
		t.Fatalf("an online revocation must confirm the remote cleanup: %v", result)
	}
	if result["cleanupVerification"] != "remote_verified" {
		t.Fatalf("a machine verified removal must be recorded as remote_verified: %v", result)
	}
	if target.server.AtomicWrites() == 0 {
		t.Fatal("the account file must have been replaced atomically")
	}
	remote := target.remoteKeys(t)
	if sshkey.HasLine([]byte(remote), deviceKeyOf(t, stringOf(t, wizard, "authorizedKeyLine"))) {
		t.Fatalf("the device key must be gone from the account: %q", remote)
	}
	if !strings.Contains(remote, strings.TrimSpace(otherLine)) {
		t.Fatalf("an unrelated key must survive untouched: %q", remote)
	}
	if refs := credentials.Refs(); len(refs) != 0 {
		t.Fatalf("the device credential must be deleted, got %v", refs)
	}
}

// ---------------------------------------------------------------------------
// 2: a Windows whitelist only ever holds a drive letter
// ---------------------------------------------------------------------------

func TestP2WindowsWhitelistOnlyAcceptsADriveLetter(t *testing.T) {
	target, _ := newIsolatedWindows(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()

	added := c.mustPost("/api/local/devices", windowsBody(target), http.StatusCreated)
	id := stringOf(t, deviceOf(t, added), "id")

	refused := []string{
		"C:\\Windows",
		"\\\\server\\share",
		"C:\\..",
		"C: ",
		"C:;",
		"/var",
		"",
	}
	for _, mount := range refused {
		status, payload := c.do(http.MethodPost, "/api/local/device-policies", map[string]any{
			"deviceId": id, "allowedMounts": []string{mount}, "allowedServices": []string{},
		})
		if status != http.StatusBadRequest || payload["code"] != "invalid_input" {
			t.Fatalf("the mount %q must be refused with 400, got %d %v", mount, status, payload)
		}
	}

	// An accepted entry is stored in canonical form, so "c:\" and "C:" are one
	// and the same whitelist entry.
	policy := c.mustPost("/api/local/device-policies", map[string]any{
		"deviceId": id, "allowedMounts": []string{"c:\\"}, "allowedServices": []string{"sshd"},
	}, http.StatusOK)["policy"].(map[string]any)
	mounts := policy["allowedMounts"].([]any)
	if len(mounts) != 1 || mounts[0] != "C:" {
		t.Fatalf("a Windows drive must be normalized to an upper case letter and a colon, got %v", mounts)
	}

	// A Linux device keeps the POSIX rule and refuses a drive letter.
	linux := c.mustPost("/api/local/devices", map[string]any{
		"alias": "node", "address": target.host, "port": target.port, "username": "hometower",
	}, http.StatusCreated)
	linuxID := stringOf(t, deviceOf(t, linux), "id")
	status, payload := c.do(http.MethodPost, "/api/local/device-policies", map[string]any{
		"deviceId": linuxID, "allowedMounts": []string{"C:"}, "allowedServices": []string{},
	})
	if status != http.StatusBadRequest || payload["code"] != "invalid_input" {
		t.Fatalf("a Linux device must refuse a drive letter, got %d %v", status, payload)
	}
}

// ---------------------------------------------------------------------------
// 3: registration still refuses every combination HomeTower cannot inspect
// ---------------------------------------------------------------------------

func TestP2WindowsRegistrationRefusesEveryUnsupportedCombination(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()

	base := func() map[string]any {
		return map[string]any{"alias": "node", "address": "127.0.0.1", "port": 22, "username": "hometower"}
	}

	accepted := base()
	accepted["osFamily"] = "windows"
	accepted["protocol"] = "ssh"
	if device := deviceOf(t, c.mustPost("/api/local/devices", accepted, http.StatusCreated)); device["osFamily"] != "windows" {
		t.Fatalf("windows over ssh must be accepted, got %v", device)
	}

	for _, protocol := range []string{"adb-tcp", "adb-tls", "telnet"} {
		body := base()
		body["osFamily"] = "windows"
		body["protocol"] = protocol
		status, payload := c.do(http.MethodPost, "/api/local/devices", body)
		if status != http.StatusBadRequest || payload["code"] != "invalid_input" {
			t.Fatalf("windows over %q must be refused with 400, got %d %v", protocol, status, payload)
		}
	}

	for _, family := range []string{"android", "plan9"} {
		body := base()
		body["osFamily"] = family
		status, payload := c.do(http.MethodPost, "/api/local/devices", body)
		if status != http.StatusBadRequest || payload["code"] != "invalid_input" {
			t.Fatalf("the os family %q must be refused with 400, got %d %v", family, status, payload)
		}
	}

	devices := c.mustGet("/api/local/devices", http.StatusOK)["devices"].([]any)
	if len(devices) != 1 {
		t.Fatalf("only the one accepted registration may exist, got %v", devices)
	}
}
