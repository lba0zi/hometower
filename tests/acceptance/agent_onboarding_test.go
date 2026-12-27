package acceptance

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshkey"
	"github.com/lba0zi/hometower/internal/testssh"
	"golang.org/x/crypto/ssh"
)

func TestAgentOnboardingProposalsFlowAndAPIs(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()

	lead := domain.DiscoveryLead{
		ID:           "lead-0123456789ab",
		DeviceName:   "HomeNAS",
		Hostname:     "homenas.local",
		Address:      "192.0.2.50",
		Port:         22,
		ServiceType:  "_ssh._tcp.local.",
		Source:       "mdns",
		Vendor:       "Synology",
		MACPrefix:    "00:11:32",
		DeviceKind:   "server",
		OSHint:       domain.OSFamilyLinux,
		ProtocolHint: domain.ProtocolSSH,
		Services:     []string{"SSH", "SMB"},
		Sources:      []string{"mdns", "arp", "netbios"},
		State:        domain.LeadPending,
		DiscoveredAt: time.Now().UTC(),
	}
	if err := c.ledger.SaveLead(lead); err != nil {
		t.Fatalf("seed lead: %v", err)
	}

	// Existing clients created without the flags stay scope-locked.
	oldID, oldToken := c.newClient("legacy agent")
	if code := c.callCode(oldToken, "discovered_devices", nil); code != "denied_scope" {
		t.Fatalf("an existing default client must be denied_scope, got %s", code)
	}
	payload := c.mustPost("/api/local/agents/"+oldID+"/capabilities", map[string]any{
		"allowDiscoveryRead": true, "allowOnboardingRequest": true,
	}, http.StatusOK)
	if payload["client"].(map[string]any)["allowDiscoveryRead"] != true {
		t.Fatalf("capability update not reflected: %v", payload)
	}

	// A fresh client gets whatever flags are passed on creation.
	created := c.mustPost("/api/local/clients", map[string]any{
		"displayName": "onboarding copilot", "allowDiscoveryRead": true, "allowOnboardingRequest": false,
	}, http.StatusCreated)
	client := created["client"].(map[string]any)
	clientID := stringOf(t, client, "id")
	token := stringOf(t, created, "token")
	if client["allowDiscoveryRead"] != true || client["allowOnboardingRequest"] != false {
		t.Fatalf("unexpected capability defaults: %v", client)
	}

	listed := c.mustCall(token, "discovered_devices", nil)
	if listed["resultCode"] != "ok" {
		t.Fatalf("discovered_devices failed: %v", listed)
	}
	encodedListed, _ := json.Marshal(listed)
	for _, forbidden := range []string{"192.0.2.50", "00:11:32", "address", "fingerprint"} {
		if strings.Contains(string(encodedListed), forbidden) {
			t.Fatalf("discovered_devices leaked %q: %s", forbidden, encodedListed)
		}
	}
	devices := listed["data"].(map[string]any)["devices"].([]any)
	if len(devices) != 1 {
		t.Fatalf("expected one lead, got %v", devices)
	}
	entry := devices[0].(map[string]any)
	leadRef := stringOf(t, entry, "lead_ref")
	if entry["onboarding_status"] != "not_added" || entry["os_hint"] != "linux" || entry["device_kind"] != "server" {
		t.Fatalf("unexpected redacted lead: %v", entry)
	}

	guide := c.mustCall(token, "onboarding_guide", map[string]any{"lead_ref": leadRef})
	if guide["resultCode"] != "ok" {
		t.Fatalf("onboarding_guide failed: %v", guide)
	}
	guideData := guide["data"].(map[string]any)
	if guideData["can_request_onboarding"] != false || !strings.Contains(stringOf(t, guideData, "summary"), "Synology") {
		t.Fatalf("unexpected guide: %v", guideData)
	}

	// Without the onboarding request opt-in the tool is refused.
	if code := c.callCode(token, "request_onboarding", map[string]any{
		"lead_ref": leadRef, "suggested_username": "hometower",
	}); code != "denied_scope" {
		t.Fatalf("request_onboarding must be denied_scope before opt-in, got %s", code)
	}
	c.mustPost("/api/local/agents/"+clientID+"/capabilities", map[string]any{
		"allowOnboardingRequest": true,
	}, http.StatusOK)

	if code := c.callCode(token, "request_onboarding", map[string]any{
		"lead_ref": leadRef, "suggested_username": "Admin",
	}); code != "denied_invalid_argument" {
		t.Fatalf("privileged username must be denied_invalid_argument, got %s", code)
	}
	requested := c.mustCall(token, "request_onboarding", map[string]any{
		"lead_ref": leadRef, "suggested_username": "hometower",
		"suggested_alias": "HomeNAS", "note": "please onboard",
	})
	if requested["resultCode"] != "ok" {
		t.Fatalf("request_onboarding failed: %v", requested)
	}
	requestData := requested["data"].(map[string]any)
	if requestData["status"] != "pending_operator_confirmation" {
		t.Fatalf("unexpected request status: %v", requestData)
	}
	proposalID := stringOf(t, requestData, "proposal_id")

	proposals := c.mustGet("/api/local/proposals", http.StatusOK)["proposals"].([]any)
	if len(proposals) != 1 {
		t.Fatalf("expected one proposal, got %v", proposals)
	}
	proposal := proposals[0].(map[string]any)
	if proposal["status"] != "pending" || proposal["clientId"] != clientID ||
		proposal["suggestedUsername"] != "hometower" || proposal["deviceName"] != "HomeNAS" {
		t.Fatalf("unexpected proposal record: %v", proposal)
	}
	// The pending status is visible through the redacted discovery list.
	listedPending := c.mustCall(token, "discovered_devices", nil)
	pendingEntry := listedPending["data"].(map[string]any)["devices"].([]any)[0].(map[string]any)
	if pendingEntry["onboarding_status"] != "proposal_pending" {
		t.Fatalf("pending proposal status missing: %v", pendingEntry)
	}

	// Approval is a local-console action and registers a pending_verify device.
	approved := c.mustPost("/api/local/proposals/"+proposalID+"/approve", map[string]any{
		"alias": "Office NAS", "username": "hometower",
	}, http.StatusOK)
	device := deviceOf(t, approved)
	if device["adoption"] != "pending_verify" || device["alias"] != "Office NAS" ||
		device["address"] != "192.0.2.50" || device["osFamily"] != "linux" || device["protocol"] != "ssh" {
		t.Fatalf("approval did not register the device correctly: %v", device)
	}
	approvedProposal := approved["proposal"].(map[string]any)
	if approvedProposal["status"] != "approved" || approvedProposal["deviceId"] != stringOf(t, device, "id") {
		t.Fatalf("approval did not link the proposal: %v", approvedProposal)
	}
	if len(c.mustGet("/api/local/devices", http.StatusOK)["devices"].([]any)) != 1 {
		t.Fatal("approved proposal must register exactly one device")
	}

	// A second request can be rejected without creating a device.
	second := c.mustCall(token, "request_onboarding", map[string]any{
		"lead_ref": leadRef, "suggested_username": "hometower",
	})
	secondID := stringOf(t, second["data"].(map[string]any), "proposal_id")
	rejected := c.mustPost("/api/local/proposals/"+secondID+"/reject", map[string]any{}, http.StatusOK)
	if rejected["proposal"].(map[string]any)["status"] != "rejected" {
		t.Fatalf("reject did not mark the proposal: %v", rejected)
	}
	if len(c.mustGet("/api/local/devices", http.StatusOK)["devices"].([]any)) != 1 {
		t.Fatal("a rejected proposal must never create a device")
	}

	// Audit records are redacted and cover request, approve and reject.
	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	encodedEvents, _ := json.Marshal(events)
	for _, forbidden := range []string{"192.0.2.50", "00:11:32"} {
		if strings.Contains(string(encodedEvents), forbidden) {
			t.Fatalf("audit leaked %q: %s", forbidden, encodedEvents)
		}
	}
	for _, action := range []string{"onboarding_proposal_request", "onboarding_proposal_approve", "onboarding_proposal_reject"} {
		if !strings.Contains(string(encodedEvents), action) {
			t.Fatalf("audit missing %s: %s", action, encodedEvents)
		}
	}
}

func TestEmergencyStopCancelsPendingProposalsOverHTTP(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	if err := c.ledger.SaveLead(domain.DiscoveryLead{
		ID: "lead-aaaaaaaaaaaa", DeviceName: "HomeNAS", Address: "192.0.2.51", Port: 22,
		Source: "mdns", Vendor: "Synology", OSHint: domain.OSFamilyLinux,
		ProtocolHint: domain.ProtocolSSH, Services: []string{"SSH"}, State: domain.LeadPending,
		DiscoveredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed lead: %v", err)
	}
	created := c.mustPost("/api/local/clients", map[string]any{
		"displayName": "stop agent", "allowDiscoveryRead": true, "allowOnboardingRequest": true,
	}, http.StatusCreated)
	token := stringOf(t, created, "token")
	listed := c.mustCall(token, "discovered_devices", nil)
	devices := listed["data"].(map[string]any)["devices"].([]any)
	if len(devices) != 1 {
		t.Fatalf("expected one lead, got %v", devices)
	}
	leadRef := stringOf(t, devices[0].(map[string]any), "lead_ref")
	requested := c.mustCall(token, "request_onboarding", map[string]any{
		"lead_ref": leadRef, "suggested_username": "hometower",
	})
	proposalID := stringOf(t, requested["data"].(map[string]any), "proposal_id")

	c.mustPost("/api/local/emergency-stop", map[string]any{}, http.StatusOK)
	proposals := c.mustGet("/api/local/proposals", http.StatusOK)["proposals"].([]any)
	entry := proposals[0].(map[string]any)
	if entry["id"] != proposalID || entry["status"] != "canceled" {
		t.Fatalf("emergency stop must cancel pending proposals: %v", entry)
	}
	if code := c.callCode(token, "request_onboarding", map[string]any{
		"lead_ref": leadRef, "suggested_username": "hometower",
	}); code != "denied_emergency_stop" {
		t.Fatalf("onboarding request during stop must be denied_emergency_stop, got %s", code)
	}
	c.mustPost("/api/local/emergency-stop/reset", map[string]any{}, http.StatusOK)
	if code := c.callCode(token, "request_onboarding", map[string]any{
		"lead_ref": leadRef, "suggested_username": "hometower",
	}); code != "ok" {
		t.Fatalf("fresh request after stop must work, got %s", code)
	}
}

func newPasswordSSH(t *testing.T, password string, keyboardInteractive bool) *isolatedSSH {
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
		AuthorizedKeysPath:             keysPath,
		Username:                       "hometower",
		Password:                       password,
		PasswordViaKeyboardInteractive: keyboardInteractive,
		Platform:                       "Linux 6.0.0-isolated x86_64",
	})
	if err != nil {
		t.Fatalf("start isolated password ssh: %v", err)
	}
	t.Cleanup(srv.Close)
	host, port := srv.Host()
	return &isolatedSSH{server: srv, host: host, port: port, keysPath: keysPath}
}

func TestOneTimePasswordKeyInstallRefusesUnpinnedAndMismatchedHosts(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()

	added := c.mustPost("/api/local/devices", map[string]any{
		"alias": "nas", "address": target.host, "port": target.port, "username": "hometower",
	}, http.StatusCreated)
	id := stringOf(t, deviceOf(t, added), "id")
	before := target.remoteKeys(t)

	// Refused before the host key fingerprint is confirmed.
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
	if status == http.StatusOK {
		t.Fatalf("install-key must be refused before host key confirmation: %v", payload)
	}
	if target.remoteKeys(t) != before {
		t.Fatal("a refused install must not modify the remote account")
	}

	probe := c.mustPost("/api/local/devices/"+id+"/probe", map[string]any{}, http.StatusOK)["probe"].(map[string]any)
	wizard := c.mustPost("/api/local/devices/"+id+"/confirm", map[string]any{
		"algorithm": stringOf(t, probe, "algorithm"), "fingerprint": stringOf(t, probe, "fingerprint"),
	}, http.StatusOK)["wizard"].(map[string]any)
	if stringOf(t, wizard, "authorizedKeyLine") == "" {
		t.Fatal("confirm must return the restricted authorized key line")
	}
	bound := stringOf(t, firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK)), "hostKeyFingerprint")

	// Rotate the host key: the install must abort before authentication and
	// keep the binding.
	rotated, err := testssh.NewHostSigner()
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	target.server.SetHostKey(rotated)
	status, payload = c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
	if status == http.StatusOK {
		t.Fatalf("a changed host key must refuse the install: %v", payload)
	}
	if payload["hostKeyMismatch"] == nil {
		t.Fatalf("a host key mismatch must return the structured diff: %v", payload)
	}
	if target.remoteKeys(t) != before {
		t.Fatal("a mismatched host key must never modify the remote account")
	}
	if got := stringOf(t, firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK)), "hostKeyFingerprint"); got != bound {
		t.Fatal("a mismatch must never overwrite the confirmed binding")
	}
}

func TestSSHKeyOnlyLoginIsNotAWrongPassword(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, _ := onboard(t, c, target)
	base := "/api/local/devices/" + id
	before := target.remoteKeys(t)
	status, answer := c.do(http.MethodPost, base+"/install-key", map[string]any{"password": "unused-fixture"})
	if status == http.StatusOK || answer["code"] != "ssh_password_unavailable" || target.remoteKeys(t) != before {
		t.Fatalf("key-only login: %v", answer)
	}
	wizard := c.mustGet(base+"/wizard", http.StatusOK)["wizard"].(map[string]any)
	if f, ok := wizard["failure"].(map[string]any); !ok || f["code"] != "ssh_password_unavailable" || f["retryable"] != false {
		t.Fatal("missing key-only hint")
	}
}

func TestOneTimePasswordKeyInstallSucceedsAndLeavesNoSecret(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	credentials := keyring.NewMemory()
	c := startLocalConsole(t, t.TempDir(), credentials, discovery.NewStatic())
	defer c.stop()

	id, line := onboard(t, c, target)

	pin := c.mustGet("/api/local/devices/"+id+"/wizard", http.StatusOK)["wizard"].(map[string]any)["hostKeyFingerprint"]
	if code, _ := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password, "passwordMode": "remember", "expectedFingerprint": pin}); code == http.StatusOK || len(credentials.Refs()) != 1 {
		t.Fatal("ordinary SSH account must remain single-use")
	}

	// A wrong password is refused and changes nothing.
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": "wrong-password-value"})
	if status == http.StatusOK {
		t.Fatalf("a wrong password must be refused: %v", payload)
	}
	failure, ok := payload["failure"].(map[string]any)
	if !ok || failure["code"] != "ssh_password_rejected" || payload["code"] != failure["code"] || failure["stage"] != "credentials" || failure["outcome"] != "denied" || failure["retryable"] != true {
		t.Fatalf("misclassified password failure: %v", payload)
	}
	response, _ := json.Marshal(payload)
	if bytes.Contains(response, []byte("wrong-password-value")) || bytes.Contains(response, []byte("ssh_key_rejected")) {
		t.Fatal("leaking or incorrect password response")
	}
	if strings.Contains(target.remoteKeys(t), "hometower-device-"+id) {
		t.Fatal("a failed password install must not write the key")
	}

	// The correct password installs the restricted key and verifies it.
	result := c.mustPost("/api/local/devices/"+id+"/install-key", map[string]any{"password": password}, http.StatusOK)["result"].(map[string]any)
	device := result["device"].(map[string]any)
	if result["online"] != true || device["adoption"] != "managed" || device["reachability"] != "online" {
		t.Fatalf("password install must verify and connect the device: %v", result)
	}
	remote := target.remoteKeys(t)
	if !strings.Contains(remote, "restrict,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty") {
		t.Fatalf("the installed key must be restricted: %q", remote)
	}
	if strings.Count(remote, "hometower-device-"+id) != 1 {
		t.Fatalf("the restricted key must be installed exactly once: %q", remote)
	}
	if !strings.Contains(remote, "someone-else") {
		t.Fatalf("the unrelated key must survive: %q", remote)
	}
	if strings.TrimSpace(line) == "" {
		t.Fatal("the wizard line must not be empty")
	}

	// Repeating the install is idempotent.
	c.mustPost("/api/local/devices/"+id+"/install-key", map[string]any{"password": password}, http.StatusOK)
	if strings.Count(target.remoteKeys(t), "hometower-device-"+id) != 1 {
		t.Fatal("a repeated password install must not duplicate the key")
	}

	// The password never reaches the audit trail or the SQLite ledger file.
	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	encodedEvents, _ := json.Marshal(events)
	if strings.Contains(string(encodedEvents), password) {
		t.Fatalf("audit leaked the password: %s", encodedEvents)
	}
	raw, err := c.ledger.LedgerBytes()
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if bytes.Contains(raw, []byte(password)) {
		t.Fatal("the ledger file must never contain the one-time password")
	}
	for _, event := range events {
		entry := event.(map[string]any)
		if entry["action"] == "device_key_install" {
			if strings.Contains(stringOf(t, entry, "note"), password) {
				t.Fatalf("audit note leaked the password: %v", entry)
			}
		}
	}
}

func TestOneTimePasswordKeyInstallFailsClosedOnReadError(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, _ := onboard(t, c, target)
	before := target.remoteKeys(t)

	// A real SSH command error is not a missing file: the install must fail
	// closed and leave the existing account file untouched.
	target.server.SetFailReadKeys(true)
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
	if status == http.StatusOK {
		t.Fatalf("a real non-missing read error must refuse the install: %v", payload)
	}
	if target.remoteKeys(t) != before {
		t.Fatal("a failed read must never clobber the existing authorized_keys file")
	}
	if strings.Contains(target.remoteKeys(t), "hometower-device-"+id) {
		t.Fatal("no key may be installed after a failed read")
	}
}

func TestOneTimePasswordKeyInstallCreatesAMissingAccountFile(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	if err := os.Remove(target.keysPath); err != nil {
		t.Fatalf("remove authorized_keys: %v", err)
	}
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, _ := onboard(t, c, target)

	result := c.mustPost("/api/local/devices/"+id+"/install-key", map[string]any{"password": password}, http.StatusOK)["result"].(map[string]any)
	device := result["device"].(map[string]any)
	if result["online"] != true || device["adoption"] != "managed" {
		t.Fatalf("a missing authorized_keys file must be created and verified: %v", result)
	}
	if !strings.Contains(target.remoteKeys(t), "hometower-device-"+id) {
		t.Fatal("the restricted key must be installed when the account file was missing")
	}
}

func TestInstallKeyIsRefusedWhileEmergencyStopEngaged(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	added := c.mustPost("/api/local/devices", map[string]any{
		"alias": "nas", "address": "192.0.2.60", "port": 22, "username": "hometower",
	}, http.StatusCreated)
	id := stringOf(t, deviceOf(t, added), "id")

	c.mustPost("/api/local/emergency-stop", map[string]any{}, http.StatusOK)
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": "one-time-password"})
	if status != http.StatusConflict || payload["code"] != "emergency_stop" {
		t.Fatalf("install-key must be refused while the emergency stop is engaged, got %d %v", status, payload)
	}
}

func TestOneTimePasswordKeyInstallSupportsKeyboardInteractive(t *testing.T) {
	const password = "Pam-One-Time-77"
	target := newPasswordSSH(t, password, true)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, _ := onboard(t, c, target)

	result := c.mustPost("/api/local/devices/"+id+"/install-key", map[string]any{"password": password}, http.StatusOK)["result"].(map[string]any)
	device := result["device"].(map[string]any)
	if result["online"] != true || device["adoption"] != "managed" {
		t.Fatalf("keyboard-interactive password install must succeed: %v", result)
	}
	if !strings.Contains(target.remoteKeys(t), "hometower-device-"+id) {
		t.Fatal("the restricted key must be installed through keyboard-interactive")
	}
}
