package acceptance

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/demo"
	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/onboarding"
	"github.com/lba0zi/hometower/internal/server"
	"github.com/lba0zi/hometower/internal/sshkey"
	"github.com/lba0zi/hometower/internal/store"
	"github.com/lba0zi/hometower/internal/testssh"
	"github.com/lba0zi/hometower/internal/webui"
	"golang.org/x/crypto/ssh"
)

// ---------------------------------------------------------------------------
// isolated fixtures
// ---------------------------------------------------------------------------

type isolatedSSH struct {
	server   *testssh.Server
	host     string
	port     int
	keysPath string
}

// newIsolatedSSH starts a loopback SSH server with one unrelated key already
// installed in the restricted account.
func newIsolatedSSH(t *testing.T) (*isolatedSSH, string) {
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
		Platform:           "Linux 6.0.0-isolated x86_64",
	})
	if err != nil {
		t.Fatalf("start isolated ssh: %v", err)
	}
	t.Cleanup(srv.Close)
	host, port := srv.Host()
	return &isolatedSSH{server: srv, host: host, port: port, keysPath: keysPath}, otherLine
}

func (s *isolatedSSH) remoteKeys(t *testing.T) string {
	t.Helper()
	data, err := s.server.ReadAuthorizedKeys()
	if err != nil {
		t.Fatalf("read remote keys: %v", err)
	}
	return string(data)
}

func (s *isolatedSSH) install(t *testing.T, line string) {
	t.Helper()
	current := s.remoteKeys(t)
	if !strings.HasSuffix(current, "\n") && current != "" {
		current += "\n"
	}
	if err := os.WriteFile(s.keysPath, []byte(current+line+"\n"), 0o600); err != nil {
		t.Fatalf("install key: %v", err)
	}
}

type localConsole struct {
	t       *testing.T
	base    string
	token   string
	client  *http.Client
	dir     string
	keyring *keyring.Memory
	ledger  *store.Store
	// gate is the M2 inspection gate; it is nil for a console that was
	// started without agent credentials.
	gate *control.Manager
	stop func()
}

func startLocalConsole(t *testing.T, dir string, credentials *keyring.Memory, provider discovery.Provider) *localConsole {
	t.Helper()
	ledger, err := store.OpenInDir(dir)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	manager, err := onboarding.New(onboarding.Config{
		Store:     ledger,
		Keyring:   credentials,
		Discovery: discovery.NewService(provider),
	})
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	assets, err := webui.Assets()
	if err != nil {
		t.Fatalf("assets: %v", err)
	}
	srv, err := server.New(server.Config{
		Addr:       "127.0.0.1:0",
		Mode:       server.ModeLocal,
		Onboarding: manager,
		Keyring:    credentials.Status(),
		Web:        assets,
		WebBuilt:   webui.Built(),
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

	c := &localConsole{
		t:       t,
		base:    "http://" + listener.Addr().String(),
		token:   srv.Token(),
		client:  &http.Client{Timeout: 30 * time.Second},
		dir:     dir,
		keyring: credentials,
		ledger:  ledger,
	}
	c.stop = func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the local console did not shut down")
		}
		if err := ledger.Close(); err != nil {
			t.Fatalf("close ledger: %v", err)
		}
	}
	return c
}

func (c *localConsole) do(method, path string, body any) (int, map[string]any) {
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
		req.Header.Set(server.CSRFHeader, c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	out := map[string]any{}
	if len(bytes.TrimSpace(payload)) > 0 {
		if err := json.Unmarshal(payload, &out); err != nil {
			c.t.Fatalf("decode %q: %v", payload, err)
		}
	}
	return resp.StatusCode, out
}

func (c *localConsole) mustPost(path string, body any, want int) map[string]any {
	c.t.Helper()
	status, payload := c.do(http.MethodPost, path, body)
	if status != want {
		c.t.Fatalf("POST %s: expected %d, got %d (%v)", path, want, status, payload)
	}
	return payload
}

func (c *localConsole) mustGet(path string, want int) map[string]any {
	c.t.Helper()
	status, payload := c.do(http.MethodGet, path, nil)
	if status != want {
		c.t.Fatalf("GET %s: expected %d, got %d (%v)", path, want, status, payload)
	}
	return payload
}

func deviceOf(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	device, ok := payload["device"].(map[string]any)
	if !ok {
		t.Fatalf("no device in payload: %v", payload)
	}
	return device
}

func firstDevice(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	devices, ok := payload["devices"].([]any)
	if !ok || len(devices) == 0 {
		t.Fatalf("no device in payload: %v", payload)
	}
	return devices[0].(map[string]any)
}

func stringOf(t *testing.T, payload map[string]any, key string) string {
	t.Helper()
	value, ok := payload[key].(string)
	if !ok {
		t.Fatalf("field %q is missing or not a string in %v", key, payload)
	}
	return value
}

// onboard walks the manual path up to the wizard and returns the device id
// and the exact authorized_keys line an operator would install.
func onboard(t *testing.T, c *localConsole, target *isolatedSSH) (string, string) {
	t.Helper()
	added := c.mustPost("/api/local/devices", map[string]any{
		"alias": "workshop", "address": target.host, "port": target.port, "username": "hometower",
	}, http.StatusCreated)
	device := deviceOf(t, added)
	id := stringOf(t, device, "id")
	if device["adoption"] != "pending_verify" {
		t.Fatalf("a new device must start in pending_verify, got %v", device["adoption"])
	}

	probe := c.mustPost("/api/local/devices/"+id+"/probe", map[string]any{}, http.StatusOK)["probe"].(map[string]any)
	fingerprint := stringOf(t, probe, "fingerprint")
	algorithm := stringOf(t, probe, "algorithm")
	if !strings.HasPrefix(fingerprint, "SHA256:") {
		t.Fatalf("the probe must report a SHA-256 fingerprint, got %q", fingerprint)
	}

	wizard := c.mustPost("/api/local/devices/"+id+"/confirm", map[string]any{
		"algorithm": algorithm, "fingerprint": fingerprint,
	}, http.StatusOK)["wizard"].(map[string]any)
	line := stringOf(t, wizard, "authorizedKeyLine")
	if !strings.Contains(line, "restrict") || !strings.Contains(line, "hometower-device-"+id) {
		t.Fatalf("the wizard line must be restricted and marked: %s", line)
	}
	if strings.Contains(line, "PRIVATE") {
		t.Fatal("the wizard must never carry private key material")
	}
	return id, line
}

// ---------------------------------------------------------------------------
// 1 + 2: manual add, probe, confirm, install, verify, reconnect
// ---------------------------------------------------------------------------

func TestOnboardingReachesManagedAndReconnects(t *testing.T) {
	target, otherLine := newIsolatedSSH(t)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()

	id, line := onboard(t, c, target)

	// Before the key is installed the verification must fail, and the device
	// must not become managed.
	status, _ := c.do(http.MethodPost, "/api/local/devices/"+id+"/verify", map[string]any{})
	if status == http.StatusOK {
		t.Fatal("verification must fail before the public key is installed")
	}

	target.install(t, line)

	result := c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	device := result["device"].(map[string]any)
	if device["adoption"] != "managed" || device["reachability"] != "online" {
		t.Fatalf("a verified device must be managed and online: %v", device)
	}
	if !strings.Contains(stringOf(t, device, "platform"), "isolated") {
		t.Fatalf("the read-only probe should record the platform: %v", device["platform"])
	}

	// Reconnect keeps the binding and the online state.
	again := c.mustPost("/api/local/devices/"+id+"/reconnect", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if again["online"] != true {
		t.Fatalf("a reconnect must report the device online: %v", again)
	}

	// The unrelated key of the account is untouched by the whole flow.
	if !strings.Contains(target.remoteKeys(t), strings.TrimSpace(otherLine)) {
		t.Fatal("the unrelated key must still be installed")
	}
}

// ---------------------------------------------------------------------------
// 3: a changed host key is refused and the binding is kept
// ---------------------------------------------------------------------------

func TestChangedHostKeyIsRefusedAndTheBindingIsKept(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()

	id, line := onboard(t, c, target)
	target.install(t, line)
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)

	before := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	boundFingerprint := stringOf(t, before, "hostKeyFingerprint")

	rotated, err := testssh.NewHostSigner()
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	target.server.SetHostKey(rotated)

	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/reconnect", map[string]any{})
	if status != http.StatusConflict {
		t.Fatalf("a changed host key must be refused with 409, got %d (%v)", status, payload)
	}
	diff, ok := payload["hostKeyMismatch"].(map[string]any)
	if !ok {
		t.Fatalf("the refusal must carry a structured difference: %v", payload)
	}
	if stringOf(t, diff, "expectedFingerprint") != boundFingerprint {
		t.Fatalf("the diff must show the bound fingerprint: %v", diff)
	}
	if stringOf(t, diff, "presentedFingerprint") == boundFingerprint {
		t.Fatalf("the diff must show the presented fingerprint: %v", diff)
	}

	after := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	if stringOf(t, after, "hostKeyFingerprint") != boundFingerprint {
		t.Fatal("a mismatch must never overwrite the confirmed binding")
	}

	// An explicit re-confirmation is required: probe again, then confirm.
	probe := c.mustPost("/api/local/devices/"+id+"/probe", map[string]any{}, http.StatusOK)["probe"].(map[string]any)
	c.mustPost("/api/local/devices/"+id+"/confirm", map[string]any{
		"algorithm": stringOf(t, probe, "algorithm"), "fingerprint": stringOf(t, probe, "fingerprint"),
	}, http.StatusOK)
	rebound := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	if stringOf(t, rebound, "hostKeyFingerprint") == boundFingerprint {
		t.Fatal("an explicit confirmation must replace the binding")
	}
}

// ---------------------------------------------------------------------------
// 4: a locked or unavailable keyring blocks real takeover
// ---------------------------------------------------------------------------

func TestLockedKeyringBlocksTakeoverWithoutAFileFallback(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	credentials := keyring.NewMemory()
	c := startLocalConsole(t, t.TempDir(), credentials, discovery.NewStatic())
	defer c.stop()

	added := c.mustPost("/api/local/devices", map[string]any{
		"alias": "workshop", "address": target.host, "port": target.port, "username": "hometower",
	}, http.StatusCreated)
	id := stringOf(t, deviceOf(t, added), "id")

	credentials.SetLocked(true)

	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/probe", map[string]any{})
	if status != http.StatusServiceUnavailable || payload["code"] != "keyring_locked" {
		t.Fatalf("a locked keyring must block the connection, got %d %v", status, payload)
	}
	status, payload = c.do(http.MethodPost, "/api/local/devices/"+id+"/confirm", map[string]any{
		"algorithm": "ssh-ed25519", "fingerprint": "SHA256:whatever",
	})
	if status != http.StatusServiceUnavailable {
		t.Fatalf("a locked keyring must block the takeover, got %d %v", status, payload)
	}

	credentials.SetUnavailable(true)
	status, payload = c.do(http.MethodPost, "/api/local/devices/"+id+"/probe", map[string]any{})
	if status != http.StatusServiceUnavailable || payload["code"] != "keyring_unavailable" {
		t.Fatalf("an unavailable keyring must block the connection, got %d %v", status, payload)
	}

	// Nothing anywhere on disk may hold key material.
	assertNoPrivateKeyMaterial(t, c.dir)
}

func assertNoPrivateKeyMaterial(t *testing.T, dir string) {
	t.Helper()
	markers := []string{
		"BEGIN " + "OPENSSH " + "PRIVATE " + "KEY",
		"BEGIN " + "RSA " + "PRIVATE " + "KEY",
		"BEGIN " + "PRIVATE " + "KEY",
	}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, marker := range markers {
			if bytes.Contains(data, []byte(marker)) {
				t.Fatalf("%s holds private key material", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
}

// ---------------------------------------------------------------------------
// 5: persistence across a restart, with no private key in the ledger
// ---------------------------------------------------------------------------

func TestLedgerSurvivesARestartWithoutPrivateKeys(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	dir := filepath.Join(t.TempDir(), "data")
	credentials := keyring.NewMemory()

	c := startLocalConsole(t, dir, credentials, discovery.NewStatic())
	id, line := onboard(t, c, target)
	target.install(t, line)
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)

	before := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	fingerprint := stringOf(t, before, "hostKeyFingerprint")
	algorithm := stringOf(t, before, "hostKeyAlgorithm")
	c.stop()

	restarted := startLocalConsole(t, dir, credentials, discovery.NewStatic())
	defer restarted.stop()

	after := firstDevice(t, restarted.mustGet("/api/local/devices", http.StatusOK))
	if stringOf(t, after, "hostKeyFingerprint") != fingerprint || stringOf(t, after, "hostKeyAlgorithm") != algorithm {
		t.Fatal("the confirmed binding must survive a restart")
	}
	if after["adoption"] != "managed" {
		t.Fatalf("the adoption state must survive a restart, got %v", after["adoption"])
	}
	if stringOf(t, after, "keyRef") == "" {
		t.Fatal("the credential reference must survive a restart")
	}

	// The ledger file itself must never hold key material.
	raw, err := restarted.ledger.LedgerBytes()
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	for _, marker := range []string{"BEGIN " + "OPENSSH " + "PRIVATE " + "KEY", "BEGIN " + "PRIVATE " + "KEY"} {
		if bytes.Contains(raw, []byte(marker)) {
			t.Fatal("the ledger file must never hold private key material")
		}
	}
	if !bytes.Contains(raw, []byte(line)) && !bytes.Contains(raw, []byte(stringOf(t, after, "publicKey"))) {
		t.Fatal("the public key is expected in the ledger")
	}
	assertNoPrivateKeyMaterial(t, dir)
}

// ---------------------------------------------------------------------------
// 6: online revocation removes exactly the device key
// ---------------------------------------------------------------------------

func TestOnlineRevokeRemovesOnlyTheDeviceKey(t *testing.T) {
	target, otherLine := newIsolatedSSH(t)
	credentials := keyring.NewMemory()
	c := startLocalConsole(t, t.TempDir(), credentials, discovery.NewStatic())
	defer c.stop()

	id, line := onboard(t, c, target)
	target.install(t, line)
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)

	// A pending approval must be voided by the revocation.
	approval := c.mustPost("/api/local/approvals", map[string]any{
		"client": "client-a", "deviceId": id, "action": "service_health",
		"args": map[string]any{"service": "demo-agent"},
	}, http.StatusCreated)["approval"].(map[string]any)
	requestID := stringOf(t, approval, "requestId")

	result := c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	device := result["device"].(map[string]any)
	if device["adoption"] != "revoked" {
		t.Fatalf("the device must be revoked: %v", device)
	}
	if result["remoteCleanupPending"] != false || result["cleaned"] != true {
		t.Fatalf("an online revocation must confirm the remote cleanup: %v", result)
	}

	// Local access stays refused.
	status, _ := c.do(http.MethodPost, "/api/local/devices/"+id+"/verify", map[string]any{})
	if status != http.StatusConflict {
		t.Fatalf("a revoked device must refuse every connection, got %d", status)
	}
	status, _ = c.do(http.MethodPost, "/api/local/devices/"+id+"/reconnect", map[string]any{})
	if status != http.StatusConflict {
		t.Fatalf("a revoked device must refuse a reconnect, got %d", status)
	}

	// The remote account lost exactly the device key.
	remote := target.remoteKeys(t)
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("parse device line: %v", err)
	}
	if sshkey.HasLine([]byte(remote), public) {
		t.Fatalf("the device key must be gone from the account: %q", remote)
	}
	if !strings.Contains(remote, strings.TrimSpace(otherLine)) {
		t.Fatalf("an unrelated key must survive untouched: %q", remote)
	}

	// The local credential is gone as well.
	if refs := credentials.Refs(); len(refs) != 0 {
		t.Fatalf("the device credential must be deleted, got %v", refs)
	}

	approvals := c.mustGet("/api/local/approvals", http.StatusOK)["approvals"].([]any)
	for _, item := range approvals {
		entry := item.(map[string]any)
		if entry["requestId"] == requestID && entry["decision"] != "canceled" {
			t.Fatalf("the revocation must void the pending approval: %v", entry)
		}
	}
}

// ---------------------------------------------------------------------------
// 7: offline revocation, pending cleanup and the review that clears it
// ---------------------------------------------------------------------------

func TestOfflineRevokeStaysPendingUntilTheReviewConfirmsIt(t *testing.T) {
	target, otherLine := newIsolatedSSH(t)
	credentials := keyring.NewMemory()
	c := startLocalConsole(t, t.TempDir(), credentials, discovery.NewStatic())
	defer c.stop()

	id, line := onboard(t, c, target)
	target.install(t, line)
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)

	target.server.Close()

	result := c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if result["remoteCleanupPending"] != true {
		t.Fatalf("an offline revocation must mark the cleanup pending: %v", result)
	}
	device := result["device"].(map[string]any)
	if device["adoption"] != "revoked" {
		t.Fatalf("the device must be revoked immediately: %v", device)
	}

	// The wizard guidance for a manual removal is available.
	status, payload := c.do(http.MethodGet, "/api/local/devices/"+id+"/wizard", nil)
	if status != http.StatusOK {
		t.Fatalf("the removal guidance must stay available: %d %v", status, payload)
	}
	if stringOf(t, payload["wizard"].(map[string]any), "removalCommand") == "" {
		t.Fatal("a pending cleanup must come with a manual removal command")
	}

	// The device comes back online: local access must still be refused.
	if err := target.server.Restart(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	status, _ = c.do(http.MethodPost, "/api/local/devices/"+id+"/verify", map[string]any{})
	if status != http.StatusConflict {
		t.Fatalf("a revoked device must stay refused after it comes back, got %d", status)
	}
	if target.remoteKeys(t) == "" || !strings.Contains(target.remoteKeys(t), "hometower-device-"+id) {
		t.Fatal("the remote key is still installed at this point")
	}

	// The review retries the cleanup and clears the pending state.
	review := c.mustPost("/api/local/devices/"+id+"/cleanup/retry", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if review["remoteCleanupPending"] != false || review["cleaned"] != true {
		t.Fatalf("the review must confirm the cleanup: %v", review)
	}
	remote := target.remoteKeys(t)
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("parse device line: %v", err)
	}
	if sshkey.HasLine([]byte(remote), public) {
		t.Fatalf("the device key must be gone after the review: %q", remote)
	}
	if !strings.Contains(remote, strings.TrimSpace(otherLine)) {
		t.Fatalf("an unrelated key must survive untouched: %q", remote)
	}
	if refs := credentials.Refs(); len(refs) != 0 {
		t.Fatalf("the credential must be deleted once the cleanup is confirmed, got %v", refs)
	}

	// Local access is still refused after the cleanup.
	status, _ = c.do(http.MethodPost, "/api/local/devices/"+id+"/reconnect", map[string]any{})
	if status != http.StatusConflict {
		t.Fatalf("a revoked device must stay refused, got %d", status)
	}
}

// ---------------------------------------------------------------------------
// 8: demo and local mode are strictly separated
// ---------------------------------------------------------------------------

func TestDemoAndLocalModeAreStrictlySeparated(t *testing.T) {
	// A demo console answers no local route at all.
	engine, err := demo.NewEngine()
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	assets, err := webui.Assets()
	if err != nil {
		t.Fatalf("assets: %v", err)
	}
	demoServer, err := server.New(server.Config{
		Addr: "127.0.0.1:0", Engine: engine, Web: assets, WebBuilt: webui.Built(),
	})
	if err != nil {
		t.Fatalf("demo server: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- demoServer.Serve(ctx, listener) }()
	defer func() {
		cancel()
		<-done
	}()

	client := &http.Client{Timeout: 5 * time.Second}
	for _, path := range []string{"/api/local/devices", "/api/local/discovery", "/api/local/audit"} {
		resp, err := client.Get("http://" + listener.Addr().String() + path)
		if err != nil {
			t.Fatalf("get %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("a demo instance must not serve %s, got %d", path, resp.StatusCode)
		}
	}

	// A local console answers no demo route.
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	for _, path := range []string{"/api/devices", "/api/grants", "/api/audit"} {
		status, _ := c.do(http.MethodGet, path, nil)
		if status != http.StatusNotFound {
			t.Fatalf("a local instance must not serve %s, got %d", path, status)
		}
	}

	// The demo package must not import any real takeover package.
	forbidden := []string{
		"internal/store", "internal/sshclient", "internal/onboarding",
		"internal/discovery", "internal/sshkey", "internal/testssh",
	}
	demoDir := filepath.Join("..", "..", "internal", "demo")
	entries, err := os.ReadDir(demoDir)
	if err != nil {
		t.Fatalf("read demo package: %v", err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(demoDir, entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		for _, path := range forbidden {
			if bytes.Contains(data, []byte(path)) {
				t.Fatalf("%s must not import %s", entry.Name(), path)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// 9: the audit trail is redacted
// ---------------------------------------------------------------------------

func TestAuditTrailIsRedacted(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()

	id, line := onboard(t, c, target)
	target.install(t, line)
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)
	c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)

	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	if len(events) == 0 {
		t.Fatal("the flow must leave audit events")
	}
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	text := string(encoded)

	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("parse line: %v", err)
	}
	base64Key := strings.Fields(string(ssh.MarshalAuthorizedKey(public)))[1]

	forbidden := []string{
		target.host,
		"uname",
		base64Key,
		"PRIVATE",
		"/home/",
		"authorized_keys",
	}
	for _, needle := range forbidden {
		if strings.Contains(text, needle) {
			t.Fatalf("the audit trail leaked %q: %s", needle, text)
		}
	}
}

// ---------------------------------------------------------------------------
// discovery: the service starts paused until switched on, leads never pair
// automatically. The CLI enables discovery by default in local mode, while the
// injected test provider stays off unless a test explicitly enables it.
// ---------------------------------------------------------------------------

func TestDiscoveryStartsPausedAndLeadsStayUnverified(t *testing.T) {
	provider := discovery.NewStatic(discovery.Lead{
		Hostname: "node.local", Address: "127.0.0.1", Port: 22, ServiceType: "_ssh._tcp.local.", Source: "mdns",
	})
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), provider)
	defer c.stop()

	status, payload := c.do(http.MethodPost, "/api/local/leads/scan", map[string]any{})
	if status != http.StatusConflict || payload["code"] != "discovery_disabled" {
		t.Fatalf("discovery must be off by default, got %d %v", status, payload)
	}

	c.mustPost("/api/local/discovery", map[string]any{"enabled": true}, http.StatusOK)
	leads := c.mustPost("/api/local/leads/scan", map[string]any{}, http.StatusOK)["leads"].([]any)
	if len(leads) != 1 {
		t.Fatalf("expected one lead, got %v", leads)
	}
	// The new on-demand route returns the same leads.
	againRoute := c.mustPost("/api/local/discovery/scan", map[string]any{}, http.StatusOK)["leads"].([]any)
	if len(againRoute) != 1 {
		t.Fatalf("expected one lead from the discovery scan route, got %v", againRoute)
	}
	lead := leads[0].(map[string]any)
	if lead["state"] != "pending" {
		t.Fatalf("a lead must stay pending, got %v", lead["state"])
	}

	// No device exists: a lead never becomes a device on its own.
	devices := c.mustGet("/api/local/devices", http.StatusOK)["devices"].([]any)
	if len(devices) != 0 {
		t.Fatalf("a lead must never create a device by itself: %v", devices)
	}

	// Ignoring a lead keeps it out of the next scan result state.
	leadID := stringOf(t, lead, "id")
	c.mustPost("/api/local/leads/"+leadID+"/ignore", map[string]any{}, http.StatusOK)
	again := c.mustPost("/api/local/leads/scan", map[string]any{}, http.StatusOK)["leads"].([]any)
	if again[0].(map[string]any)["state"] != "ignored" {
		t.Fatalf("an ignored lead must stay ignored: %v", again[0])
	}

	// Adopting a lead creates a device in pending_verify, still unverified.
	adopted := c.mustPost("/api/local/leads/"+leadID+"/adopt", map[string]any{"username": "hometower"}, http.StatusCreated)
	if deviceOf(t, adopted)["adoption"] != "pending_verify" {
		t.Fatalf("an adopted lead must start in pending_verify: %v", adopted)
	}
}

func TestRouterOwnerAPIAndReopen(t *testing.T) {
	dir := t.TempDir()
	ring := keyring.NewMemory()
	c := startLocalConsole(t, dir, ring, discovery.NewStatic())
	defer func() { c.stop() }()
	server, err := testssh.New(testssh.Options{OpenWrt: true, Username: "root", Password: "local-fixture-only", AuthorizedKeysPath: filepath.Join(t.TempDir(), "authorized_keys")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	host, port := server.Host()
	req := map[string]any{"address": host, "port": port, "alias": "OpenWrt", "username": "root", "sshProfile": "openwrt"}
	device := deviceOf(t, c.mustPost("/api/local/devices", req, http.StatusCreated))
	base := "/api/local/devices/" + stringOf(t, device, "id")
	if device["sshProfile"] != "openwrt" || server.ExecCount() != 0 {
		t.Fatal("registration must be local")
	}
	probe := c.mustPost(base+"/probe", map[string]any{}, http.StatusOK)["probe"].(map[string]any)
	w := c.mustPost(base+"/confirm", map[string]any{"algorithm": probe["algorithm"], "fingerprint": probe["fingerprint"]}, http.StatusOK)["wizard"].(map[string]any)
	if w["sshProfile"] != "openwrt" || w["installCommand"] != "" {
		t.Fatal("bad profile in guide")
	}
	const pw = "local-fixture-only"
	pin := probe["fingerprint"]
	remember := map[string]any{"password": pw, "passwordMode": "remember", "expectedFingerprint": pin}
	use := map[string]any{"passwordMode": "saved", "expectedFingerprint": pin}
	_, bad := c.do(http.MethodPost, base+"/install-key", map[string]any{"password": "incorrect-fixture", "passwordMode": "remember", "expectedFingerprint": pin})
	if bad["code"] != "ssh_password_rejected" || len(ring.Refs()) != 1 || server.AtomicWrites() != 0 {
		t.Fatalf("unexpected password failure: %v", bad)
	}
	guideBefore := c.mustGet(base+"/wizard", http.StatusOK)["wizard"].(map[string]any)
	if failure, ok := guideBefore["failure"].(map[string]any); !ok || failure["code"] != "ssh_password_rejected" || !strings.Contains(stringOf(t, failure, "nextStep"), "root") {
		t.Fatal("missing router password guidance")
	}
	response := c.mustPost(base+"/install-key", remember, http.StatusOK)
	if c.mustGet(base+"/wizard", http.StatusOK)["wizard"].(map[string]any)["failure"] != nil {
		t.Fatal("stale password guidance after success")
	}
	if response["result"].(map[string]any)["rootPasswordState"] != "saved" || len(ring.Refs()) != 2 {
		t.Fatal("explicit root consent not recorded")
	}
	c.stop()
	c = startLocalConsole(t, dir, ring, discovery.NewStatic())
	guide := c.mustGet(base+"/wizard", http.StatusOK)
	if guide["wizard"].(map[string]any)["rootPasswordState"] != "saved" {
		t.Fatal("missing credential after restart")
	}
	c.mustPost(base+"/reconnect", map[string]any{}, http.StatusOK)
	reused := c.mustPost(base+"/install-key", use, http.StatusOK)
	if reused["result"].(map[string]any)["online"] != true || server.AtomicWrites() != 1 {
		t.Fatal("saved use did not verify idempotently")
	}
	for _, path := range []string{"/install-key", "/forget-root-password"} {
		req, err := http.NewRequest(http.MethodPost, c.base+base+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer fixture-client")
		req.Header.Set("X-HomeTower-CSRF", c.token)
		resp, err := c.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatal("agent must not control stored credentials")
		}
	}
	check := func(data []byte) {
		t.Helper()
		for _, s := range []string{pw, base64.RawStdEncoding.EncodeToString([]byte(pw)), "hometower:root:"} {
			if bytes.Contains(data, []byte(s)) {
				t.Fatal("root credential leaked outside keyring")
			}
		}
	}
	data, err := json.Marshal([]any{guide, response, reused, c.mustGet("/api/local/audit", http.StatusOK)})
	if err != nil {
		t.Fatal(err)
	}
	check(data)
	raw, err := os.ReadFile(filepath.Join(dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	check(raw)
	c.mustPost(base+"/forget-root-password", map[string]any{}, http.StatusOK)
	if len(ring.Refs()) != 1 {
		t.Fatal("forget removed wrong credential")
	}
	if code, _ := c.do(http.MethodPost, base+"/install-key", use); code == http.StatusOK {
		t.Fatal("forgotten password reused")
	}
	c.mustPost(base+"/reconnect", map[string]any{}, http.StatusOK)
	c.mustPost(base+"/install-key", remember, http.StatusOK)
	result := c.mustPost(base+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if result["cleaned"] != true || server.AtomicWrites() != 2 || len(ring.Refs()) != 0 {
		t.Fatal("cleanup did not use persisted OpenWrt choice")
	}
	audit, err := json.Marshal(c.mustGet("/api/local/audit", http.StatusOK))
	if err != nil || bytes.Contains(audit, []byte("local-fixture-only")) || bytes.Contains(audit, []byte("/etc/dropbear")) {
		t.Fatal("unexpected audit content")
	}
}

func TestUnboundSSHRetryInvalidatesOldObservation(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	device := deviceOf(t, c.mustPost("/api/local/devices", map[string]any{"alias": "sample", "address": target.host, "port": target.port, "username": "hometower"}, http.StatusCreated))
	path := "/api/local/devices/" + stringOf(t, device, "id")
	observed := c.mustPost(path+"/probe", map[string]any{}, http.StatusOK)["probe"].(map[string]any)
	target.server.Close()
	if status, _ := c.do(http.MethodPost, path+"/probe", map[string]any{}); status == http.StatusOK {
		t.Fatal("unexpected live probe")
	}
	if status, _ := c.do(http.MethodPost, path+"/confirm", map[string]any{"algorithm": observed["algorithm"], "fingerprint": observed["fingerprint"]}); status == http.StatusOK {
		t.Fatal("stale fingerprint accepted")
	}
	d := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	if d["adoption"] != "pending_verify" || d["observedFingerprint"] != nil || d["hostKeyFingerprint"] != nil {
		t.Fatal("stale or bound fingerprint")
	}
}
