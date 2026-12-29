package acceptance

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/adbclient"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/store"
	"github.com/lba0zi/hometower/internal/testadb"
)

// ---------------------------------------------------------------------------
// P3: isolated Android wireless ADB targets
// ---------------------------------------------------------------------------

type isolatedAndroid struct {
	server *testadb.Server
	host   string
	port   int
}

func newIsolatedAndroid(t *testing.T, tlsEnabled bool) *isolatedAndroid {
	t.Helper()
	server, err := testadb.New(testadb.Options{TLS: tlsEnabled, AutoTrust: true})
	if err != nil {
		t.Fatalf("start isolated adb server: %v", err)
	}
	t.Cleanup(server.Close)
	host, port := server.Host()
	return &isolatedAndroid{server: server, host: host, port: port}
}

func androidBody(target *isolatedAndroid, protocol string) map[string]any {
	// Username is deliberately omitted: ADB has no SSH account and the
	// backend defaults it to "adb".
	return map[string]any{
		"alias": "android-node", "address": target.host, "port": target.port,
		"osFamily": "android", "protocol": protocol,
	}
}

func deviceByID(t *testing.T, c *localConsole, id string) map[string]any {
	t.Helper()
	devices := c.mustGet("/api/local/devices", http.StatusOK)["devices"].([]any)
	for _, item := range devices {
		device := item.(map[string]any)
		if device["id"] == id {
			return device
		}
	}
	t.Fatalf("device %s not found", id)
	return nil
}

func assertNoSecretInBytes(t *testing.T, label string, payload []byte, forbidden ...string) {
	t.Helper()
	for _, needle := range forbidden {
		if needle == "" {
			continue
		}
		if bytes.Contains(payload, []byte(needle)) {
			t.Fatalf("%s leaked %q: %s", label, needle, payload)
		}
	}
}

// ---------------------------------------------------------------------------
// 1: full adb-tls lifecycle
// ---------------------------------------------------------------------------

func TestP3AndroidWirelessADBTLSFullLifecycle(t *testing.T) {
	target := newIsolatedAndroid(t, true)
	credentials := keyring.NewMemory()
	dataDir := t.TempDir()
	c := startM2Console(t, dataDir, credentials, m2Options{Timeout: 10 * time.Second})
	defer c.stop()

	added := c.mustPost("/api/local/devices", androidBody(target, "adb-tls"), http.StatusCreated)
	device := deviceOf(t, added)
	id := stringOf(t, device, "id")
	if stringOf(t, device, "osFamily") != "android" || stringOf(t, device, "protocol") != "adb-tls" {
		t.Fatalf("the device must keep android/adb-tls: %v", device)
	}
	if stringOf(t, device, "username") != "adb" {
		t.Fatalf("ADB must default the optional username to adb: %v", device)
	}

	// Probe observes the TLS certificate fingerprint without executing anything.
	probe := c.mustPost("/api/local/devices/"+id+"/probe", map[string]any{}, http.StatusOK)["probe"].(map[string]any)
	if stringOf(t, probe, "algorithm") != adbclient.TLSHostKeyAlgorithm {
		t.Fatalf("adb-tls probe must report x509-spki-sha256: %v", probe)
	}
	oldFingerprint := stringOf(t, probe, "fingerprint")
	if oldFingerprint != target.server.ServerFingerprint() || !strings.HasPrefix(oldFingerprint, "SHA256:") {
		t.Fatalf("the probe must observe the server certificate: %q vs %q", oldFingerprint, target.server.ServerFingerprint())
	}
	if target.server.ExecCount() != 0 {
		t.Fatal("a probe must never execute a command on the device")
	}

	// Confirm generates the isolated RSA key and stores it only in keyring.
	wizard := c.mustPost("/api/local/devices/"+id+"/confirm", map[string]any{
		"algorithm": stringOf(t, probe, "algorithm"), "fingerprint": oldFingerprint,
	}, http.StatusOK)["wizard"].(map[string]any)
	if stringOf(t, wizard, "osFamily") != "android" || stringOf(t, wizard, "protocol") != "adb-tls" {
		t.Fatalf("the Android wizard must state the platform: %v", wizard)
	}
	for _, needle := range []string{"Android 11", "Developer Options", "Wireless Debugging", "Revoke USB debugging authorizations"} {
		if !strings.Contains(stringOf(t, wizard, "setupHint"), needle) {
			t.Fatalf("the adb-tls guide must mention %q: %v", needle, wizard["setupHint"])
		}
	}
	device = deviceByID(t, c, id)
	publicLine := stringOf(t, device, "publicKey")
	if !strings.Contains(publicLine, " hometower:"+id) {
		t.Fatalf("the device must store its AOSP public key metadata: %q", publicLine)
	}
	ref := keyring.DeviceRef(id)
	secret, err := credentials.Get(t.Context(), ref)
	if err != nil {
		t.Fatalf("the isolated ADB key must be in the keyring: %v", err)
	}
	identity, err := adbclient.ParseIdentity(id, secret)
	if err != nil {
		t.Fatalf("the keyring must hold a PKCS#8 ADB identity: %v", err)
	}
	if identity.PublicKeyLine != publicLine {
		t.Fatal("the keyring key must derive the public key recorded on the device")
	}
	if refs := credentials.Refs(); len(refs) != 1 || refs[0] != ref {
		t.Fatalf("only the per-device key may be in the keyring, got %v", refs)
	}
	dbBytes, err := os.ReadFile(filepath.Join(dataDir, store.FileName))
	if err != nil {
		t.Fatalf("read the raw ledger: %v", err)
	}
	keyHeader := "-----BEGIN " + "PRIVATE KEY-----"
	if bytes.Contains(dbBytes, []byte(keyHeader)) || bytes.Contains(dbBytes, secret) {
		t.Fatal("the SQLite ledger must never hold private ADB key material")
	}

	// Trust this host on the device (the on-device pairing/trust step), then
	// verify with the pinned TLS certificate and the isolated client key.
	if err := target.server.TrustClientKey(publicLine); err != nil {
		t.Fatalf("trust the confirmed client key: %v", err)
	}
	verified := c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if verified["online"] != true {
		t.Fatalf("verification must bring the device online: %v", verified)
	}
	device = deviceByID(t, c, id)
	if device["adoption"] != "managed" {
		t.Fatalf("a verified Android device must be managed: %v", device)
	}
	if stringOf(t, device, "platform") != "Android 14 (Pixel)" {
		t.Fatalf("the fixed Android probe must record the sanitized platform: %v", device["platform"])
	}
	if target.server.ProbeExecCount() == 0 || target.server.ExecCountFor("uname -srm") != 0 {
		t.Fatal("only the fixed Android probe may run during verification")
	}

	c.whitelist(id, []string{"/data"}, []string{"com.example.backup"})
	clientID, token := c.newClient("android agent")
	c.grant(clientID, id, "device_profile", "disk_usage", "service_health")

	// disk_usage("/data") runs Toybox df -k and reports exact bytes.
	disk := c.mustCall(token, "disk_usage", map[string]any{"device_id": id, "mount": "/data"})
	if disk["resultCode"] != "ok" {
		t.Fatalf("the whitelisted Android mount must answer: %v", disk)
	}
	volumes := disk["data"].(map[string]any)["volumes"].([]any)
	if len(volumes) != 1 {
		t.Fatalf("only the requested mount may be returned: %v", volumes)
	}
	volume := volumes[0].(map[string]any)
	if volume["mount"] != "/data" || volume["totalBytes"] != float64(104857600*1024) || volume["usedBytes"] != float64(52428800*1024) {
		t.Fatalf("Toybox 1K-blocks must be converted to bytes: %v", volume)
	}
	if volume["usedPercent"] != float64(50) {
		t.Fatalf("unexpected used percent: %v", volume)
	}
	if target.server.DiskUsageExecCount() != 1 {
		t.Fatalf("the fixed Android disk command must run once, got %d", target.server.DiskUsageExecCount())
	}

	// A mount outside the whitelist is refused before anything runs.
	beforeDisk := target.server.DiskUsageExecCount()
	if code := c.callCode(token, "disk_usage", map[string]any{"device_id": id, "mount": "/storage/emulated"}); code != "denied_mount_not_allowed" {
		t.Fatalf("a non-whitelisted mount must be refused, got %s", code)
	}
	if target.server.DiskUsageExecCount() != beforeDisk {
		t.Fatal("a refused mount must never reach the device")
	}

	// service_health needs a one-time approval, runs dumpsys once and denies replay.
	pending := c.mustCall(token, "service_health", serviceArgs(id, "com.example.backup"))
	if pending["resultCode"] != "approval_pending" {
		t.Fatalf("the first service_health call must wait for approval: %v", pending)
	}
	if target.server.ServiceExecCount() != 0 {
		t.Fatal("nothing may run before the approval")
	}
	requestID := stringOf(t, pending, "requestId")
	c.approve(requestID)
	done := c.mustCall(token, "service_health", serviceArgs(id, "com.example.backup"))
	if done["resultCode"] != "ok" || done["ok"] != true {
		t.Fatalf("the approved call must succeed: %v", done)
	}
	service := done["data"].(map[string]any)["service"].(map[string]any)
	if service["name"] != "com.example.backup" || service["state"] != "active" || service["enabled"] != true {
		t.Fatalf("unexpected Android service summary: %v", service)
	}
	if target.server.ServiceExecCount() != 1 {
		t.Fatalf("the fixed dumpsys command must run once, got %d", target.server.ServiceExecCount())
	}
	replayArgs := serviceArgs(id, "com.example.backup")
	replayArgs["approval_request_id"] = requestID
	if code := c.callCode(token, "service_health", replayArgs); code != "denied_approval_replayed" {
		t.Fatalf("a replay must be refused, got %s", code)
	}
	if target.server.ServiceExecCount() != 1 {
		t.Fatalf("a replay must never run again, got %d", target.server.ServiceExecCount())
	}

	// TLS certificate rotation pauses the device with a structured mismatch.
	if err := target.server.RotateCertificate(); err != nil {
		t.Fatalf("rotate the server certificate: %v", err)
	}
	newFingerprint := target.server.ServerFingerprint()
	if newFingerprint == oldFingerprint {
		t.Fatal("rotation must present a different certificate")
	}
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/reconnect", map[string]any{})
	if status != http.StatusConflict || payload["code"] != "conflict" {
		t.Fatalf("a changed certificate must abort the reconnect: %d %v", status, payload)
	}
	diff, ok := payload["hostKeyMismatch"].(map[string]any)
	if !ok {
		t.Fatalf("a changed certificate must return the structured diff: %v", payload)
	}
	if diff["expectedFingerprint"] != oldFingerprint || diff["presentedFingerprint"] != newFingerprint {
		t.Fatalf("unexpected mismatch diff: %v", diff)
	}
	device = deviceByID(t, c, id)
	if device["hostKeyFingerprint"] != oldFingerprint || device["adoption"] != "managed" {
		t.Fatalf("a refused connection must never overwrite the binding: %v", device)
	}
	if code := c.callCode(token, "disk_usage", map[string]any{"device_id": id, "mount": "/data"}); code != "denied_host_key_mismatch" {
		t.Fatalf("the changed certificate must block tool calls too, got %s", code)
	}
	// An explicit new probe and confirmation accepts the new certificate.
	reprobe := c.mustPost("/api/local/devices/"+id+"/probe", map[string]any{}, http.StatusOK)["probe"].(map[string]any)
	if stringOf(t, reprobe, "fingerprint") != newFingerprint {
		t.Fatalf("the re-probe must observe the new certificate: %v", reprobe)
	}
	c.mustPost("/api/local/devices/"+id+"/confirm", map[string]any{
		"algorithm": stringOf(t, reprobe, "algorithm"), "fingerprint": newFingerprint,
	}, http.StatusOK)
	if len(credentials.Refs()) != 1 {
		t.Fatal("re-confirming an existing device must not replace its isolated key")
	}
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)

	// Emergency stop cuts an in-flight delayed ADB call to status_unknown.
	target.server.SetDelay(executor.AndroidDiskUsageCommand, 3*time.Second)
	beforeDisk = target.server.DiskUsageExecCount()
	type outcome struct {
		code string
		ok   bool
	}
	results := make(chan outcome, 1)
	go func() {
		payload := c.mustCall(token, "disk_usage", map[string]any{"device_id": id, "mount": "/data"})
		results <- outcome{code: stringOf(t, payload, "resultCode"), ok: payload["ok"] == true}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for target.server.DiskUsageExecCount() == beforeDisk {
		if time.Now().After(deadline) {
			t.Fatal("the delayed ADB call never reached the device")
		}
		time.Sleep(20 * time.Millisecond)
	}
	stopPayload := c.mustPost("/api/local/emergency-stop", map[string]any{}, http.StatusOK)
	stopResult := stopPayload["result"].(map[string]any)
	if cut, ok := stopResult["cutCalls"].(float64); !ok || cut < 1 {
		t.Fatalf("the emergency stop must cut the ADB call: %v", stopResult)
	}
	select {
	case got := <-results:
		if got.code != "status_unknown" || got.ok {
			t.Fatalf("a cut ADB call must be status_unknown: %+v", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the cut ADB call never returned")
	}
	target.server.SetDelay(executor.AndroidDiskUsageCommand, 0)
	c.mustPost("/api/local/emergency-stop/reset", map[string]any{}, http.StatusOK)
	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	foundUnknown := false
	for _, item := range events {
		entry := item.(map[string]any)
		if entry["resultCode"] == "status_unknown" {
			foundUnknown = true
		}
	}
	if !foundUnknown {
		t.Fatal("the audit trail must record the status_unknown outcome")
	}

	// Revocation deletes the keyring key immediately and waits for the
	// operator to revoke the host on the device and confirm the cleanup.
	revoked := c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if revoked["remoteCleanupPending"] != true || revoked["cleaned"] != false {
		t.Fatalf("an Android revocation must stay pending: %v", revoked)
	}
	if _, present := revoked["cleanupVerification"]; present && revoked["cleanupVerification"] != "" {
		t.Fatalf("an Android revocation may not claim any verification: %v", revoked)
	}
	if refs := credentials.Refs(); len(refs) != 0 {
		t.Fatalf("the per-device ADB key must be deleted on revoke: %v", refs)
	}
	device = deviceByID(t, c, id)
	if device["adoption"] != "revoked" || device["remoteCleanupPending"] != true {
		t.Fatalf("the device must stay revoked and cleanup pending: %v", device)
	}
	if note := stringOf(t, device, "cleanupNote"); !strings.Contains(note, "Android does not allow") {
		t.Fatalf("the cleanup note must explain the Android limitation: %q", note)
	}
	retried := c.mustPost("/api/local/devices/"+id+"/cleanup/retry", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if retried["remoteCleanupPending"] != true || retried["cleaned"] != false {
		t.Fatalf("Android cleanup cannot be verified remotely: %v", retried)
	}
	confirmed := c.mustPost("/api/local/devices/"+id+"/cleanup/confirm", map[string]any{
		"note": "revoked in Developer Options on the device",
	}, http.StatusOK)["result"].(map[string]any)
	if confirmed["remoteCleanupPending"] != false || confirmed["cleaned"] != true {
		t.Fatalf("manual confirmation must clear the pending state: %v", confirmed)
	}
	if confirmed["cleanupVerification"] != "operator_declared" {
		t.Fatalf("manual confirmation must be operator_declared: %v", confirmed)
	}
	device = deviceByID(t, c, id)
	if device["cleanupVerification"] != "operator_declared" || device["remoteCleanupPending"] != false {
		t.Fatalf("the ledger must record operator_declared, never remote_verified: %v", device)
	}

	// No address, private key or secret appears in agent outputs or the audit log.
	payloads := []map[string]any{disk, done, pending}
	var combined bytes.Buffer
	for _, payload := range payloads {
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		combined.Write(encoded)
	}
	auditJSON, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal audit: %v", err)
	}
	combined.Write(auditJSON)
	assertNoSecretInBytes(t, "agent output and audit", combined.Bytes(), target.host, keyHeader, string(secret), "df -k", "dumpsys activity services")
}

// ---------------------------------------------------------------------------
// 2: legacy adb-tcp lifecycle and redaction
// ---------------------------------------------------------------------------

func TestP3AndroidLegacyADBTCPLifecycleAndRedaction(t *testing.T) {
	target := newIsolatedAndroid(t, false)
	credentials := keyring.NewMemory()
	dataDir := t.TempDir()
	c := startM2Console(t, dataDir, credentials, m2Options{Timeout: 10 * time.Second})
	defer c.stop()

	added := c.mustPost("/api/local/devices", androidBody(target, "adb-tcp"), http.StatusCreated)
	device := deviceOf(t, added)
	id := stringOf(t, device, "id")
	if stringOf(t, device, "osFamily") != "android" || stringOf(t, device, "protocol") != "adb-tcp" {
		t.Fatalf("the device must keep android/adb-tcp: %v", device)
	}
	if stringOf(t, device, "username") != "adb" {
		t.Fatalf("ADB must default the optional username to adb: %v", device)
	}

	// Probe returns the explicit plaintext LAN observation and runs nothing.
	probe := c.mustPost("/api/local/devices/"+id+"/probe", map[string]any{}, http.StatusOK)["probe"].(map[string]any)
	if stringOf(t, probe, "algorithm") != adbclient.TCPHostKeyAlgorithm ||
		stringOf(t, probe, "fingerprint") != adbclient.TCPHostKeyFingerprint {
		t.Fatalf("adb-tcp must be labeled as plaintext: %v", probe)
	}
	if target.server.ExecCount() != 0 {
		t.Fatal("a probe must never execute a command")
	}

	wizard := c.mustPost("/api/local/devices/"+id+"/confirm", map[string]any{
		"algorithm": stringOf(t, probe, "algorithm"), "fingerprint": stringOf(t, probe, "fingerprint"),
	}, http.StatusOK)["wizard"].(map[string]any)
	if stringOf(t, wizard, "protocol") != "adb-tcp" {
		t.Fatalf("the wizard must state adb-tcp: %v", wizard)
	}
	for _, needle := range []string{"unencrypted plaintext LAN channel", "Android TV", "Allow USB debugging", "Revoke USB debugging authorizations"} {
		if !strings.Contains(stringOf(t, wizard, "setupHint"), needle) {
			t.Fatalf("the adb-tcp warning must mention %q: %v", needle, wizard["setupHint"])
		}
	}
	device = deviceByID(t, c, id)
	publicLine := stringOf(t, device, "publicKey")
	secret, err := credentials.Get(t.Context(), keyring.DeviceRef(id))
	if err != nil {
		t.Fatalf("the isolated ADB key must be in the keyring: %v", err)
	}
	dbBytes, err := os.ReadFile(filepath.Join(dataDir, store.FileName))
	if err != nil {
		t.Fatalf("read the raw ledger: %v", err)
	}
	keyHeader := "-----BEGIN " + "PRIVATE KEY-----"
	if bytes.Contains(dbBytes, []byte(keyHeader)) || bytes.Contains(dbBytes, secret) {
		t.Fatal("the SQLite ledger must never hold private ADB key material")
	}

	// Verification performs the CNXN/AUTH handshake, signs the token with the
	// per-device RSA key and offers the AOSP public key for auto-trust.
	verified := c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if verified["online"] != true {
		t.Fatalf("adb-tcp verification must succeed: %v", verified)
	}
	if target.server.AuthSignatureCount() < 1 || target.server.PublicKeyOfferCount() < 1 {
		t.Fatalf("adb-tcp must sign AUTH and offer the public key: sig=%d pub=%d",
			target.server.AuthSignatureCount(), target.server.PublicKeyOfferCount())
	}
	if !strings.Contains(publicLine, " hometower:"+id) {
		t.Fatalf("the device must store its AOSP public key metadata: %q", publicLine)
	}
	device = deviceByID(t, c, id)
	if device["adoption"] != "managed" || stringOf(t, device, "platform") != "Android 14 (Pixel)" {
		t.Fatalf("adb-tcp verification must record the managed Android platform: %v", device)
	}

	c.whitelist(id, []string{"/data"}, []string{})
	clientID, token := c.newClient("android tv agent")
	c.grant(clientID, id, "disk_usage")

	disk := c.mustCall(token, "disk_usage", map[string]any{"device_id": id, "mount": "/data"})
	if disk["resultCode"] != "ok" {
		t.Fatalf("the adb-tcp disk_usage must succeed: %v", disk)
	}
	volumes := disk["data"].(map[string]any)["volumes"].([]any)
	if len(volumes) != 1 || volumes[0].(map[string]any)["mount"] != "/data" {
		t.Fatalf("only the whitelisted Android mount may be returned: %v", volumes)
	}
	if target.server.DiskUsageExecCount() != 1 {
		t.Fatalf("the fixed Android disk command must run once, got %d", target.server.DiskUsageExecCount())
	}

	// Injected sensitive remote output must be sanitized before it leaves the gate.
	personalPath := "/" + "home/" + "someone/.ssh/id_ed25519"
	privateAddr := "203.0." + "113.7"
	longToken := strings.Repeat("a1B2", 12)
	malicious := longToken + personalPath + privateAddr
	target.server.SetOutput(executor.AndroidDiskUsageCommand,
		"Filesystem     1K-blocks    Used Available Use% Mounted on\n"+
			malicious+" 104857600 52428800 52428800 50% /data\n")
	redacted := c.mustCall(token, "disk_usage", map[string]any{"device_id": id, "mount": "/data"})
	encoded, err := json.Marshal(redacted)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	assertNoSecretInBytes(t, "agent output", encoded, longToken, personalPath, privateAddr, target.host, keyHeader, string(secret))

	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	auditJSON, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal audit: %v", err)
	}
	assertNoSecretInBytes(t, "audit trail", auditJSON, longToken, personalPath, privateAddr, target.host, keyHeader, string(secret), "df -k")

	// Revocation deletes the isolated key and stays pending for device-side cleanup.
	revoked := c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if revoked["remoteCleanupPending"] != true || revoked["cleaned"] != false {
		t.Fatalf("an Android revocation must stay pending: %v", revoked)
	}
	if refs := credentials.Refs(); len(refs) != 0 {
		t.Fatalf("the per-device ADB key must be deleted on revoke: %v", refs)
	}
	if stringOf(t, deviceByID(t, c, id), "cleanupNote") == "" {
		t.Fatal("the revocation must leave an honest cleanup note")
	}
	if _, err := credentials.Get(t.Context(), keyring.DeviceRef(id)); !errors.Is(err, keyring.ErrSecretNotFound) {
		t.Fatalf("the revoked Android key must be gone: %v", err)
	}
}
