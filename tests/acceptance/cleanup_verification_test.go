package acceptance

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshkey"
	"golang.org/x/crypto/ssh"
)

func deviceKeyOf(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("parse device line: %v", err)
	}
	return public
}

// ---------------------------------------------------------------------------
// 10: a replace that fails before the rename must leave the remote account
// exactly as it was, and the cleanup must stay pending.
// ---------------------------------------------------------------------------

func TestAFailedReplaceKeepsTheRemoteAccountIntact(t *testing.T) {
	target, otherLine := newIsolatedSSH(t)
	credentials := keyring.NewMemory()
	c := startLocalConsole(t, t.TempDir(), credentials, discovery.NewStatic())
	defer c.stop()

	id, line := onboard(t, c, target)
	target.install(t, line)
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)

	before := target.remoteKeys(t)
	target.server.SetFailWriteBeforeReplace(true)

	result := c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if result["remoteCleanupPending"] != true || result["cleaned"] != false {
		t.Fatalf("a failed replace must leave the cleanup pending: %v", result)
	}
	if result["cleanupVerification"] != nil {
		t.Fatalf("no verification source may be recorded for a failed cleanup: %v", result)
	}
	if after := target.remoteKeys(t); after != before {
		t.Fatalf("the remote account must be untouched, got %q", after)
	}
	if !strings.Contains(target.remoteKeys(t), strings.TrimSpace(otherLine)) {
		t.Fatal("an unrelated key must survive a failed replace")
	}
	if target.server.AtomicWrites() != 0 {
		t.Fatalf("no replace may be counted, got %d", target.server.AtomicWrites())
	}
	if len(credentials.Refs()) != 1 {
		t.Fatal("the local credential must be kept while the cleanup is pending")
	}

	target.server.SetFailWriteBeforeReplace(false)
	retry := c.mustPost("/api/local/devices/"+id+"/cleanup/retry", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if retry["remoteCleanupPending"] != false || retry["cleaned"] != true {
		t.Fatalf("the retry must confirm the cleanup: %v", retry)
	}
	if retry["cleanupVerification"] != "remote_verified" {
		t.Fatalf("a machine verified removal must be recorded as remote_verified: %v", retry)
	}
	if sshkey.HasLine([]byte(target.remoteKeys(t)), deviceKeyOf(t, line)) {
		t.Fatal("the device key must be gone after the retry")
	}
	if len(credentials.Refs()) != 0 {
		t.Fatal("the credential must be deleted once the cleanup is confirmed")
	}
}

// ---------------------------------------------------------------------------
// 11: a rewrite that was accepted but not applied must not be reported as a
// cleanup. The read back after the rewrite is what catches it.
// ---------------------------------------------------------------------------

func TestAStaleReadBackKeepsTheCleanupPending(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	credentials := keyring.NewMemory()
	c := startLocalConsole(t, t.TempDir(), credentials, discovery.NewStatic())
	defer c.stop()

	id, line := onboard(t, c, target)
	target.install(t, line)
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)

	target.server.SetStaleReadAfterWrite(true)

	result := c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if result["remoteCleanupPending"] != true || result["cleaned"] != false {
		t.Fatalf("a stale read back must keep the cleanup pending: %v", result)
	}
	if detail, _ := result["detail"].(string); !strings.Contains(detail, "still present") {
		t.Fatalf("the reason must name the read back, got %q", detail)
	}
	if len(credentials.Refs()) != 1 {
		t.Fatal("the local credential must be kept while the cleanup is pending")
	}

	if sshkey.HasLine([]byte(target.remoteKeys(t)), deviceKeyOf(t, line)) {
		t.Fatal("the accepted rewrite did remove the key from the account file")
	}

	// The pending state is retryable: once the device answers honestly, the
	// cleanup completes. The key is put back first, because a revoked device
	// whose key is gone can no longer authenticate.
	target.server.SetStaleReadAfterWrite(false)
	target.install(t, line)
	retry := c.mustPost("/api/local/devices/"+id+"/cleanup/retry", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if retry["cleaned"] != true || retry["cleanupVerification"] != "remote_verified" {
		t.Fatalf("the retry must confirm the removal by reading the file back: %v", retry)
	}
	if sshkey.HasLine([]byte(target.remoteKeys(t)), deviceKeyOf(t, line)) {
		t.Fatal("the device key must be gone after the retry")
	}
	if len(credentials.Refs()) != 0 {
		t.Fatal("the credential must be deleted once the cleanup is confirmed")
	}
}

// ---------------------------------------------------------------------------
// 12: a keyring that refuses the delete must never be reported as a deleted
// credential. The device stays pending until the delete really succeeds.
// ---------------------------------------------------------------------------

func TestACredentialDeleteFailureKeepsTheCleanupPending(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	credentials := keyring.NewMemory()
	c := startLocalConsole(t, t.TempDir(), credentials, discovery.NewStatic())
	defer c.stop()

	id, line := onboard(t, c, target)
	target.install(t, line)
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)

	credentials.SetDeleteError(errors.New("the keyring refused the delete"))

	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/revoke", map[string]any{})
	if status != http.StatusConflict || payload["code"] != "credential_delete_failed" {
		t.Fatalf("a failed delete must be reported with 409 credential_delete_failed, got %d %v", status, payload)
	}
	result, ok := payload["result"].(map[string]any)
	if !ok || result["remoteCleanupPending"] != true {
		t.Fatalf("the cleanup must stay pending: %v", payload)
	}
	if len(credentials.Refs()) != 1 {
		t.Fatal("the credential must still be in the keyring")
	}
	if sshkey.HasLine([]byte(target.remoteKeys(t)), deviceKeyOf(t, line)) {
		t.Fatal("the remote key was already removed by this revocation")
	}

	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	for _, item := range events {
		event := item.(map[string]any)
		if event["action"] != "device_revoke_cleanup" {
			continue
		}
		if note, _ := event["note"].(string); strings.Contains(note, "the local credential was deleted") {
			t.Fatalf("the audit trail must not claim a deletion that failed: %v", event)
		}
	}

	// The remote key is gone, so the device no longer accepts the credential
	// and a machine verified retry is impossible. The operator claim is the
	// remaining exit, and it is only accepted once the delete really works.
	credentials.SetDeleteError(nil)
	confirmed := c.mustPost("/api/local/devices/"+id+"/cleanup/confirm", map[string]any{
		"note": "the remote key was already removed by HomeTower",
	}, http.StatusOK)["result"].(map[string]any)
	if confirmed["cleaned"] != true || confirmed["cleanupVerification"] != "operator_declared" {
		t.Fatalf("the claim must be recorded as operator_declared: %v", confirmed)
	}
	if len(credentials.Refs()) != 0 {
		t.Fatal("the credential must be deleted")
	}
}

// ---------------------------------------------------------------------------
// 13: an operator claim is recorded as such and never as a machine verified
// removal.
// ---------------------------------------------------------------------------

func TestAManualCleanupIsRecordedAsAnOperatorClaim(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	credentials := keyring.NewMemory()
	c := startLocalConsole(t, t.TempDir(), credentials, discovery.NewStatic())
	defer c.stop()

	id, line := onboard(t, c, target)
	target.install(t, line)
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)

	target.server.Close()
	pending := c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if pending["remoteCleanupPending"] != true {
		t.Fatalf("an offline revocation must stay pending: %v", pending)
	}

	confirmed := c.mustPost("/api/local/devices/"+id+"/cleanup/confirm", map[string]any{
		"note": "the device was decommissioned and the account was deleted",
	}, http.StatusOK)["result"].(map[string]any)
	if confirmed["cleaned"] != true {
		t.Fatalf("the manual confirmation must clear the cleanup: %v", confirmed)
	}
	if confirmed["cleanupVerification"] != "operator_declared" {
		t.Fatalf("a manual confirmation must be operator_declared: %v", confirmed)
	}
	device := deviceOf(t, confirmed)
	if device["cleanupVerification"] != "operator_declared" {
		t.Fatalf("the device record must carry the operator claim: %v", device)
	}
	if len(credentials.Refs()) != 0 {
		t.Fatal("the local credential must be deleted before a claim is accepted")
	}

	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	found := false
	for _, item := range events {
		event := item.(map[string]any)
		if event["action"] == "device_cleanup_manual" {
			found = true
			if note, _ := event["note"].(string); !strings.Contains(note, "operator_declared") {
				t.Fatalf("the audit note must mark the claim as operator_declared: %v", event)
			}
		}
	}
	if !found {
		t.Fatal("the manual confirmation must leave an audit event")
	}
}
