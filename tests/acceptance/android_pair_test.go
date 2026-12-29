package acceptance

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/ownercheck"
	"github.com/lba0zi/hometower/internal/server"
	"github.com/pgaskin/go-adb/adb/adbpair"
	"github.com/pgaskin/go-adb/adb/adbproto/aproto"
)

func androidPairFixture(t *testing.T) (*localConsole, *isolatedAndroid, string, map[string]any, net.Listener) {
	t.Helper()
	target := newIsolatedAndroid(t, true)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	t.Cleanup(c.stop)
	device := deviceOf(t, c.mustPost("/api/local/devices", androidBody(target, "adb-tls"), http.StatusCreated))
	path := "/api/local/devices/" + stringOf(t, device, "id")
	observed := c.mustPost(path+"/probe", map[string]any{}, 200)["probe"].(map[string]any)
	c.mustPost(path+"/confirm", map[string]any{"algorithm": observed["algorithm"], "fingerprint": observed["fingerprint"]}, 200)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	body := map[string]any{"expectedFingerprint": observed["fingerprint"], "confirm": true, "pairingPort": listener.Addr().(*net.TCPAddr).Port, "code": "012873"}
	return c, target, path, body, listener
}

func pairingAudit(t *testing.T, c *localConsole, want ...domain.ResultCode) {
	t.Helper()
	events, err := c.ledger.AuditEvents(100)
	if err != nil {
		t.Fatal(err)
	}
	counts := make(map[domain.ResultCode]int)
	for _, code := range want {
		counts[code]++
	}
	for _, event := range events {
		if event.Action != "android_pair" {
			continue
		}
		counts[event.ResultCode]--
		if event.ResultCode == domain.ResultStatusUnknown && event.Decision != domain.AuditDecisionInterrupted {
			t.Fatalf("unknown pairing outcome has decision %s", event.Decision)
		}
	}
	for code, delta := range counts {
		if delta != 0 {
			t.Fatalf("pairing audit mismatch for %s, expected minus actual = %d", code, delta)
		}
	}
}

func TestAndroidPairWirelessThenVerify(t *testing.T) {
	c, target, path, body, listener := androidPairFixture(t)
	const guid = "adb-fixture-PRIVATE-GUID"
	peer := &adbpair.Server{GUID: guid, Code: body["code"].(string), MaxAttempts: 2, Timeout: 5 * time.Second}
	// Require the exact key received over the pairing protocol for the
	// following client certificate. Never provision it from the controller.
	paired := make(chan error, 1)
	go func() {
		host, err := peer.Serve(t.Context(), listener)
		if err == nil {
			err = target.server.TrustClientKey(string(aproto.AppendPublicKey(nil, host.Key, host.Name)))
		}
		paired <- err
	}()
	body["code"] = "928713"
	failed := c.mustPost(path+"/android-pair", body, http.StatusConflict)
	if failed["code"] != "android_pair_failed" {
		t.Fatal(failed)
	}
	pairingAudit(t, c, domain.ResultError)
	if err := target.server.RenewCertificate(); err != nil {
		t.Fatal(err)
	}
	body["code"] = peer.Code
	reply := c.mustPost(path+"/android-pair", body, 200)
	if reply["paired"] != true || len(reply) != 1 {
		t.Fatal("expected only the pairing status")
	}
	pairingAudit(t, c, domain.ResultError, domain.ResultOK)
	select {
	case err := <-paired:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("isolated pairing timed out")
	}
	if target.server.ExecCount() != 0 {
		t.Fatal("pairing ran commands")
	}
	if result := c.mustGet(path+"/wizard", 200)["wizard"].(map[string]any); result["connectionVerified"] == true || result["authorizationState"] != "none" {
		t.Fatal("pairing must not verify or grant access")
	}
	if err := target.server.RenewCertificate(); err != nil {
		t.Fatal(err)
	}
	verified := c.mustPost(path+"/verify", map[string]any{}, 200)["result"].(map[string]any)
	if verified["online"] != true || target.server.ProbeExecCount() != 1 {
		t.Fatal("paired key was not accepted")
	}
	c.mustPost(path+"/android-pair", body, 409)
	c.mustPost(path+"/reconnect", map[string]any{}, 200)
	c.mustPost(path+"/revoke", map[string]any{}, 200)
	c.mustPost(path+"/android-pair", body, 409)
	if len(c.keyring.Refs()) != 0 {
		t.Fatal("revoked credential retained")
	}
	audit := c.mustGet("/api/local/audit", 200)
	raw, _ := json.Marshal([]any{failed, reply, audit})
	if !bytes.Contains(raw, []byte("android_pair")) {
		t.Fatal("pairing audit missing")
	}
	assertNoSecretInBytes(t, "pairing", raw, guid, "PRIVATE KEY")
	// Keep timestamps and random IDs out of the numeric-code checks.
	for _, event := range audit["events"].([]any) {
		note, _ := event.(map[string]any)["note"].(string)
		assertNoSecretInBytes(t, "audit note", []byte(note), "928713", "012873")
	}
	response, _ := json.Marshal([]any{failed, reply})
	assertNoSecretInBytes(t, "response", response, "928713", "012873")
}

func TestAndroidPairRejectsStaleOrUnauthorizedRequest(t *testing.T) {
	c, target, path, body, listener := androidPairFixture(t)
	path += "/android-pair"
	for _, entry := range []struct {
		field  string
		value  any
		status int
	}{
		{"code", "12345", 400}, {"code", "12345x", 400}, {"code", 123456, 400}, {"pairingPort", target.port, 400},
		{"pairingPort", 65536, 400}, {"confirm", false, 400}, {"expectedFingerprint", "stale", 409},
		{"address", "127.0.0.2", 400},
	} {
		old, found := body[entry.field]
		body[entry.field] = entry.value
		c.mustPost(path, body, entry.status)
		if found {
			body[entry.field] = old
		} else {
			delete(body, entry.field)
		}
	}
	raw, _ := json.Marshal(body)
	for _, hdr := range []string{"", server.ClientTokenHeader, "Authorization"} {
		req, err := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if hdr != "" {
			req.Header.Set(server.CSRFHeader, c.token)
			req.Header.Set(hdr, "synthetic")
		}
		res, err := c.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 403 {
			t.Fatal("non-owner request", res.StatusCode)
		}
	}
	if err := target.server.RotateCertificate(); err != nil {
		t.Fatal(err)
	}
	if result := c.mustPost(path, body, 409); result["code"] != "host_key_mismatch" {
		t.Fatal(result)
	}
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("untrusted endpoint received pairing attempt")
	}
}

func TestAndroidPairInterrupted(t *testing.T) {
	for _, mode := range []string{"pause", "stop", "revoke"} {
		t.Run(mode, func(t *testing.T) {
			c, target, path, body, listener := androidPairFixture(t)
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest(http.MethodPost, c.base+path+"/android-pair", bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(server.CSRFHeader, c.token)
			status := make(chan int, 1)
			go func() {
				res, err := c.client.Do(req)
				if err != nil {
					status <- 0
					return
				}
				defer res.Body.Close()
				status <- res.StatusCode
			}()
			listener.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
			conn, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close() // Keep the peer blocked until the controller aborts.
			pairingAudit(t, c, domain.ResultStatusUnknown)
			c.mustPost(path+"/android-pair", body, 409) // No concurrent exchange.
			c.mustPost(path+"/probe", map[string]any{}, 409)
			c.mustPost(path+"/verify", map[string]any{}, 409)
			if mode == "stop" {
				if _, err = c.gate.EngageEmergencyStop(); err != nil {
					t.Fatal(err)
				}
			} else {
				c.mustPost(path+"/"+mode, map[string]any{}, 200)
			}
			select {
			case got := <-status:
				if got != 409 {
					t.Fatal("unexpected interruption status", got)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("pairing did not stop promptly")
			}
			c.mustPost(path+"/android-pair", body, 409)
			pairingAudit(t, c, domain.ResultStatusUnknown)
			if target.server.ExecCount() != 0 {
				t.Fatal("interrupted pairing ran commands")
			}
		})
	}
}

func TestAndroidPairRequiresConfiguredOwnerCode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "codes")
	if _, err := ownercheck.Generate(dir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOMETOWER_OWNER_CODES", dir)
	c, _, path, body, _ := androidPairFixture(t)
	c.mustPost(path+"/android-pair", body, http.StatusPreconditionRequired)
}

// A final audit write can fail after the remote peer has already received
// the key. The durable start event must remain the only record in that case.
func TestAndroidPairAuditFinalizationFailure(t *testing.T) {
	c, _, path, body, listener := androidPairFixture(t)
	peer := &adbpair.Server{GUID: "adb-fixture", Code: body["code"].(string)}
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			// Wait for actual dispatch so the preflight has already completed.
			wrapped := &pairAuditFaultConn{Conn: conn, inject: func() { c.ledger.SetAuditFault(errors.New("test audit fault")) }}
			_, err = peer.ServeConn(t.Context(), wrapped)
		}
		done <- err
	}()
	defer c.ledger.SetAuditFault(nil)
	c.mustPost(path+"/android-pair", body, http.StatusInternalServerError)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pairing server timed out")
	}
	pairingAudit(t, c, domain.ResultStatusUnknown)
}

type pairAuditFaultConn struct {
	net.Conn
	inject func()
}

func (c *pairAuditFaultConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.inject != nil {
		c.inject()
		c.inject = nil
	}
	return n, err
}
