package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lba0zi/hometower/internal/demo"
	"github.com/lba0zi/hometower/internal/keyring"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	engine, err := demo.NewEngine()
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	srv, err := New(Config{
		Addr:     DefaultAddr,
		Engine:   engine,
		Keyring:  keyring.Status{Backend: "none", DemoOnly: true, Reason: "test"},
		Web:      fstest.MapFS{"placeholder/index.html": &fstest.MapFile{Data: []byte("placeholder")}},
		WebBuilt: false,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return srv
}

func do(t *testing.T, srv *Server, method, target string, body any, mutate bool) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	payload := body
	if method != http.MethodGet && method != http.MethodHead && payload == nil {
		payload = map[string]any{}
	}
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		reader = strings.NewReader(string(encoded))
	}
	req := httptest.NewRequest(method, target, reader)
	req.Host = "127.0.0.1:8080"
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if mutate {
		req.Header.Set(CSRFHeader, srv.Token())
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return out
}

func TestValidateLoopbackAddr(t *testing.T) {
	ok := []string{"127.0.0.1:8080", "127.0.0.1:0", "[::1]:8080", "localhost:8080", "127.0.0.5:9000"}
	for _, addr := range ok {
		if err := ValidateLoopbackAddr(addr); err != nil {
			t.Fatalf("%q must be accepted: %v", addr, err)
		}
	}
	bad := []string{"0.0.0.0:8080", ":8080", "203.0.113.10:8080", "198.51.100.5:8080", "example.com:8080", "127.0.0.1", "127.0.0.1:", "localhost:", "[::1]:"}
	for _, addr := range bad {
		err := ValidateLoopbackAddr(addr)
		if err == nil {
			t.Fatalf("%q must be rejected", addr)
		}
	}
	if !errors.Is(ValidateLoopbackAddr("0.0.0.0:8080"), ErrNonLoopbackAddr) {
		t.Fatal("a routable address must report ErrNonLoopbackAddr")
	}
}

func TestNewRejectsNonLoopbackAddr(t *testing.T) {
	engine, err := demo.NewEngine()
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	if _, err := New(Config{Addr: "0.0.0.0:8080", Engine: engine}); err == nil {
		t.Fatal("New must refuse a non loopback address")
	}
}

func TestServeRefusesNonLoopbackListener(t *testing.T) {
	srv := newTestServer(t)
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Skipf("cannot open a routable listener here: %v", err)
	}
	defer listener.Close()
	if err := srv.Serve(context.Background(), listener); !errors.Is(err, ErrNonLoopbackAddr) {
		t.Fatalf("Serve must refuse a routable listener, got %v", err)
	}
}

func TestSecurityHeaders(t *testing.T) {
	srv := newTestServer(t)
	rec := do(t, srv, http.MethodGet, "/api/health", nil, false)
	header := rec.Header()
	for key, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	} {
		if header.Get(key) != want {
			t.Fatalf("%s = %q, want %q", key, header.Get(key), want)
		}
	}
	if !strings.Contains(header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("missing CSP: %q", header.Get("Content-Security-Policy"))
	}
	if header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("the console must not advertise CORS")
	}
}

func TestNonLoopbackHostIsRejected(t *testing.T) {
	srv := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Host = "evil.example:8080"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}

func TestCrossOriginIsRejected(t *testing.T) {
	srv := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/devices", nil)
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Origin", "http://evil.example")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}

func TestLoopbackOriginIsAccepted(t *testing.T) {
	srv := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/devices", nil)
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

// A page served from another port of the same machine is a different origin
// and must not reach the console API.
func TestSameHostDifferentPortOriginIsRejected(t *testing.T) {
	srv := newTestServer(t)
	for _, origin := range []string{
		"http://127.0.0.1:3000",
		"http://127.0.0.1",
		"http://localhost:8080",
		"https://127.0.0.1:8080",
		"http://127.0.0.1:8080/evil",
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/devices", nil)
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("origin %q must be refused with 403, got %d", origin, rec.Code)
		}
	}
}

func TestMutatingRequestNeedsToken(t *testing.T) {
	srv := newTestServer(t)
	rec := do(t, srv, http.MethodPost, "/api/emergency-stop", nil, false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without a token, got %d", rec.Code)
	}
	withToken := do(t, srv, http.MethodPost, "/api/emergency-stop", nil, true)
	if withToken.Code != http.StatusOK {
		t.Fatalf("expected 200 with a token, got %d: %s", withToken.Code, withToken.Body.String())
	}
}

func TestMutatingRequestNeedsJSONContentType(t *testing.T) {
	srv := newTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/emergency-stop", strings.NewReader("x=1"))
	req.Host = "127.0.0.1:8080"
	req.Header.Set(CSRFHeader, srv.Token())
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", rec.Code)
	}
}

func TestSessionExposesTokenAndMode(t *testing.T) {
	srv := newTestServer(t)
	payload := decode(t, do(t, srv, http.MethodGet, "/api/session", nil, false))
	if payload["csrfToken"] != srv.Token() {
		t.Fatal("session must expose the local token")
	}
	if payload["mode"] != ModeDemo {
		t.Fatalf("unexpected mode %v", payload["mode"])
	}
	if payload["loopbackOnly"] != true {
		t.Fatal("session must state that the console is loopback only")
	}
}

func TestStatusStatesDemoBoundaries(t *testing.T) {
	srv := newTestServer(t)
	payload := decode(t, do(t, srv, http.MethodGet, "/api/status", nil, false))
	for _, key := range []string{"networkProbing", "sshKeysRead", "externalModelCall"} {
		if payload[key] != false {
			t.Fatalf("%s must be false in demo mode", key)
		}
	}
	if payload["demoOnly"] != true {
		t.Fatal("status must report demoOnly")
	}
}

func TestDevicesEndpoint(t *testing.T) {
	srv := newTestServer(t)
	payload := decode(t, do(t, srv, http.MethodGet, "/api/devices", nil, false))
	devices, ok := payload["devices"].([]any)
	if !ok || len(devices) != 3 {
		t.Fatalf("expected 3 devices, got %#v", payload["devices"])
	}
	first := devices[0].(map[string]any)
	if first["code"] != "demo-node-1" {
		t.Fatalf("unexpected device %#v", first)
	}
	if _, ok := first["grants"]; !ok {
		t.Fatal("devices must expose their grants")
	}
}

func TestApprovalFlowOverHTTP(t *testing.T) {
	srv := newTestServer(t)

	created := do(t, srv, http.MethodPost, "/api/approvals", map[string]any{
		"client":   "client-a",
		"deviceId": "dev-demo-1",
		"action":   "service_health",
		"args":     map[string]any{"service": "demo-agent"},
	}, true)
	if created.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", created.Code, created.Body.String())
	}
	approval := decode(t, created)["approval"].(map[string]any)
	requestID := approval["requestId"].(string)

	approved := do(t, srv, http.MethodPost, "/api/approvals/"+requestID+"/approve", nil, true)
	if approved.Code != http.StatusOK {
		t.Fatalf("approve failed: %d %s", approved.Code, approved.Body.String())
	}

	deniedTwice := do(t, srv, http.MethodPost, "/api/approvals/"+requestID+"/deny", nil, true)
	if deniedTwice.Code != http.StatusConflict {
		t.Fatalf("expected 409 on a second decision, got %d", deniedTwice.Code)
	}

	unknown := do(t, srv, http.MethodPost, "/api/approvals/apr-999999/approve", nil, true)
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", unknown.Code)
	}
}

func TestApprovalCreateRejectsUnauthorized(t *testing.T) {
	srv := newTestServer(t)
	rec := do(t, srv, http.MethodPost, "/api/approvals", map[string]any{
		"client":   "client-a",
		"deviceId": "dev-demo-2",
		"action":   "service_health",
		"args":     map[string]any{"service": "demo-agent"},
	}, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestApprovalCreateRejectsUnknownFields(t *testing.T) {
	srv := newTestServer(t)
	rec := do(t, srv, http.MethodPost, "/api/approvals", map[string]any{
		"client":   "client-a",
		"deviceId": "dev-demo-1",
		"action":   "service_health",
		"args":     map[string]any{"service": "demo-agent"},
		"extra":    true,
	}, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestRevokeEndpoint(t *testing.T) {
	srv := newTestServer(t)
	rec := do(t, srv, http.MethodPost, "/api/grants/revoke", map[string]any{
		"client": "client-a", "deviceId": "dev-demo-1",
	}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	missing := do(t, srv, http.MethodPost, "/api/grants/revoke", map[string]any{
		"client": "client-b", "deviceId": "dev-demo-1",
	}, true)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", missing.Code)
	}
}

func TestEmergencyStopBlocksAndResets(t *testing.T) {
	srv := newTestServer(t)
	if rec := do(t, srv, http.MethodPost, "/api/emergency-stop", nil, true); rec.Code != http.StatusOK {
		t.Fatalf("engage failed: %d", rec.Code)
	}
	status := decode(t, do(t, srv, http.MethodGet, "/api/status", nil, false))
	if status["emergencyStop"] != true {
		t.Fatal("status must report the emergency stop")
	}
	if rec := do(t, srv, http.MethodPost, "/api/emergency-stop", nil, true); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on a second engage, got %d", rec.Code)
	}
	if rec := do(t, srv, http.MethodPost, "/api/emergency-stop/reset", nil, true); rec.Code != http.StatusOK {
		t.Fatalf("reset failed: %d", rec.Code)
	}
	status = decode(t, do(t, srv, http.MethodGet, "/api/status", nil, false))
	if status["emergencyStop"] != false {
		t.Fatal("status must report the reset")
	}
}

func TestAuditEndpointIsRedacted(t *testing.T) {
	srv := newTestServer(t)
	do(t, srv, http.MethodPost, "/api/approvals", map[string]any{
		"client": "client-a", "deviceId": "dev-demo-1", "action": "service_health",
		"args": map[string]any{"service": "demo-agent"},
	}, true)
	payload := decode(t, do(t, srv, http.MethodGet, "/api/audit", nil, false))
	events := payload["events"].([]any)
	if len(events) == 0 {
		t.Fatal("expected audit events")
	}
	raw, _ := json.Marshal(events)
	for _, forbidden := range []string{"192.0.2.10", "demo-node-1.example", "/home/"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("audit leaked %q: %s", forbidden, raw)
		}
	}
}

func TestStaticFallsBackToPlaceholder(t *testing.T) {
	srv := newTestServer(t)
	rec := do(t, srv, http.MethodGet, "/", nil, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Body.String() != "placeholder" {
		t.Fatalf("unexpected body %q", rec.Body.String())
	}
}

func TestStaticServesBuiltIndex(t *testing.T) {
	engine, err := demo.NewEngine()
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	srv, err := New(Config{
		Engine:   engine,
		Web:      fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("built")}},
		WebBuilt: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rec := do(t, srv, http.MethodGet, "/", nil, false)
	if rec.Body.String() != "built" {
		t.Fatalf("unexpected body %q", rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("unexpected content type %q", rec.Header().Get("Content-Type"))
	}
	missing := do(t, srv, http.MethodGet, "/assets/missing.js", nil, false)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for a missing asset, got %d", missing.Code)
	}
}

func TestUnknownAPIPathIsNotFound(t *testing.T) {
	srv := newTestServer(t)
	rec := do(t, srv, http.MethodGet, "/api/nope", nil, false)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}

func TestCSRFTokenIsRandom(t *testing.T) {
	first, err := NewCSRFToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	second, err := NewCSRFToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if first == second || len(first) != 64 {
		t.Fatalf("tokens must be random 32 byte hex values: %q %q", first, second)
	}
}

func TestServeOnLoopbackListener(t *testing.T) {
	srv := newTestServer(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, listener) }()

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + listener.Addr().String() + "/api/health")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not shut down")
	}
}
