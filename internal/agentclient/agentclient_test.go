package agentclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestOnlyALoopbackConsoleIsAccepted(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "http://LOCALHOST:8080", "http://127.0.0.1:8080/"} {
		if _, err := ValidateServerURL(raw); err != nil {
			t.Fatalf("%q must be accepted: %v", raw, err)
		}
	}
	for _, raw := range []string{"", "https://127.0.0.1:8080", "http://203.0.113.10:8080", "http://example.test"} {
		if _, err := ValidateServerURL(raw); err == nil {
			t.Fatalf("%q must be refused", raw)
		}
	}
	if _, err := ValidateServerURL("http://203.0.113.10:8080"); !errors.Is(err, ErrNonLoopbackServer) {
		t.Fatal("a routable address must be refused with ErrNonLoopbackServer")
	}
}

func TestAConsoleAddressCarriesNothingButHostAndPort(t *testing.T) {
	for _, raw := range []string{
		"http://user:secret@127.0.0.1:8080",
		"http://user@127.0.0.1:8080",
		"http://127.0.0.1:8080/api/agent",
		"http://127.0.0.1:8080/api/local/approvals",
		"http://127.0.0.1:8080?target=203.0.113.10",
		"http://127.0.0.1:8080#fragment",
		"http:127.0.0.1:8080",
	} {
		if _, err := ValidateServerURL(raw); err == nil {
			t.Fatalf("%q must be refused", raw)
		}
	}
	if got, err := ValidateServerURL("http://127.0.0.1:8080/"); err != nil || got != "http://127.0.0.1:8080" {
		t.Fatalf("a trailing slash must be dropped, got %q (%v)", got, err)
	}
}

func TestNewRequiresAToken(t *testing.T) {
	if _, err := New("http://127.0.0.1:8080", "  "); err == nil {
		t.Fatal("an empty token must be refused")
	}
	if _, err := New("http://127.0.0.1:8080", "token"); err != nil {
		t.Fatalf("a loopback console with a token must be accepted: %v", err)
	}
}

func callAgainst(t *testing.T, status int, body string) domain.CallResult {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	client, err := New(server.URL, "token")
	if err != nil {
		t.Fatalf("build the client: %v", err)
	}
	return client.Call(domain.ClientID("cli-1"), domain.ActionDevicesList, nil)
}

func TestARevokedCredentialIsReportedAsRevoked(t *testing.T) {
	res := callAgainst(t, http.StatusForbidden, `{"error":"the client credential was revoked","code":"client_revoked"}`)
	if res.ResultCode != domain.ResultDeniedClientRevoked {
		t.Fatalf("a 403 must be reported as a revoked credential, got %s", res.ResultCode)
	}
	if res.Decision != domain.AuditDecisionDenied {
		t.Fatalf("a refused credential must be audited as denied, got %s", res.Decision)
	}
}

func TestARevokedCodeIsHonouredEvenWithoutA403(t *testing.T) {
	res := callAgainst(t, http.StatusOK, `{"code":"client_revoked"}`)
	if res.ResultCode != domain.ResultDeniedClientRevoked {
		t.Fatalf("the client_revoked code must be honoured, got %s", res.ResultCode)
	}
}

func TestAnUnknownCredentialStaysUnknown(t *testing.T) {
	res := callAgainst(t, http.StatusUnauthorized, `{"error":"the client credential is not known","code":"unknown_client"}`)
	if res.ResultCode != domain.ResultDeniedUnknownClient {
		t.Fatalf("a 401 must stay an unknown credential, got %s", res.ResultCode)
	}
}

func TestRedirectsAreRefusedAndTheCredentialNeverFollows(t *testing.T) {
	var secondHits, tokenHeaders atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondHits.Add(1)
		if r.Header.Get("X-HomeTower-Client-Token") != "" {
			tokenHeaders.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer second.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL+"/redirected", http.StatusFound)
	}))
	defer first.Close()

	client, err := New(first.URL, "secret-client-token")
	if err != nil {
		t.Fatalf("build the client: %v", err)
	}
	result := client.Call(domain.ClientID("cli-1"), domain.ActionDevicesList, nil)
	if result.OK {
		t.Fatalf("a redirected call must fail: %+v", result)
	}
	if !strings.Contains(result.Message, "redirect") {
		t.Fatalf("the failure must name the redirect: %q", result.Message)
	}
	if secondHits.Load() != 0 {
		t.Fatalf("the redirect target must receive 0 requests, got %d", secondHits.Load())
	}
	if tokenHeaders.Load() != 0 {
		t.Fatalf("the redirect target must never see a token header, got %d", tokenHeaders.Load())
	}

	// The transport itself reports the sentinel redirect error.
	request, err := http.NewRequest(http.MethodPost, first.URL+"/api/agent/call", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if _, err := client.http.Do(request); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("expected ErrRedirectRefused, got %v", err)
	}
}

func TestTransportIgnoresProxyAndRejectsNonLoopbackCandidates(t *testing.T) {
	client, err := New("http://127.0.0.1:8080", "secret-client-token")
	if err != nil {
		t.Fatalf("build the client: %v", err)
	}
	transport, ok := client.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected a dedicated *http.Transport, got %T", client.http.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("the dedicated transport must not honor HTTP_PROXY/HTTPS_PROXY/ALL_PROXY")
	}
	if _, err := transport.DialContext(context.Background(), "tcp", fmt.Sprintf("%s:80", "203.0.113.10")); !errors.Is(err, ErrNonLoopbackServer) {
		t.Fatalf("a resolved non-loopback candidate must be refused, got %v", err)
	}
}

func TestTaskMutationsLostReceiptNotRetryable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"disconnected", 0, ""},
		{"unavailable", 503, "{}"},
		{"truncated", 200, `{"ok":true`},
		{"missing receipt", 200, `{"ok":true,"resultCode":"ok"}`},
		{"older server", 200, `{"resultCode":"status_unknown","failure":{"retryable":true,"nextStep":"retry"}}`},
		{"unknown without failure", 200, `{"resultCode":"error","outcome":"status_unknown"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var count atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				count.Add(1)
				if tc.status == 0 {
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client, err := New(server.URL, "token")
			if err != nil {
				t.Fatal(err)
			}
			for action, hint := range map[domain.Action]string{
				domain.ActionTaskCreate: "task center",
				domain.ActionTaskCancel: "task_status",
			} {
				got := client.Call("cli-1", action, nil)
				if got.OK || got.Outcome != domain.OutcomeStatusUnknown || got.Failure == nil ||
					got.Failure.Retryable || got.Failure.Outcome != got.Outcome || !strings.Contains(got.Failure.NextStep, hint) {
					t.Fatalf("%s: %+v %+v", action, got, got.Failure)
				}
			}
			if count.Load() != 2 {
				t.Fatalf("submissions: %d", count.Load())
			}
		})
	}
}

func TestTaskReceiptAndDenialAreDefinitive(t *testing.T) {
	for _, tc := range []struct {
		action    domain.Action
		status    int
		body      string
		outcome   domain.OperationOutcome
		retryable bool
	}{
		{domain.ActionTaskCreate, 200, `{"ok":true,"resultCode":"ok","outcome":"ok","data":{"taskId":"task-1"}}`, domain.OutcomeOK, false},
		{domain.ActionTaskCancel, 403, `{}`, domain.OutcomeDenied, false},
		{domain.ActionTaskStatus, 503, `{}`, domain.OutcomeFailed, true},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		t.Cleanup(server.Close)
		client, err := New(server.URL, "token")
		if err != nil {
			t.Fatal(err)
		}
		got := client.Call("cli-1", tc.action, nil)
		if got.Outcome != tc.outcome || (got.Failure != nil && got.Failure.Retryable) != tc.retryable {
			t.Fatalf("%s: %+v %+v", tc.action, got, got.Failure)
		}
	}
}
