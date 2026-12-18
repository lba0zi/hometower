package agentclient

import (
	"errors"
	"net/http"
	"net/http/httptest"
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
