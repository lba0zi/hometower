package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/onboarding"
)

func TestPlatformReadOwnerOnly(t *testing.T) {
	s := &Server{cfg: Config{Mode: ModeLocal, Addr: DefaultAddr, Control: &control.Manager{}, Onboarding: &onboarding.Manager{}}, mux: http.NewServeMux(), token: "session", ownerCodes: t.TempDir()}
	s.routes()
	const endpoint = "/api/local/devices/fixture/platform-read"
	if r := do(t, s, "POST", endpoint, nil, false); r.Code != http.StatusForbidden {
		t.Fatalf("CSRF %d", r.Code)
	}
	if r := do(t, s, "POST", endpoint, nil, true); r.Code != http.StatusPreconditionRequired || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("owner %d", r.Code)
	}
	r := httptest.NewRequest("POST", endpoint, strings.NewReader("{}"))
	r.Host = DefaultAddr
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(CSRFHeader, s.token)
	r.Header.Set(ClientTokenHeader, "agent")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || decode(t, w)["code"] != "client_token_forbidden" {
		t.Fatalf("agent %d", w.Code)
	}
	s.ownerCodes = ""
	if r := do(t, s, "POST", endpoint, map[string]string{"command": "arbitrary"}, true); r.Code != http.StatusBadRequest {
		t.Fatalf("extra field %d", r.Code)
	}
}

func TestDesktopOperationsRequireOwner(t *testing.T) {
	s := &Server{cfg: Config{Mode: ModeLocal, Addr: DefaultAddr, Control: &control.Manager{}, Onboarding: &onboarding.Manager{}}, mux: http.NewServeMux(), token: "session", ownerCodes: t.TempDir()}
	s.routes()
	for _, route := range []string{"services", "sftp"} {
		endpoint := "/api/local/devices/fixture/" + route
		for _, action := range []string{"list", map[string]string{"services": "stop", "sftp": "delete"}[route]} {
			body := map[string]any{"desktop": map[string]any{"osFamily": "windows"}, "action": action}
			if action != "list" {
				body["name"] = "demo"
			}
			if r := do(t, s, "POST", endpoint, body, false); r.Code != http.StatusForbidden {
				t.Fatal(route, action, r.Code)
			}
			if r := do(t, s, "POST", endpoint, body, true); r.Code != http.StatusPreconditionRequired || r.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(route, action, r.Code)
			}
			if action != "list" {
				body["confirm"] = "ticket"
				if r := do(t, s, "POST", endpoint, body, true); r.Code != http.StatusPreconditionRequired {
					t.Fatal(route, action, r.Code)
				}
			}
		}
		r := httptest.NewRequest("POST", endpoint, strings.NewReader(`{"action":"list","desktop":{"osFamily":"macos"}}`))
		r.Host = DefaultAddr
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(CSRFHeader, s.token)
		r.Header.Set(ClientTokenHeader, "agent")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || decode(t, w)["code"] != "client_token_forbidden" {
			t.Fatal(route, w.Code)
		}
	}
}
