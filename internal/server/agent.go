package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/domain"
)

// ClientTokenHeader is the header an agent client may present its credential
// in. An Authorization: Bearer header is accepted as well.
const ClientTokenHeader = "X-HomeTower-Client-Token"

type clientContextKey struct{}

// clientFrom returns the authenticated client of an agent request.
func clientFrom(ctx context.Context) (domain.Client, bool) {
	client, ok := ctx.Value(clientContextKey{}).(domain.Client)
	return client, ok
}

// clientTokenOf extracts the presented client credential.
func clientTokenOf(r *http.Request) string {
	if header := strings.TrimSpace(r.Header.Get(ClientTokenHeader)); header != "" {
		return header
	}
	authorization := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "bearer "
	if len(authorization) > len(prefix) && strings.EqualFold(authorization[:len(prefix)], prefix) {
		return strings.TrimSpace(authorization[len(prefix):])
	}
	return ""
}

// agentGuard authenticates every /api/agent/ request with a client
// credential. The management session token is never accepted here, and the
// identity is decided by the token hash alone.
func (s *Server) agentGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/agent/") {
			next.ServeHTTP(w, r)
			return
		}
		if s.cfg.Control == nil {
			writeError(w, http.StatusNotFound, "not_found", "unknown API endpoint")
			return
		}
		token := clientTokenOf(r)
		if token == "" {
			writeError(w, http.StatusUnauthorized, "client_token_required",
				"a client credential is required on this endpoint")
			return
		}
		client, err := s.cfg.Control.Authenticate(token)
		if err != nil {
			if errors.Is(err, control.ErrClientRevoked) {
				writeError(w, http.StatusForbidden, "client_revoked", "the client credential was revoked")
				return
			}
			writeError(w, http.StatusUnauthorized, "unknown_client", "the client credential is not known")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientContextKey{}, client)))
	})
}

// managementGuard refuses any management request that carries a client
// credential. A client can never approve, revoke, stop or read the ledger.
func (s *Server) managementGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/agent/") && clientTokenOf(r) != "" {
			writeError(w, http.StatusForbidden, "client_token_forbidden",
				"a client credential can never call a management endpoint")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) agentRoutes() {
	s.mux.HandleFunc("POST /api/agent/call", s.agentCall)
}

type agentCallRequest struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// agentCall evaluates one fixed tool call for the authenticated client.
func (s *Server) agentCall(w http.ResponseWriter, r *http.Request) {
	client, ok := clientFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "client_token_required", "a client credential is required")
		return
	}
	var body agentCallRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	args := body.Arguments
	if args == nil {
		args = map[string]any{}
	}
	result := s.cfg.Control.Call(r.Context(), client, domain.Action(body.Name), args)
	writeJSON(w, http.StatusOK, result)
}

// --------------------------------------------------------------------------
// M2 management endpoints
// --------------------------------------------------------------------------

func (s *Server) agentManagementRoutes() {
	s.mux.HandleFunc("GET /api/local/clients", s.localClients)
	s.mux.HandleFunc("GET /api/local/agents", s.localClients)
	s.mux.HandleFunc("POST /api/local/clients", s.localClientCreate)
	s.mux.HandleFunc("POST /api/local/agents", s.localClientCreate)
	s.mux.HandleFunc("POST /api/local/clients/{id}/revoke", s.localClientRevoke)
	s.mux.HandleFunc("POST /api/local/clients/{id}/capabilities", s.localClientCapabilities)
	s.mux.HandleFunc("POST /api/local/agents/{id}/capabilities", s.localClientCapabilities)
	s.mux.HandleFunc("PATCH /api/local/agents/{id}/capabilities", s.localClientCapabilities)
	s.mux.HandleFunc("GET /api/local/grants", s.localGrants)
	s.mux.HandleFunc("POST /api/local/grants", s.localGrantSet)
	s.mux.HandleFunc("POST /api/local/grants/revoke", s.localGrantRevoke)
	s.mux.HandleFunc("GET /api/local/device-policies", s.localDevicePolicies)
	s.mux.HandleFunc("POST /api/local/device-policies", s.localDevicePolicySet)
	s.mux.HandleFunc("POST /api/local/emergency-stop", s.localEmergencyStop)
	s.mux.HandleFunc("POST /api/local/emergency-stop/reset", s.localEmergencyStopReset)
}

func (s *Server) localClients(w http.ResponseWriter, _ *http.Request) {
	clients, err := s.cfg.Control.Clients()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": clients})
}

type createClientRequest struct {
	DisplayName            string `json:"displayName"`
	AllowDiscoveryRead     bool   `json:"allowDiscoveryRead"`
	AllowOnboardingRequest bool   `json:"allowOnboardingRequest"`
}

func (s *Server) localClientCreate(w http.ResponseWriter, r *http.Request) {
	var body createClientRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	client, token, result, err := s.cfg.Control.CreateClientWithCapabilities(
		body.DisplayName, body.AllowDiscoveryRead, body.AllowOnboardingRequest)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	// The plaintext token is returned exactly once, here. It is never stored
	// and never audited.
	writeJSON(w, http.StatusCreated, map[string]any{"client": client, "token": token, "result": result})
}

type clientCapabilitiesRequest struct {
	AllowDiscoveryRead     *bool `json:"allowDiscoveryRead"`
	AllowOnboardingRequest *bool `json:"allowOnboardingRequest"`
}

func (s *Server) localClientCapabilities(w http.ResponseWriter, r *http.Request) {
	var body clientCapabilitiesRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	client, result, err := s.cfg.Control.UpdateClientCapabilities(
		r.PathValue("id"), body.AllowDiscoveryRead, body.AllowOnboardingRequest)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": client, "result": result})
}

func (s *Server) localClientRevoke(w http.ResponseWriter, r *http.Request) {
	client, result, err := s.cfg.Control.RevokeClient(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": client, "result": result})
}

func (s *Server) localGrants(w http.ResponseWriter, _ *http.Request) {
	grants, err := s.cfg.Control.Grants()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": grants})
}

type grantRequest struct {
	ClientID string   `json:"clientId"`
	DeviceID string   `json:"deviceId"`
	Actions  []string `json:"actions"`
}

func (s *Server) localGrantSet(w http.ResponseWriter, r *http.Request) {
	var body grantRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	actions := make([]domain.Action, 0, len(body.Actions))
	for _, action := range body.Actions {
		actions = append(actions, domain.Action(action))
	}
	grant, result, err := s.cfg.Control.SetGrant(body.ClientID, body.DeviceID, actions)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grant": grant, "result": result})
}

type grantRevokeRequest struct {
	ClientID string `json:"clientId"`
	DeviceID string `json:"deviceId"`
}

func (s *Server) localGrantRevoke(w http.ResponseWriter, r *http.Request) {
	var body grantRevokeRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	grant, result, err := s.cfg.Control.RevokeGrant(body.ClientID, body.DeviceID)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grant": grant, "result": result})
}

func (s *Server) localDevicePolicies(w http.ResponseWriter, _ *http.Request) {
	policies, err := s.cfg.Control.DevicePolicies()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": policies})
}

type devicePolicyRequest struct {
	DeviceID        string   `json:"deviceId"`
	AllowedMounts   []string `json:"allowedMounts"`
	AllowedServices []string `json:"allowedServices"`
}

func (s *Server) localDevicePolicySet(w http.ResponseWriter, r *http.Request) {
	var body devicePolicyRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	devicePolicy, result, err := s.cfg.Control.SetDevicePolicy(body.DeviceID, body.AllowedMounts, body.AllowedServices)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": devicePolicy, "result": result})
}

func (s *Server) localEmergencyStop(w http.ResponseWriter, _ *http.Request) {
	result, err := s.cfg.Control.EngageEmergencyStop()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"emergencyStop": true, "result": result})
}

func (s *Server) localEmergencyStopReset(w http.ResponseWriter, _ *http.Request) {
	result, err := s.cfg.Control.ResetEmergencyStop()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"emergencyStop": false, "result": result})
}
