package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/lba0zi/hometower/internal/agentclient"
	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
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
			if errors.Is(err, control.ErrClientPaused) {
				writeError(w, http.StatusForbidden, "client_paused", "the client credential is paused")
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
	action := domain.Action(body.Name)
	if body.Name == "self_check" {
		action = domain.ActionConnectionCheck
	}
	result := s.cfg.Control.Call(r.Context(), client, action, args)
	writeJSON(w, http.StatusOK, result)
}

// --------------------------------------------------------------------------
// M2 management endpoints
// --------------------------------------------------------------------------

func (s *Server) agentManagementRoutes() {
	s.mux.HandleFunc("GET /api/local/activity", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"operations": s.cfg.Control.CurrentActivity()})
	})
	s.mux.HandleFunc("GET /api/local/clients", s.localClients)
	s.mux.HandleFunc("GET /api/local/agents", s.localClients)
	s.mux.HandleFunc("POST /api/local/clients", s.localClientCreate)
	s.mux.HandleFunc("POST /api/local/clients/default", s.localClientDefault)
	s.mux.HandleFunc("POST /api/local/agents", s.localClientCreate)
	s.mux.HandleFunc("POST /api/local/clients/{id}/revoke", s.localClientRevoke)
	s.mux.HandleFunc("POST /api/local/clients/{id}/pause", s.localClientPause)
	s.mux.HandleFunc("POST /api/local/clients/{id}/resume", s.stepUp(s.localClientResume))
	s.mux.HandleFunc("GET /api/local/clients/{id}/preview", s.localClientPreview)
	s.mux.HandleFunc("GET /api/local/clients/{id}/self-check", s.localClientSelfCheck)
	s.mux.HandleFunc("POST /api/local/clients/{id}/self-check", s.localClientSelfCheck)
	s.mux.HandleFunc("GET /api/local/clients/{id}/instructions", s.localClientInstructions)
	s.mux.HandleFunc("GET /api/local/clients/{id}/mcp", s.localClientInstructions)
	s.mux.HandleFunc("GET /api/local/clients/{id}/connection-info", s.localClientInstructions)
	s.mux.HandleFunc("POST /api/local/clients/{id}/capabilities", s.stepUp(s.localClientCapabilities))
	s.mux.HandleFunc("POST /api/local/agents/{id}/capabilities", s.stepUp(s.localClientCapabilities))
	s.mux.HandleFunc("PATCH /api/local/agents/{id}/capabilities", s.stepUp(s.localClientCapabilities))
	s.mux.HandleFunc("GET /api/local/grants", s.localGrants)
	s.mux.HandleFunc("POST /api/local/grants", s.stepUp(s.localGrantSet))
	s.mux.HandleFunc("POST /api/local/grants/revoke", s.localGrantRevoke)
	s.mux.HandleFunc("GET /api/local/device-policies", s.localDevicePolicies)
	s.mux.HandleFunc("POST /api/local/device-policies", s.stepUp(s.localDevicePolicySet))
	s.mux.HandleFunc("POST /api/local/emergency-stop", s.localEmergencyStop)
	s.mux.HandleFunc("POST /api/local/emergency-stop/reset", s.stepUp(s.localEmergencyStopReset))
}

func (s *Server) localClients(w http.ResponseWriter, _ *http.Request) {
	clients, err := s.cfg.Control.Clients()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	type entry struct {
		domain.Client
		DefaultConnection bool `json:"defaultConnection,omitempty"`
	}
	out := make([]entry, 0, len(clients))
	for _, c := range clients {
		out = append(out, entry{c, agentclient.IsDefault(c.ID)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": out})
}

// Generate the default config for the actual local listener, independent of
// the browser's Host spelling (localhost vs. a numeric loopback address).
func localMCPBase(r *http.Request) string {
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok {
		return "http://" + addr.String()
	}
	return "http://" + r.Host
}

func (s *Server) localClientDefault(w http.ResponseWriter, r *http.Request) {
	var empty struct{}
	if err := decodeBody(w, r, &empty); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "expected an empty object")
		return
	}
	client, err := s.cfg.Control.PrepareDefaultClient(r.Context(), localMCPBase(r))
	if err != nil {
		status, code := localStatus(err)
		switch {
		case errors.Is(err, agentclient.ErrCredentialMismatch), errors.Is(err, keyring.ErrSecretNotFound):
			status, code = http.StatusConflict, "mcp_credential_missing"
		case errors.Is(err, control.ErrClientPaused):
			code = "denied_client_paused"
		}
		writeError(w, status, code, "could not prepare the default local MCP connection")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": client, "instructions": clientInstructions(client, localMCPBase(r))})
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

func (s *Server) localClientPause(w http.ResponseWriter, r *http.Request) {
	client, result, err := s.cfg.Control.PauseClient(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": client, "result": result})
}

func (s *Server) localClientResume(w http.ResponseWriter, r *http.Request) {
	client, result, err := s.cfg.Control.ResumeClient(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": client, "result": result})
}

func (s *Server) localClientPreview(w http.ResponseWriter, r *http.Request) {
	preview, err := s.cfg.Control.PreviewClient(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *Server) localClientSelfCheck(w http.ResponseWriter, r *http.Request) {
	result, err := s.cfg.Control.SelfCheckClient(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) localClientInstructions(w http.ResponseWriter, r *http.Request) {
	client, err := s.cfg.Control.Client(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	base := "http://" + strings.TrimSpace(r.Host)
	if agentclient.IsDefault(client.ID) {
		base = localMCPBase(r)
	}
	writeJSON(w, http.StatusOK, clientInstructions(client, base))
}

func clientInstructions(client domain.Client, base string) map[string]any {
	tokenFile := "/path/to/hometower-token"
	command := "hometower-mcp"
	args := []string{"--mode", "local", "--server", base, "--token-file", tokenFile}
	managed := agentclient.IsDefault(client.ID)
	if managed {
		tokenFile = ""
		args = []string{"--mode", "local", "--server", base, "--keyring-client", client.ID}
	}
	if runtime.GOOS == "windows" {
		command += ".exe"
	}
	if exe, err := os.Executable(); err == nil {
		path := filepath.Join(filepath.Dir(exe), command)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			command = path
		}
	}
	config := map[string]any{
		"mcpServers": map[string]any{
			"hometower": map[string]any{
				"command": command,
				"args":    args,
			},
		},
	}
	text, _ := json.MarshalIndent(config, "", "  ")
	result := map[string]any{
		"defaultConnection": managed,
		"clientCode":        client.Code,
		"displayName":       client.DisplayName,
		"clientState": func() string {
			if client.Revoked {
				return "revoked"
			}
			if client.Paused {
				return "paused"
			}
			return "active"
		}(),
		"server":     base,
		"tokenFile":  tokenFile,
		"tokenNote":  "The client token is shown only once when the client is created. Store it in a file only you can read and pass its path with --token-file; never put the token in chat, shell history, command-line flags, this config or an agent prompt.",
		"command":    "hometower-mcp --mode local --server " + base + " --token-file " + tokenFile,
		"config":     config,
		"configText": string(text),
		"steps": []string{
			"Save the one-time client token in a local file readable only by you.",
			"Add this server configuration to your MCP client, replacing the token-file placeholder with that path; never put the token itself in the config.",
			"Start the MCP client and call connection_check; it reports the authenticated client code, visible devices and allowed operations.",
			"Ask the operator to grant only the device and actions this client needs; no grant means the device is invisible.",
		},
		"selfCheckTool": "connection_check",
		"endpoints":     []string{base + "/api/agent/call"},
		"notice":        "This instruction page never contains the client token or any private key.",
		"actions": func() []string {
			names := []string{"file_upload", "file_delete", "file_restore", "process_terminate", "service_control", "task_create", "task_status", "task_cancel", "directory_list", "device_hardware", "system_logs", "processes_list", "device_capabilities", "command_list", "approval_status", "resource_history", "network_status", "alerts_list", "services_list", string(domain.ActionRequestAccess), string(domain.ActionAccessStatus), string(domain.ActionConnectionCheck), string(domain.ActionSystemHealth), string(domain.ActionCommandRun)}
			for _, action := range domain.Actions() {
				names = append(names, string(action))
			}
			for _, action := range domain.LocalFileActions() {
				names = append(names, string(action))
			}
			for _, action := range domain.OnboardingActions() {
				names = append(names, string(action))
			}
			sort.Strings(names)
			return names
		}(),
	}
	if managed {
		result["tokenNote"] = "The local adapter reads this connection's token from your system keyring."
		result["steps"] = []string{"Add the configuration to the MCP host running under the same local user.", "Call connection_check, then grant only the required device actions in the console."}
		delete(result, "command") // use structured argv, never an unquoted filesystem path
	}
	return result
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
	Access   *control.AccessSettings `json:"access"`
	ClientID string                  `json:"clientId"`
	DeviceID string                  `json:"deviceId"`
	Actions  []string                `json:"actions"`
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
	grant, result, err := s.cfg.Control.SetGrantAccess(body.ClientID, body.DeviceID, actions, body.Access)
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
