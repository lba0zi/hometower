package server

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/lba0zi/hometower/internal/demo"
	"github.com/lba0zi/hometower/internal/domain"
)

type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiError{Error: message, Code: code})
}

func decodeBody(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected trailing content")
	}
	return nil
}

// decodeOptionalBody accepts an empty body as well as a JSON object.
func decodeOptionalBody(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if dec.More() {
		return errors.New("unexpected trailing content")
	}
	return nil
}

// statusFor maps an engine error to an HTTP status and code.
func statusFor(err error) (int, string) {
	var argErr *domain.ArgError
	switch {
	case errors.Is(err, demo.ErrDeviceNotFound), errors.Is(err, demo.ErrGrantNotFound), errors.Is(err, demo.ErrApprovalNotFound):
		return http.StatusNotFound, "not_found"
	case errors.Is(err, demo.ErrNotAuthorized):
		return http.StatusForbidden, "not_authorized"
	case errors.Is(err, demo.ErrUnknownClient), errors.Is(err, demo.ErrUnsupportedAction):
		return http.StatusBadRequest, "bad_request"
	case errors.Is(err, domain.ErrApprovalNotPending), errors.Is(err, domain.ErrApprovalExpired),
		errors.Is(err, domain.ErrApprovalCanceled), errors.Is(err, domain.ErrApprovalConsumed),
		errors.Is(err, demo.ErrEmergencyStopState):
		return http.StatusConflict, "conflict"
	case errors.As(err, &argErr):
		return http.StatusBadRequest, "invalid_args"
	default:
		return http.StatusInternalServerError, "error"
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if s.isLocal() {
		s.localHealth(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "mode": ModeDemo})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if s.isLocal() {
		s.localSession(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":          ModeDemo,
		"csrfToken":     s.token,
		"policyVersion": s.cfg.Engine.PolicyVersion(),
		"loopbackOnly":  true,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if s.isLocal() {
		s.localStatusPayload(w, r)
		return
	}
	approvals := s.cfg.Engine.Approvals()
	pending := 0
	for _, approval := range approvals {
		if approval.Decision == domain.DecisionPending {
			pending++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":              ModeDemo,
		"demoOnly":          true,
		"policyVersion":     s.cfg.Engine.PolicyVersion(),
		"emergencyStop":     s.cfg.Engine.EmergencyStopActive(),
		"keyring":           s.cfg.Keyring,
		"webBuilt":          s.cfg.WebBuilt,
		"deviceCount":       len(s.cfg.Engine.Devices()),
		"pendingApprovals":  pending,
		"networkProbing":    false,
		"sshKeysRead":       false,
		"externalModelCall": false,
	})
}

func (s *Server) handleKeyring(w http.ResponseWriter, r *http.Request) {
	if s.isLocal() {
		s.localKeyring(w, r)
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.Keyring)
}

type deviceView struct {
	domain.Device
	Grants []domain.Grant `json:"grants"`
}

func (s *Server) handleDevices(w http.ResponseWriter, _ *http.Request) {
	devices := s.cfg.Engine.Devices()
	grants := s.cfg.Engine.Grants()
	views := make([]deviceView, 0, len(devices))
	for _, device := range devices {
		view := deviceView{Device: device, Grants: []domain.Grant{}}
		for _, grant := range grants {
			if grant.DeviceID == device.ID {
				view.Grants = append(view.Grants, grant)
			}
		}
		views = append(views, view)
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": views})
}

func (s *Server) handleGrants(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"grants": s.cfg.Engine.Grants()})
}

type revokeRequest struct {
	Client   string `json:"client"`
	DeviceID string `json:"deviceId"`
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var body revokeRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	grant, err := s.cfg.Engine.RevokeGrant(domain.ClientID(body.Client), body.DeviceID)
	if err != nil {
		status, code := statusFor(err)
		writeError(w, status, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grant": grant})
}

func (s *Server) handleApprovals(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"approvals": s.cfg.Engine.Approvals()})
}

type createApprovalRequest struct {
	Client   string         `json:"client"`
	DeviceID string         `json:"deviceId"`
	Action   string         `json:"action"`
	Args     map[string]any `json:"args"`
}

func (s *Server) handleApprovalCreate(w http.ResponseWriter, r *http.Request) {
	var body createApprovalRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	args := body.Args
	if args == nil {
		args = map[string]any{}
	}
	args["device_id"] = body.DeviceID
	approval, err := s.cfg.Engine.CreateApprovalRequest(
		domain.ClientID(body.Client), body.DeviceID, domain.Action(body.Action), args)
	if err != nil {
		status, code := statusFor(err)
		writeError(w, status, code, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"approval": approval})
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request, approve bool) {
	requestID := r.PathValue("id")
	var (
		approval domain.Approval
		err      error
	)
	if approve {
		approval, err = s.cfg.Engine.Approve(requestID)
	} else {
		approval, err = s.cfg.Engine.Deny(requestID)
	}
	if err != nil {
		status, code := statusFor(err)
		writeError(w, status, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approval": approval})
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) { s.decide(w, r, true) }
func (s *Server) handleDeny(w http.ResponseWriter, r *http.Request)    { s.decide(w, r, false) }

func (s *Server) handleAudit(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"events": s.cfg.Engine.AuditEvents()})
}

func (s *Server) handleEmergencyStop(w http.ResponseWriter, _ *http.Request) {
	if err := s.cfg.Engine.EngageEmergencyStop(); err != nil {
		status, code := statusFor(err)
		writeError(w, status, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"emergencyStop": true})
}

func (s *Server) handleEmergencyStopReset(w http.ResponseWriter, _ *http.Request) {
	if err := s.cfg.Engine.ResetEmergencyStop(); err != nil {
		status, code := statusFor(err)
		writeError(w, status, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"emergencyStop": false})
}

// staticHandler serves the embedded console and falls back to the placeholder
// page when no frontend build is embedded.
func (s *Server) staticHandler() http.Handler {
	files := s.cfg.Web
	if files == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusNotFound, "no_web_assets", "no web assets are embedded")
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "not_found", "unknown API endpoint")
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "" || name == "." {
			name = "index.html"
		}
		content, err := fs.ReadFile(files, name)
		if err != nil {
			if path.Ext(name) != "" && name != "index.html" {
				writeError(w, http.StatusNotFound, "not_found", "asset not found")
				return
			}
			if content, err = fs.ReadFile(files, "index.html"); err != nil {
				placeholder, perr := fs.ReadFile(files, "placeholder/index.html")
				if perr != nil {
					writeError(w, http.StatusNotFound, "not_found", "asset not found")
					return
				}
				content = placeholder
				name = "placeholder/index.html"
			} else {
				name = "index.html"
			}
		}
		if name == "index.html" && s.isLocal() {
			// Allow only xterm's generated style elements without enabling arbitrary inline CSS.
			nonce := rand.Text()
			content = bytes.Replace(content, []byte("<head>"), []byte(`<head><meta name="ht-style" content="`+nonce+`">`), 1)
			const csp = "Content-Security-Policy"
			w.Header().Set(csp, strings.Replace(w.Header().Get(csp), "style-src 'self'", "style-src 'self' 'nonce-"+nonce+"'", 1))
		}
		w.Header().Set("Content-Type", contentTypeFor(name))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(content)
	})
}

func contentTypeFor(name string) string {
	switch path.Ext(name) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".woff2":
		return "font/woff2"
	default:
		return "application/octet-stream"
	}
}
