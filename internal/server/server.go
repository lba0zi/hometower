// Package server implements the loopback only HomeTower console.
//
// The server refuses to bind anything but a loopback address, refuses cross
// origin requests, requires a local session token on mutating calls and sets
// conservative response headers. It serves the embedded console and a small,
// redacted JSON API.
//
// Two modes exist and they never share a code path: demo serves the in-memory
// demo engine, local serves the real takeover manager. A demo instance does
// not register a single local route, so it cannot reach the ledger, the
// keyring, the discovery provider or the SSH transport.
package server

import (
	"context"
	"errors"
	"github.com/lba0zi/hometower/internal/ownercheck"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/demo"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/onboarding"
)

// ModeDemo serves the in-memory demo engine.
const ModeDemo = "demo"

// ModeLocal serves the real takeover manager.
const ModeLocal = "local"

// maxBodyBytes bounds a request body.
const maxBodyBytes = 64 * 1024

// Config configures a Server.
type Config struct {
	Addr string
	// Mode selects the served mode; empty means demo.
	Mode string
	// Engine is required in demo mode.
	Engine *demo.Engine
	// Onboarding is required in local mode.
	Onboarding *onboarding.Manager
	// Control is the M2 inspection gate. It is optional so a local console
	// without agent credentials keeps working exactly as before.
	Control   *control.Manager
	Keyring   keyring.Status
	Web       fs.FS
	WebBuilt  bool
	CSRFToken string
	Logger    *slog.Logger
}

// Server is the loopback console.
type Server struct {
	ownerCodes string
	cfg        Config
	token      string
	mux        *http.ServeMux
}

// New validates the configuration and builds a Server.
func New(cfg Config) (*Server, error) {
	if cfg.Mode == "" {
		cfg.Mode = ModeDemo
	}
	switch cfg.Mode {
	case ModeDemo:
		if cfg.Engine == nil {
			return nil, errors.New("server: a demo engine is required in demo mode")
		}
	case ModeLocal:
		if cfg.Onboarding == nil {
			return nil, errors.New("server: an onboarding manager is required in local mode")
		}
	default:
		return nil, errors.New("server: unknown mode " + cfg.Mode)
	}
	if cfg.Addr == "" {
		cfg.Addr = DefaultAddr
	}
	if err := ValidateLoopbackAddr(cfg.Addr); err != nil {
		return nil, err
	}
	if cfg.CSRFToken == "" {
		token, err := NewCSRFToken()
		if err != nil {
			return nil, err
		}
		cfg.CSRFToken = token
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	s := &Server{cfg: cfg, token: cfg.CSRFToken, mux: http.NewServeMux()}
	if s.isLocal() {
		if dir, set := os.LookupEnv("HOMETOWER_OWNER_CODES"); set {
			if err := ownercheck.CheckDir(dir); err != nil {
				return nil, err
			}
			s.ownerCodes = dir
		}
	}
	s.routes()
	return s, nil
}

// Mode returns the mode this server serves.
func (s *Server) Mode() string { return s.cfg.Mode }

func (s *Server) isLocal() bool { return s.cfg.Mode == ModeLocal }

// Token returns the local session token used for mutating requests.
func (s *Server) Token() string { return s.token }

// Addr returns the configured bind address.
func (s *Server) Addr() string { return s.cfg.Addr }

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/session", s.handleSession)
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("GET /api/keyring", s.handleKeyring)
	if s.isLocal() {
		s.localRoutes()
		if s.cfg.Control != nil {
			s.agentRoutes()
			s.agentManagementRoutes()
			s.mux.HandleFunc("GET /api/local/operations", s.localOperations)
			s.mux.HandleFunc("POST /api/local/operations", s.localOperations)
			s.mux.HandleFunc("GET /api/local/tasks", s.localTasks)
			s.mux.HandleFunc("POST /api/local/tasks", s.localTasks)
			s.mux.HandleFunc("GET /api/local/file-proposals", s.localFileProposals)
			s.mux.HandleFunc("POST /api/local/file-proposals", s.localFileProposals)
			s.mux.HandleFunc("GET /api/local/team", s.localTeam)
			s.mux.HandleFunc("POST /api/local/team", s.localTeam)
			s.mux.HandleFunc("POST /api/local/devices/{id}/inspection", s.localSetInspection)
			s.mux.HandleFunc("POST /api/local/devices/{id}/inspection/refresh", s.localRefreshInspection)
			s.mux.HandleFunc("POST /api/local/devices/{id}/services", s.localServices)
			s.mux.HandleFunc("POST /api/local/devices/{id}/platform-read", s.stepUp(s.localPlatformRead))
			s.mux.HandleFunc("POST /api/local/devices/{id}/directories", s.localDirectories)
			s.mux.HandleFunc("POST /api/local/devices/{id}/sftp", s.localSFTP)
			s.mux.HandleFunc("POST /api/local/devices/{id}/commands", s.localCommands)
			s.mux.HandleFunc("POST /api/local/devices/{id}/alerts", s.localAlerts)
			s.mux.HandleFunc("GET /api/local/alerts", s.localAlertHistory)
			s.mux.HandleFunc("POST /api/local/devices/{id}/terminal", s.localTerminal)
		}
	} else {
		s.demoRoutes()
	}
	s.mux.Handle("/", s.staticHandler())
}

func (s *Server) demoRoutes() {
	s.mux.HandleFunc("GET /api/devices", s.handleDevices)
	s.mux.HandleFunc("GET /api/grants", s.handleGrants)
	s.mux.HandleFunc("POST /api/grants/revoke", s.handleRevoke)
	s.mux.HandleFunc("GET /api/approvals", s.handleApprovals)
	s.mux.HandleFunc("POST /api/approvals", s.handleApprovalCreate)
	s.mux.HandleFunc("POST /api/approvals/{id}/approve", s.handleApprove)
	s.mux.HandleFunc("POST /api/approvals/{id}/deny", s.handleDeny)
	s.mux.HandleFunc("GET /api/audit", s.handleAudit)
	s.mux.HandleFunc("POST /api/emergency-stop", s.handleEmergencyStop)
	s.mux.HandleFunc("POST /api/emergency-stop/reset", s.handleEmergencyStopReset)
}

// Handler returns the fully wrapped HTTP handler.
func (s *Server) Handler() http.Handler {
	var handler http.Handler = s.mux
	handler = s.agentGuard(handler)
	handler = s.csrfGuard(handler)
	handler = s.managementGuard(handler)
	handler = s.loopbackGuard(handler)
	handler = securityHeaders(handler)
	return handler
}

// ListenAndServe binds the configured loopback address and serves until ctx
// is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, listener)
}

// Serve serves on an existing listener until ctx is cancelled. The listener
// address is re-checked so a caller cannot hand over a routable socket.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		listener.Close()
		return ErrNonLoopbackAddr
	}

	if s.isLocal() && s.cfg.Control != nil {
		run, stop := context.WithCancel(ctx)
		exited := make(chan struct{})
		go func() { defer close(exited); s.cfg.Control.RunInspections(run) }()
		defer func() { stop(); <-exited }()
	}
	httpServer := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpServer.Shutdown(shutdownCtx)
		case <-done:
		}
	}()

	s.cfg.Logger.Info("HomeTower console listening", "addr", listener.Addr().String(), "mode", s.cfg.Mode)
	err := httpServer.Serve(listener)
	close(done)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
