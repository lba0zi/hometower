// Package keyring probes whether a secure system keyring is available and
// provides the credential store of the current platform.
//
// The probe is static and non-invasive: it only looks for the client binary
// of the platform backend (secret-tool on Linux, /usr/bin/security on macOS)
// and never writes, reads or caches a secret. When no secure storage is
// available HomeTower reports that only demo mode can run; it never falls back
// to plaintext credential files.
//
// The platform backend and its probe live in the build tagged default_*.go
// files, so NewDefaultStore is the single entry point every caller uses.
package keyring

import (
	"context"
	"errors"
	"os/exec"
	"strings"
)

// ErrNoSecureStorage is returned when no secure system keyring was detected.
var ErrNoSecureStorage = errors.New("no secure system keyring detected: plaintext credential storage is not supported, only demo mode can run")

// Check is one probe result.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Status is the outcome of the probe.
type Status struct {
	Available bool   `json:"available"`
	Backend   string `json:"backend"`
	DemoOnly  bool   `json:"demoOnly"`
	// Locked reports that a secure keyring exists but cannot be used right
	// now because it is locked.
	Locked bool    `json:"locked"`
	Reason string  `json:"reason"`
	Checks []Check `json:"checks"`
}

// LookupEnv mirrors os.LookupEnv so tests can inject an environment.
type LookupEnv func(string) (string, bool)

// LookPath mirrors exec.LookPath so tests can inject a PATH lookup.
type LookPath func(string) (string, error)

// Probe runs the static probe of this platform against the real process
// environment.
func Probe(ctx context.Context) Status { return probeStatus(ctx) }

// probeSecretService runs the Linux Secret Service probe against the real
// process environment.
func probeSecretService(ctx context.Context) Status {
	return ProbeWith(ctx, exec.LookPath, func(key string) (string, bool) {
		return lookupOSEnv(key)
	})
}

// ProbeWith runs the Secret Service probe with injected lookups.
func ProbeWith(_ context.Context, lookPath LookPath, env LookupEnv) Status {
	checks := make([]Check, 0, 3)

	binary, err := lookPath("secret-tool")
	checks = append(checks, Check{
		Name:   "secret-tool",
		OK:     err == nil,
		Detail: describeTool(binary, err),
	})

	bus, hasBus := env("DBUS_SESSION_BUS_ADDRESS")
	checks = append(checks, Check{
		Name:   "dbus-session-bus",
		OK:     hasBus && strings.TrimSpace(bus) != "",
		Detail: describeBus(bus, hasBus),
	})

	desktop, hasDesktop := env("XDG_CURRENT_DESKTOP")
	checks = append(checks, Check{
		Name:   "desktop-session",
		OK:     hasDesktop && strings.TrimSpace(desktop) != "",
		Detail: describeDesktop(desktop, hasDesktop),
	})

	toolOK := checks[0].OK
	busOK := checks[1].OK
	status := Status{Checks: checks, Backend: "none", DemoOnly: true}
	switch {
	case toolOK && busOK:
		status.Available = true
		status.Backend = "secret-service"
		status.DemoOnly = false
		status.Reason = "Secret Service client and session bus detected; a secure system keyring is available."
	default:
		status.Reason = "No secure system keyring detected. HomeTower refuses to store credentials in plaintext, so only demo mode is available."
	}
	return status
}

// Require returns ErrNoSecureStorage unless a secure keyring is available.
func Require(status Status) error {
	if status.Available {
		return nil
	}
	return ErrNoSecureStorage
}

func describeTool(path string, err error) string {
	if err != nil {
		return "secret-tool not found on PATH"
	}
	return "found at " + path
}

func describeBus(value string, ok bool) string {
	if !ok || strings.TrimSpace(value) == "" {
		return "DBUS_SESSION_BUS_ADDRESS is not set"
	}
	return "session bus address is set"
}

func describeDesktop(value string, ok bool) string {
	if !ok || strings.TrimSpace(value) == "" {
		return "no desktop session reported (headless); a session keyring may still be unavailable"
	}
	return "desktop session reported"
}
