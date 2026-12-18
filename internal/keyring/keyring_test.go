package keyring

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func envFrom(values map[string]string) LookupEnv {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func TestProbeAvailable(t *testing.T) {
	status := ProbeWith(context.Background(),
		func(string) (string, error) { return "/usr/bin/secret-tool", nil },
		envFrom(map[string]string{
			"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
			"XDG_CURRENT_DESKTOP":      "GNOME",
		}))
	if !status.Available || status.DemoOnly {
		t.Fatalf("expected an available keyring, got %+v", status)
	}
	if status.Backend != "secret-service" {
		t.Fatalf("unexpected backend %q", status.Backend)
	}
	if err := Require(status); err != nil {
		t.Fatalf("Require must succeed: %v", err)
	}
}

func TestProbeMissingTool(t *testing.T) {
	status := ProbeWith(context.Background(),
		func(string) (string, error) { return "", errors.New("not found") },
		envFrom(map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"}))
	if status.Available || !status.DemoOnly {
		t.Fatalf("expected demo-only status, got %+v", status)
	}
	if status.Backend != "none" {
		t.Fatalf("unexpected backend %q", status.Backend)
	}
	if !strings.Contains(status.Reason, "plaintext") {
		t.Fatalf("reason must mention the no-plaintext policy: %q", status.Reason)
	}
	if err := Require(status); !errors.Is(err, ErrNoSecureStorage) {
		t.Fatalf("Require must return ErrNoSecureStorage, got %v", err)
	}
}

func TestProbeMissingBus(t *testing.T) {
	status := ProbeWith(context.Background(),
		func(string) (string, error) { return "/usr/bin/secret-tool", nil },
		envFrom(map[string]string{}))
	if status.Available {
		t.Fatalf("without a session bus the keyring must not be reported available: %+v", status)
	}
	if len(status.Checks) != 3 {
		t.Fatalf("expected three checks, got %d", len(status.Checks))
	}
	if status.Checks[1].OK {
		t.Fatal("dbus check must fail when the variable is unset")
	}
}

func TestProbeDoesNotLeakEnvironmentValues(t *testing.T) {
	status := ProbeWith(context.Background(),
		func(string) (string, error) { return "/usr/bin/secret-tool", nil },
		envFrom(map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1234/bus"}))
	for _, check := range status.Checks {
		if strings.Contains(check.Detail, "/run/user/1234/bus") {
			t.Fatalf("probe detail leaked an environment value: %q", check.Detail)
		}
	}
}

func TestProbeWithRealEnvironmentDoesNotPanic(t *testing.T) {
	status := Probe(context.Background())
	if len(status.Checks) != 3 {
		t.Fatalf("expected three checks, got %d", len(status.Checks))
	}
	if status.Backend != "secret-service" && status.Backend != "none" {
		t.Fatalf("unexpected backend %q", status.Backend)
	}
}
