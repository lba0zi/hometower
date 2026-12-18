package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func envFrom(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func homeOf(value string) func() (string, error) {
	return func() (string, error) { return value, nil }
}

func failingHome() func() (string, error) {
	return func() (string, error) { return "", errors.New("no home") }
}

func TestResolveDataDirHonoursTheExplicitFlagOnEveryPlatform(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows", "plan9"} {
		dir, err := resolveDataDirFor(goos, "  ./explicit  ", envFrom(map[string]string{"XDG_DATA_HOME": "/xdg"}), homeOf("/h"), homeOf("/c"))
		if err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		if !filepath.IsAbs(dir) {
			t.Fatalf("%s: the explicit flag must resolve to an absolute path, got %q", goos, dir)
		}
		if filepath.Base(dir) != "explicit" {
			t.Fatalf("%s: the explicit flag must win, got %q", goos, dir)
		}
	}
}

func TestResolveDataDirOnDarwin(t *testing.T) {
	// XDG_DATA_HOME is honoured only when it is explicitly set.
	withXDG, err := resolveDataDirFor("darwin", "", envFrom(map[string]string{"XDG_DATA_HOME": "/xdg"}), homeOf("/h"), homeOf("/c"))
	if err != nil {
		t.Fatalf("darwin xdg: %v", err)
	}
	if withXDG != filepath.Join("/xdg", "hometower") {
		t.Fatalf("darwin must honour an explicit XDG_DATA_HOME, got %q", withXDG)
	}

	withoutXDG, err := resolveDataDirFor("darwin", "", envFrom(nil), homeOf("/h"), homeOf("/c"))
	if err != nil {
		t.Fatalf("darwin default: %v", err)
	}
	want := filepath.Join("/h", "Library", "Application Support", "hometower")
	if withoutXDG != want {
		t.Fatalf("darwin must default to %q, got %q", want, withoutXDG)
	}

	// An empty variable is not "explicitly set".
	blank, err := resolveDataDirFor("darwin", "", envFrom(map[string]string{"XDG_DATA_HOME": "   "}), homeOf("/h"), homeOf("/c"))
	if err != nil {
		t.Fatalf("darwin blank: %v", err)
	}
	if blank != want {
		t.Fatalf("a blank XDG_DATA_HOME must fall back to the default, got %q", blank)
	}

	if _, err := resolveDataDirFor("darwin", "", envFrom(nil), failingHome(), homeOf("/c")); err == nil {
		t.Fatal("darwin without a home directory must fail with an explanation")
	}
}

func TestResolveDataDirOnWindows(t *testing.T) {
	withLocal, err := resolveDataDirFor("windows", "", envFrom(map[string]string{"LOCALAPPDATA": "/local"}), homeOf("/h"), homeOf("/c"))
	if err != nil {
		t.Fatalf("windows localappdata: %v", err)
	}
	if withLocal != filepath.Join("/local", "hometower") {
		t.Fatalf("windows must honour LOCALAPPDATA, got %q", withLocal)
	}

	withConfig, err := resolveDataDirFor("windows", "", envFrom(nil), homeOf("/h"), homeOf("/c"))
	if err != nil {
		t.Fatalf("windows config dir: %v", err)
	}
	if withConfig != filepath.Join("/c", "hometower") {
		t.Fatalf("windows must fall back to the user configuration directory, got %q", withConfig)
	}

	withHome, err := resolveDataDirFor("windows", "", envFrom(nil), homeOf("/h"), failingHome())
	if err != nil {
		t.Fatalf("windows home: %v", err)
	}
	if withHome != filepath.Join("/h", "AppData", "Local", "hometower") {
		t.Fatalf("windows must fall back to the local application data directory, got %q", withHome)
	}

	if _, err := resolveDataDirFor("windows", "", envFrom(nil), failingHome(), failingHome()); err == nil {
		t.Fatal("windows without any directory must fail with an explanation")
	}
}

func TestResolveDataDirOnLinuxAndEverythingElse(t *testing.T) {
	for _, goos := range []string{"linux", "freebsd", "plan9"} {
		withXDG, err := resolveDataDirFor(goos, "", envFrom(map[string]string{"XDG_DATA_HOME": "/xdg"}), homeOf("/h"), homeOf("/c"))
		if err != nil {
			t.Fatalf("%s xdg: %v", goos, err)
		}
		if withXDG != filepath.Join("/xdg", "hometower") {
			t.Fatalf("%s must honour XDG_DATA_HOME, got %q", goos, withXDG)
		}

		withoutXDG, err := resolveDataDirFor(goos, "", envFrom(nil), homeOf("/h"), homeOf("/c"))
		if err != nil {
			t.Fatalf("%s default: %v", goos, err)
		}
		want := filepath.Join("/h", ".local", "share", "hometower")
		if withoutXDG != want {
			t.Fatalf("%s must default to %q, got %q", goos, want, withoutXDG)
		}
	}
}
