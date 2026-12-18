package policy

import (
	"strings"
	"testing"
)

func TestTokenIsHighEntropyAndOnlyItsHashIsCompared(t *testing.T) {
	first, err := NewToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	second, err := NewToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if first == second {
		t.Fatal("two tokens must never be equal")
	}
	if len(first) < 40 {
		t.Fatalf("a token must carry at least 256 bits, got %d characters", len(first))
	}
	hash := HashToken(first)
	if len(hash) != 64 {
		t.Fatalf("the hash must be a SHA-256 hex digest, got %q", hash)
	}
	if strings.Contains(hash, first) {
		t.Fatal("the hash must never contain the token")
	}
	if !TokenMatches(first, hash) {
		t.Fatal("the token must match its own hash")
	}
	if TokenMatches(second, hash) {
		t.Fatal("another token must not match the hash")
	}
}

func TestValidatorsRefuseEverythingOutsideTheWhitelist(t *testing.T) {
	for _, mount := range []string{"/", "/var", "/var/lib/hometower", "/srv/data-1"} {
		if err := ValidMount(mount); err != nil {
			t.Fatalf("%q must be a valid mount point: %v", mount, err)
		}
	}
	for _, mount := range []string{"", "var", "/var/../etc", "/var;rm -rf /", "/var log", strings.Repeat("a", 65)} {
		if err := ValidMount(mount); err == nil {
			t.Fatalf("%q must be refused as a mount point", mount)
		}
	}
	for _, service := range []string{"demo-agent", "backup.timer", "a", "unit@instance"} {
		if err := ValidService(service); err != nil {
			t.Fatalf("%q must be a valid service identifier: %v", service, err)
		}
	}
	for _, service := range []string{"", "-leading", "demo agent", "demo;id", "../etc", "a/b", strings.Repeat("a", 65)} {
		if err := ValidService(service); err == nil {
			t.Fatalf("%q must be refused as a service identifier", service)
		}
	}
	if err := ValidDisplayName("workshop agent"); err != nil {
		t.Fatalf("a plain display name must be accepted: %v", err)
	}
	for _, name := range []string{"", "   ", "with\nnewline", strings.Repeat("a", 65)} {
		if err := ValidDisplayName(name); err == nil {
			t.Fatalf("%q must be refused as a display name", name)
		}
	}
	if err := ValidateMounts(make([]string, MaxMounts+1)); err == nil {
		t.Fatal("an oversized mount whitelist must be refused")
	}
	if err := ValidateServices(make([]string, MaxServices+1)); err == nil {
		t.Fatal("an oversized service whitelist must be refused")
	}
}

func TestVersionRoundTrip(t *testing.T) {
	if Version(7) != "m2-local-7" {
		t.Fatalf("unexpected version rendering: %s", Version(7))
	}
	counter, ok := Counter("m2-local-7")
	if !ok || counter != 7 {
		t.Fatalf("the version must parse back, got %d %v", counter, ok)
	}
	if _, ok := Counter("m0-demo-1"); ok {
		t.Fatal("a foreign policy version must not parse")
	}
}
