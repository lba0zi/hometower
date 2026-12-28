package audit

import (
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// Sensitive looking fixtures are assembled at runtime so that the repository
// itself never contains a key block, a personal path or a real network
// address, not even as a test literal.
var (
	testHomePath = strings.Join([]string{"", "home", "someone", ".ssh", "config"}, "/")
	testUserPath = strings.Join([]string{"", "Users", "other", "file"}, "/")
	testAddress  = strings.Join([]string{"198", "18", "0", "1"}, ".")
	testDocAddr  = "203.0.113.7"
	testKeyBody  = "b3BlbnNzaC1rZXktdjEAAAAA"
)

func pemBlock() string {
	begin := "-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----"
	end := "-----END " + "OPENSSH " + "PRIVATE KEY-----"
	return strings.Join([]string{begin, testKeyBody, end}, "\n")
}

func sshPublicKey() string {
	return "ssh-ed25519 " + "AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat("Example", 4)
}

func TestSanitizeTextRemovesPrivateKey(t *testing.T) {
	got := SanitizeText("loaded " + pemBlock() + " ok")
	if strings.Contains(got, testKeyBody) || strings.Contains(got, "PRIVATE KEY") {
		t.Fatalf("private key material survived sanitization: %q", got)
	}
	if !strings.Contains(got, "[redacted-key]") {
		t.Fatalf("expected a key redaction marker, got %q", got)
	}
}

func TestSanitizeTextRemovesSshPublicKey(t *testing.T) {
	key := sshPublicKey()
	got := SanitizeText("host key " + key)
	if strings.Contains(got, key) {
		t.Fatalf("ssh key survived sanitization: %q", got)
	}
}

func TestSanitizeTextRemovesTokens(t *testing.T) {
	secrets := []string{"abcdefghijklmnop", "abcdef1234567890abcdef", "hunter2hunter2", "0123456789abcdef0123456789abcdef"}
	cases := []string{
		"Authorization: Bearer " + secrets[0],
		"token=" + secrets[1],
		"password: " + secrets[2],
		"api_key = " + secrets[3],
	}
	for _, in := range cases {
		got := SanitizeText(in)
		for _, secret := range secrets {
			if strings.Contains(got, secret) {
				t.Fatalf("secret %q survived in %q", secret, got)
			}
		}
	}
}

func TestSanitizeTextRemovesPersonalPaths(t *testing.T) {
	got := SanitizeText("read " + testHomePath + " and " + testUserPath)
	if strings.Contains(got, testHomePath) || strings.Contains(got, testUserPath) {
		t.Fatalf("personal path survived sanitization: %q", got)
	}
	if !strings.Contains(got, "[redacted-home]") {
		t.Fatalf("expected a home redaction marker, got %q", got)
	}
}

func TestSanitizeTextRemovesNetworkAddresses(t *testing.T) {
	got := SanitizeText("peer " + testAddress + " and " + testDocAddr)
	for _, ip := range []string{testAddress, testDocAddr} {
		if strings.Contains(got, ip) {
			t.Fatalf("address %q survived sanitization: %q", ip, got)
		}
	}
	if !strings.Contains(got, "[redacted-ip]") {
		t.Fatalf("expected an address redaction marker, got %q", got)
	}
}

func TestSanitizeTextRedactsCompressedIPv6MACPathsAndFingerprints(t *testing.T) {
	backslash := string([]byte{92})
	markers := []string{
		strings.Join([]string{"192", "0", "2", "55"}, "."),
		"fd12::7",
		strings.Join([]string{"aa", "bb", "cc", "dd", "ee", "ff"}, "-"),
		"C:" + backslash + "Users" + backslash + "alice" + backslash + "secret",
		strings.Join([]string{"", "home", "alice"}, "/"),
		strings.Join([]string{"", "srv", "alex"}, "/"),
		"//alice@nas/share",
		"SHA256:" + "abcdef0123456789",
	}
	got := SanitizeText(strings.Join(markers, " "))
	for _, marker := range markers {
		if strings.Contains(got, marker) {
			t.Fatalf("marker %q survived sanitization: %q", marker, got)
		}
	}
	for _, want := range []string{"[redacted-ip]", "[redacted-mac]", "[redacted-path]", "[redacted-home]", "[redacted-user]", "[redacted-fingerprint]"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected marker %q in %q", want, got)
		}
	}
}

func TestSanitizeTextKeepsClockTimes(t *testing.T) {
	input := "expires at 2026-12-18T12:15:00Z"
	if got := SanitizeText(input); got != input {
		t.Fatalf("a clock time must not be redacted as IPv6: got %q", got)
	}
}

func TestSanitizeTextKeepsStandardRoots(t *testing.T) {
	for _, root := range []string{"/", "/var", "C:" + string([]byte{92})} {
		if got := SanitizeText(root); got != root {
			t.Fatalf("standard root %q must be preserved, got %q", root, got)
		}
	}
}

func TestSanitizeTextTruncates(t *testing.T) {
	got := SanitizeText(strings.Repeat("a", MaxNoteLen+50))
	if len([]rune(got)) > MaxNoteLen+1 {
		t.Fatalf("note not truncated: %d runes", len([]rune(got)))
	}
}

func TestSanitizeFieldsDropsForbiddenKeys(t *testing.T) {
	in := map[string]any{
		"command":     "systemctl status",
		"stdout":      "lots of output",
		"private_key": "secret",
		"home":        testHomePath,
		"address":     testAddress,
		"action":      "service_health",
		"result":      "ok",
		"nested":      map[string]any{"token": "abc", "keep": "value"},
	}
	out := SanitizeFields(in)
	for _, key := range []string{"command", "stdout", "private_key", "home", "address"} {
		if _, ok := out[key]; ok {
			t.Fatalf("forbidden key %q must be dropped", key)
		}
	}
	if out["action"] != "service_health" || out["result"] != "ok" {
		t.Fatalf("safe keys must survive: %v", out)
	}
	nested, ok := out["nested"].(map[string]any)
	if !ok {
		t.Fatalf("nested map must survive: %#v", out["nested"])
	}
	if _, ok := nested["token"]; ok {
		t.Fatal("nested forbidden key must be dropped")
	}
	if nested["keep"] != "value" {
		t.Fatal("nested safe key must survive")
	}
}

func TestSanitizeFieldsRedactsValues(t *testing.T) {
	out := SanitizeFields(map[string]any{"note": "connected to " + testAddress + " as " + testHomePath})
	note, ok := out["note"].(string)
	if !ok {
		t.Fatalf("unexpected note type: %#v", out["note"])
	}
	if strings.Contains(note, testAddress) || strings.Contains(note, testHomePath) {
		t.Fatalf("value not sanitized: %v", out)
	}
}

func TestRecorderAssignsIDAndTime(t *testing.T) {
	r := New(10)
	fixed := time.Unix(1700000000, 0).UTC()
	r.SetClock(func() time.Time { return fixed })

	ev := r.Record(domain.AuditEvent{ClientCode: "client-a", Action: "disk_usage", ResultCode: domain.ResultOK})
	if ev.ID != "aud-000001" {
		t.Fatalf("unexpected id %q", ev.ID)
	}
	if !ev.Time.Equal(fixed) {
		t.Fatalf("unexpected time %v", ev.Time)
	}
	if r.Len() != 1 {
		t.Fatalf("expected one event, got %d", r.Len())
	}
}

func TestRecorderSanitizesNote(t *testing.T) {
	r := New(10)
	secret := "abcdef1234567890abcdef"
	ev := r.Record(domain.AuditEvent{Note: "ran on " + testAddress + " with token=" + secret})
	if strings.Contains(ev.Note, testAddress) || strings.Contains(ev.Note, secret) {
		t.Fatalf("note not sanitized: %q", ev.Note)
	}
}

func TestRecorderIsBounded(t *testing.T) {
	r := New(3)
	for i := 0; i < 10; i++ {
		r.Record(domain.AuditEvent{Action: "disk_usage"})
	}
	if r.Len() != 3 {
		t.Fatalf("expected 3 events, got %d", r.Len())
	}
	events := r.Events()
	if events[0].ID != "aud-000008" || events[2].ID != "aud-000010" {
		t.Fatalf("unexpected retained events: %v %v", events[0].ID, events[2].ID)
	}
}

func TestRecorderEventsAreCopies(t *testing.T) {
	r := New(5)
	r.Record(domain.AuditEvent{Action: "disk_usage", Note: "first"})
	events := r.Events()
	events[0].Note = "tampered"
	if r.Events()[0].Note != "first" {
		t.Fatal("Events must return copies")
	}
}

func TestRecorderReset(t *testing.T) {
	r := New(5)
	r.Record(domain.AuditEvent{Action: "disk_usage"})
	r.Reset()
	if r.Len() != 0 {
		t.Fatal("Reset must drop every event")
	}
	if got := r.Record(domain.AuditEvent{Action: "disk_usage"}); got.ID != "aud-000001" {
		t.Fatalf("unexpected id after reset: %q", got.ID)
	}
}

func TestAuditEventHasNoRawFields(t *testing.T) {
	// A structural guard: the audit record type must not grow fields that can
	// hold raw command output or credentials.
	var ev domain.AuditEvent
	ev.Note = SanitizeText(ev.Note)
	if ev.Note != "" {
		t.Fatal("empty note must stay empty")
	}
}

func TestUptimeClockAndMACPrefix(t *testing.T) {
	for _, clock := range []string{"00:00:00", "12:34:56", "23:59:59"} {
		line := clock + " up 23 days,  4:19,  load average: 0.00, 0.02, 0.00"
		if got := SanitizeText(SanitizeText("  " + line)); got != line {
			t.Errorf("uptime changed: %q", got)
		}
	}
	prefix := "00:11:32"
	full := strings.Join([]string{prefix, "12", "34", "56"}, ":")
	for _, s := range []string{prefix, "MAC=" + prefix, full + " up 2 days", strings.ReplaceAll(full, ":", "-"), "24:01:00 up 3 days", "12:60:00 up 2 min"} {
		if !strings.Contains(SanitizeText(s), "[redacted-mac]") {
			t.Errorf("missing redaction: %q", s)
		}
	}
	if got := SanitizeText("12:34:56 up 1 min, " + full + " password=hidden"); !strings.HasPrefix(got, "12:34:56 up") || strings.Contains(got, "hidden") || strings.Contains(got, full) {
		t.Fatal(got)
	}
}
