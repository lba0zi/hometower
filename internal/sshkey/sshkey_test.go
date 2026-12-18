package sshkey

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestGenerateProducesDistinctDeviceKeys(t *testing.T) {
	first, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	second, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if first.Public.Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("expected an ed25519 key, got %s", first.Public.Type())
	}
	if bytes.Equal(first.Public.Marshal(), second.Public.Marshal()) {
		t.Fatal("two generated device keys must differ")
	}
}

func TestPrivateKeyRoundTrips(t *testing.T) {
	pair, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	encoded, err := MarshalPrivate(pair)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	signer, err := ParsePrivate(encoded)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), pair.Public.Marshal()) {
		t.Fatal("the parsed signer must carry the same public key")
	}
	if _, err := ParsePrivate([]byte("not a key")); err == nil {
		t.Fatal("invalid key material must be refused")
	}
}

func TestAuthorizedKeyLineIsRestrictedAndMarked(t *testing.T) {
	pair, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	line := AuthorizedKeyLine(pair.Public, Comment("dev-1"))
	for _, option := range []string{"restrict", "no-port-forwarding", "no-agent-forwarding", "no-X11-forwarding", "no-pty"} {
		if !strings.Contains(line, option) {
			t.Fatalf("the installed line must carry %q: %s", option, line)
		}
	}
	if !strings.HasSuffix(line, MarkerPrefix+"dev-1") {
		t.Fatalf("the installed line must end with the device marker: %s", line)
	}
	parsed, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("the line must be a valid authorized_keys entry: %v", err)
	}
	if comment != MarkerPrefix+"dev-1" {
		t.Fatalf("unexpected comment %q", comment)
	}
	if len(options) == 0 {
		t.Fatal("the line must carry options")
	}
	if !bytes.Equal(parsed.Marshal(), pair.Public.Marshal()) {
		t.Fatal("the parsed key must be the device key")
	}
}

func TestRemoveLineOnlyDropsTheDeviceKey(t *testing.T) {
	device, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	other, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	before := strings.Join([]string{
		"# a comment that must survive",
		"ssh-ed25519 " + strings.Fields(PublicKeyLine(other.Public))[1] + " someone-else",
		AuthorizedKeyLine(device.Public, Comment("dev-1")),
		"",
	}, "\n")

	after, removed, err := RemoveLine([]byte(before), device.Public)
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if removed != 1 {
		t.Fatalf("expected exactly one removed line, got %d", removed)
	}
	if HasLine(after, device.Public) {
		t.Fatal("the device key must be gone")
	}
	if !HasLine(after, other.Public) {
		t.Fatal("an unrelated key must survive untouched")
	}
	if !strings.Contains(string(after), "# a comment that must survive") {
		t.Fatalf("unrelated lines must survive: %q", after)
	}
}

func TestRemoveLineKeepsEverythingWhenTheKeyIsAbsent(t *testing.T) {
	device, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	other, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	before := AuthorizedKeyLine(other.Public, "someone-else") + "\n"
	after, removed, err := RemoveLine([]byte(before), device.Public)
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if removed != 0 || string(after) != before {
		t.Fatalf("nothing may change, removed=%d content=%q", removed, after)
	}
}

func TestMatchesIgnoresOptionsAndComment(t *testing.T) {
	pair, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	bare := PublicKeyLine(pair.Public)
	if !Matches([]byte(bare), pair.Public) {
		t.Fatal("the bare key must match")
	}
	if Matches([]byte("ssh-ed25519 AAAA not-a-key"), pair.Public) {
		t.Fatal("an unparsable line must not match")
	}
	if Matches([]byte(bare), nil) {
		t.Fatal("a nil key must never match")
	}
}

func TestInspectKeyRequiresExactRestrictedOptions(t *testing.T) {
	pair, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	restricted := AuthorizedKeyLine(pair.Public, Comment("dev-1"))
	bare := PublicKeyLine(pair.Public)
	wrong := "restrict " + bare + " wrong-options"
	extra := RestrictedOptions + ",from=\"192.0.2.1\" " + bare

	cases := []struct {
		name         string
		content      string
		total        int
		restricted   int
		unrestricted int
	}{
		{"exact", restricted + "\n", 1, 1, 0},
		{"bare", bare + "\n", 1, 0, 1},
		{"wrong", wrong + "\n", 1, 0, 1},
		{"extra option", extra + "\n", 1, 0, 1},
		{"mixed", restricted + "\n" + bare + "\n", 2, 1, 1},
	}
	for _, testCase := range cases {
		state := InspectKey([]byte(testCase.content), pair.Public)
		if state.Total != testCase.total || state.Restricted != testCase.restricted || state.Unrestricted != testCase.unrestricted {
			t.Fatalf("%s: unexpected state %+v", testCase.name, state)
		}
	}
	if !MatchesRestricted([]byte(restricted), pair.Public) {
		t.Fatal("the exact restricted line must be accepted")
	}
	if MatchesRestricted([]byte(bare), pair.Public) || MatchesRestricted([]byte(wrong), pair.Public) {
		t.Fatal("bare or differently restricted copies must not count as restricted")
	}
}
