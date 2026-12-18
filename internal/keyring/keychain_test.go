package keyring

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/lba0zi/hometower/internal/sshkey"
)

// fakeSecurity is a minimal stand-in for /usr/bin/security.
//
// It records every argv and every standard input it was given, so a test can
// prove that the secret never travelled on the command line, and it answers
// the three commands the Keychain backend uses.
type fakeSecurity struct {
	mu       sync.Mutex
	items    map[string]string
	calls    []fakeCall
	failWith func(args []string) ([]byte, []byte, error)
	storeOnI bool
	refArgRe *regexp.Regexp
	valueRe  *regexp.Regexp
	labelRe  *regexp.Regexp
}

type fakeCall struct {
	name  string
	args  []string
	stdin []byte
}

func newFakeSecurity() *fakeSecurity {
	return &fakeSecurity{
		items:    map[string]string{},
		refArgRe: regexp.MustCompile(`-a (\S+)`),
		valueRe:  regexp.MustCompile(`-w (\S+)`),
		labelRe:  regexp.MustCompile(`-l "([^"]*)"`),
	}
}

func (f *fakeSecurity) run(_ context.Context, name string, stdin []byte, args ...string) ([]byte, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{name: name, args: append([]string(nil), args...), stdin: append([]byte(nil), stdin...)})
	fail := f.failWith
	f.mu.Unlock()

	if fail != nil {
		return fail(args)
	}
	switch {
	case len(args) > 0 && args[0] == "-i":
		line := string(stdin)
		ref := f.refArgRe.FindStringSubmatch(line)
		value := f.valueRe.FindStringSubmatch(line)
		if ref == nil || value == nil {
			return nil, []byte("security: malformed interactive command"), errors.New("exit status 1")
		}
		f.mu.Lock()
		f.items[ref[1]] = value[1]
		f.mu.Unlock()
		return nil, nil, nil
	case len(args) > 0 && args[0] == "find-generic-password":
		ref := argValue(args, "-a")
		f.mu.Lock()
		stored, ok := f.items[ref]
		f.mu.Unlock()
		if !ok {
			return nil, []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain."), errors.New("exit status 44")
		}
		return []byte(stored + "\n"), nil, nil
	case len(args) > 0 && args[0] == "delete-generic-password":
		ref := argValue(args, "-a")
		f.mu.Lock()
		_, ok := f.items[ref]
		delete(f.items, ref)
		f.mu.Unlock()
		if !ok {
			return nil, []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain."), errors.New("exit status 44")
		}
		return nil, nil, nil
	default:
		return nil, []byte("security: unsupported command"), errors.New("exit status 1")
	}
}

func argValue(args []string, flag string) string {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == flag {
			return args[index+1]
		}
	}
	return ""
}

func (f *fakeSecurity) lastCall() fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return fakeCall{}
	}
	return f.calls[len(f.calls)-1]
}

func (f *fakeSecurity) allArgs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	all := make([]string, 0, 16)
	for _, call := range f.calls {
		all = append(all, call.args...)
	}
	return all
}

func keychainBackend(t *testing.T, fake *fakeSecurity) *Keychain {
	t.Helper()
	status := Status{Available: true, Backend: "keychain", Checks: []Check{
		{Name: KeychainCheckName, OK: true, Detail: "found at " + KeychainBinary},
	}}
	backend, err := NewKeychainWith(context.Background(), status, fake.run)
	if err != nil {
		t.Fatalf("new keychain: %v", err)
	}
	return backend
}

// pemSecret returns a real multi line OpenSSH PEM private key, generated at
// runtime so no key material is ever stored in the repository.
func pemSecret(t *testing.T) []byte {
	t.Helper()
	pair, err := sshkey.Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	encoded, err := sshkey.MarshalPrivate(pair)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if !strings.Contains(string(encoded), "\n") {
		t.Fatal("the fixture must be a multi line PEM block")
	}
	return encoded
}

func TestKeychainRoundTripsAMultiLinePrivateKey(t *testing.T) {
	ctx := context.Background()
	fake := newFakeSecurity()
	backend := keychainBackend(t, fake)
	secret := pemSecret(t)
	ref := DeviceRef("dev-1")

	if err := backend.Put(ctx, ref, secret); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, err := backend.Get(ctx, ref)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if string(got) != string(secret) {
		t.Fatal("the multi line PEM key must survive the round trip byte for byte")
	}
	if err := backend.Delete(ctx, ref); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := backend.Get(ctx, ref); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound after the delete, got %v", err)
	}
	if err := backend.Delete(ctx, ref); err != nil {
		t.Fatalf("deleting a missing ref must be idempotent: %v", err)
	}
}

func TestKeychainNeverPutsTheSecretOnTheCommandLine(t *testing.T) {
	ctx := context.Background()
	fake := newFakeSecurity()
	backend := keychainBackend(t, fake)
	secret := pemSecret(t)
	ref := DeviceRef("dev-1")

	if err := backend.Put(ctx, ref, secret); err != nil {
		t.Fatalf("put: %v", err)
	}
	call := fake.lastCall()
	if call.name != KeychainBinary {
		t.Fatalf("unexpected binary %q", call.name)
	}
	if len(call.args) != 1 || call.args[0] != "-i" {
		t.Fatalf("Put must drive security in interactive mode, got argv %v", call.args)
	}
	if len(call.stdin) == 0 {
		t.Fatal("the interactive command must travel on standard input")
	}
	for _, arg := range fake.allArgs() {
		if strings.Contains(arg, string(secret)) || strings.Contains(arg, "PRIVATE") {
			t.Fatalf("the secret must never appear in argv, found %q", arg)
		}
	}
	// The encoded value is what reaches security -i, and it stays on one
	// line so the interactive parser cannot be broken by the PEM newlines.
	stdin := string(call.stdin)
	if strings.Count(stdin, "\n") != 1 || !strings.HasSuffix(stdin, "\n") {
		t.Fatalf("the interactive command must be exactly one line, got %q", stdin)
	}
	if strings.Contains(stdin, "PRIVATE") {
		t.Fatal("the raw PEM block must never be handed to the parser")
	}
	if !strings.Contains(stdin, "-a "+ref) || !strings.Contains(stdin, "-s "+ServiceName) {
		t.Fatalf("the interactive command must carry the ref and the service, got %q", stdin)
	}

	if _, err := backend.Get(ctx, ref); err != nil {
		t.Fatalf("get: %v", err)
	}
	get := fake.lastCall()
	for _, arg := range get.args {
		if strings.Contains(arg, string(secret)) {
			t.Fatal("Get must not carry the secret in argv either")
		}
	}
	if len(get.stdin) != 0 {
		t.Fatal("Get must not write anything to standard input")
	}
}

func TestKeychainRefusesAnUnsafeReference(t *testing.T) {
	ctx := context.Background()
	backend := keychainBackend(t, newFakeSecurity())
	for _, ref := range []string{"", "a b", "ref\nquit", "ref\";id", "../etc"} {
		if err := backend.Put(ctx, ref, []byte("secret")); err == nil {
			t.Fatalf("%q must never become part of an interactive command", ref)
		}
	}
}

func TestKeychainClassifiesALockedKeychain(t *testing.T) {
	ctx := context.Background()
	fake := newFakeSecurity()
	fake.failWith = func([]string) ([]byte, []byte, error) {
		return nil, []byte("security: SecKeychainItemCreateFromContent: User interaction is not allowed."), errors.New("exit status 51")
	}
	backend := keychainBackend(t, fake)
	if err := backend.Put(ctx, DeviceRef("dev-1"), []byte("secret")); !errors.Is(err, ErrKeyringLocked) {
		t.Fatalf("expected ErrKeyringLocked, got %v", err)
	}
	if _, err := backend.Get(ctx, DeviceRef("dev-1")); !errors.Is(err, ErrKeyringLocked) {
		t.Fatalf("expected ErrKeyringLocked, got %v", err)
	}
}

func TestKeychainClassifiesAMissingItem(t *testing.T) {
	ctx := context.Background()
	fake := newFakeSecurity()
	fake.failWith = func([]string) ([]byte, []byte, error) {
		return nil, []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain."), errors.New("exit status 44")
	}
	backend := keychainBackend(t, fake)
	if _, err := backend.Get(ctx, DeviceRef("dev-1")); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}
	if err := backend.Delete(ctx, DeviceRef("dev-1")); err != nil {
		t.Fatalf("a missing item must be an idempotent delete, got %v", err)
	}
}

// security answers a missing item with exit code 44 and sometimes with no
// diagnostic at all, so the exit code alone has to be enough.
func TestKeychainClassifiesAnExitCodeOnlyNotFound(t *testing.T) {
	ctx := context.Background()
	fake := newFakeSecurity()
	fake.failWith = func([]string) ([]byte, []byte, error) {
		return nil, nil, exec.Command("sh", "-c", "exit 44").Run()
	}
	backend := keychainBackend(t, fake)
	if _, err := backend.Get(ctx, DeviceRef("dev-1")); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound for exit code 44, got %v", err)
	}
}

func TestKeychainClassifiesAMissingClient(t *testing.T) {
	ctx := context.Background()
	fake := newFakeSecurity()
	fake.failWith = func([]string) ([]byte, []byte, error) {
		return nil, nil, exec.ErrNotFound
	}
	backend := keychainBackend(t, fake)
	if err := backend.Put(ctx, DeviceRef("dev-1"), []byte("secret")); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable, got %v", err)
	}
	if _, err := backend.Get(ctx, DeviceRef("dev-1")); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable, got %v", err)
	}
}

func TestKeychainRefusesWithoutAKeychainClient(t *testing.T) {
	_, err := NewKeychainWith(context.Background(), Status{Backend: "none", DemoOnly: true}, nil)
	if !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable, got %v", err)
	}
}

func TestProbeKeychainReportsTheClient(t *testing.T) {
	available := ProbeKeychainWith(context.Background(), func(string) (string, error) {
		return KeychainBinary, nil
	})
	if !available.Available || available.DemoOnly || available.Backend != "keychain" {
		t.Fatalf("expected an available keychain, got %+v", available)
	}
	missing := ProbeKeychainWith(context.Background(), func(string) (string, error) {
		return "", errors.New("not found")
	})
	if missing.Available || !missing.DemoOnly || missing.Backend != "none" {
		t.Fatalf("expected demo only, got %+v", missing)
	}
	if !strings.Contains(missing.Reason, "plaintext") {
		t.Fatalf("the reason must mention the no-plaintext policy: %q", missing.Reason)
	}
}

func TestKeychainReadsBackAnUnprefixedValue(t *testing.T) {
	ctx := context.Background()
	fake := newFakeSecurity()
	backend := keychainBackend(t, fake)
	ref := DeviceRef("dev-1")
	fake.items[ref] = "legacy-value"
	got, err := backend.Get(ctx, ref)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if string(got) != "legacy-value" {
		t.Fatalf("an unprefixed value must be returned as it is, got %q", got)
	}
}

func TestKeychainRefusesAnEmptySecret(t *testing.T) {
	backend := keychainBackend(t, newFakeSecurity())
	if err := backend.Put(context.Background(), DeviceRef("dev-1"), nil); err == nil {
		t.Fatal("an empty secret must be refused")
	}
}

// security -i is an interactive REPL: it reads commands from standard input
// and can exit 0 at EOF even when the subcommand it was given failed and
// printed a diagnostic. A clean exit code alone must therefore never be read
// as "the credential is stored".
func TestKeychainPutRefusesACleanExitWithADiagnostic(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		stdout []byte
		stderr []byte
		want   error
	}{
		"locked keychain on standard error": {
			stderr: []byte("security: SecKeychainItemCreateFromContent: User interaction is not allowed."),
			want:   ErrKeyringLocked,
		},
		"locked keychain on standard output": {
			stdout: []byte("security: SecKeychainItemCreateFromContent: User interaction is not allowed."),
			want:   ErrKeyringLocked,
		},
		"unusable client": {
			stderr: []byte("security: SecKeychainItemCreateFromContent: not supported on this platform"),
			want:   ErrKeyringUnavailable,
		},
		"plain error line on standard error": {
			stderr: []byte("security: the item could not be created\n"),
			want:   ErrKeychainCommandFailed,
		},
		"diagnostic after the interactive prompt": {
			stdout: []byte("security> security: the item could not be created\n"),
			want:   ErrKeychainCommandFailed,
		},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			fake := newFakeSecurity()
			fake.failWith = func([]string) ([]byte, []byte, error) {
				return testCase.stdout, testCase.stderr, nil
			}
			backend := keychainBackend(t, fake)
			err := backend.Put(ctx, DeviceRef("dev-1"), []byte("secret"))
			if err == nil {
				t.Fatal("a clean exit with a diagnostic must never be read as a stored credential")
			}
			if !errors.Is(err, testCase.want) {
				t.Fatalf("expected %v, got %v", testCase.want, err)
			}
		})
	}
}

// A clean exit without any diagnostic is the only answer that counts as a
// stored credential, and the interactive prompt alone is not a diagnostic.
func TestKeychainPutAcceptsACleanExitWithoutADiagnostic(t *testing.T) {
	fake := newFakeSecurity()
	fake.failWith = func([]string) ([]byte, []byte, error) {
		return []byte("security> "), nil, nil
	}
	backend := keychainBackend(t, fake)
	if err := backend.Put(context.Background(), DeviceRef("dev-1"), []byte("secret")); err != nil {
		t.Fatalf("a clean exit without any diagnostic must succeed, got %v", err)
	}
}
