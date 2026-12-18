package keyring

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"syscall"
	"testing"

	"github.com/lba0zi/hometower/internal/sshkey"
)

// fakeWinCred is the seam the tests use instead of advapi32. It records the
// target names the backend builds, so a wrong prefix or an unvalidated
// reference cannot pass unnoticed.
type fakeWinCred struct {
	secrets map[string][]byte
	writes  []string
	reads   []string
	deletes []string

	writeErr  error
	readErr   error
	deleteErr error
}

func newFakeWinCred() *fakeWinCred {
	return &fakeWinCred{secrets: map[string][]byte{}}
}

func (f *fakeWinCred) Write(target string, secret []byte) error {
	f.writes = append(f.writes, target)
	if f.writeErr != nil {
		return f.writeErr
	}
	f.secrets[target] = append([]byte(nil), secret...)
	return nil
}

func (f *fakeWinCred) Read(target string) ([]byte, error) {
	f.reads = append(f.reads, target)
	if f.readErr != nil {
		return nil, f.readErr
	}
	secret, ok := f.secrets[target]
	if !ok {
		return nil, syscall.Errno(winErrNotFound)
	}
	return append([]byte(nil), secret...), nil
}

func (f *fakeWinCred) Delete(target string) error {
	f.deletes = append(f.deletes, target)
	if f.deleteErr != nil {
		return f.deleteErr
	}
	if _, ok := f.secrets[target]; !ok {
		return syscall.Errno(winErrNotFound)
	}
	delete(f.secrets, target)
	return nil
}

func newTestWinCred(t *testing.T, api winCredAPI) *WinCred {
	t.Helper()
	store, err := NewWinCredWith(api)
	if err != nil {
		t.Fatalf("build the backend: %v", err)
	}
	return store
}

// realisticSecret is a real OpenSSH Ed25519 private key in PEM form, which is
// exactly what a device credential holds. It is generated at runtime, so this
// file never carries key material.
func realisticSecret(t *testing.T) []byte {
	t.Helper()
	pair, err := sshkey.Generate()
	if err != nil {
		t.Fatalf("generate a device key: %v", err)
	}
	encoded, err := sshkey.MarshalPrivate(pair)
	if err != nil {
		t.Fatalf("marshal the device key: %v", err)
	}
	if !bytes.Contains(encoded, []byte("OPENSSH")) {
		t.Fatal("the fixture must be an OpenSSH PEM block")
	}
	return encoded
}

func TestWinCredRoundTripsARealDeviceKey(t *testing.T) {
	api := newFakeWinCred()
	store := newTestWinCred(t, api)
	ctx := context.Background()
	secret := realisticSecret(t)
	ref := DeviceRef("dev-0123456789abcdef")

	if err := store.Put(ctx, ref, secret); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, err := store.Get(ctx, ref)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("the secret must come back byte for byte")
	}
	if _, err := sshkey.ParsePrivate(got); err != nil {
		t.Fatalf("the stored secret must still be a usable device key: %v", err)
	}

	// The target name is always prefixed, so every credential of HomeTower is
	// recognizable in the Credential Manager UI.
	if len(api.writes) != 1 || api.writes[0] != "hometower/"+ref {
		t.Fatalf("the target name must be prefixed, got %v", api.writes)
	}

	if err := store.Delete(ctx, ref); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := store.Get(ctx, ref); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("a deleted secret must be gone, got %v", err)
	}
}

func TestWinCredStatusReportsTheBackend(t *testing.T) {
	status := newTestWinCred(t, newFakeWinCred()).Status()
	if !status.Available || status.Backend != "wincred" || status.DemoOnly {
		t.Fatalf("unexpected status: %+v", status)
	}
}

func TestWinCredRefusesAnEmptySecret(t *testing.T) {
	api := newFakeWinCred()
	store := newTestWinCred(t, api)
	if err := store.Put(context.Background(), "hometower:device:dev-1", nil); err == nil {
		t.Fatal("an empty secret must be refused")
	}
	if len(api.writes) != 0 {
		t.Fatalf("a refused secret must never reach the credential manager: %v", api.writes)
	}
}

func TestWinCredRefusesASecretLargerThanTheBlobLimit(t *testing.T) {
	api := newFakeWinCred()
	store := newTestWinCred(t, api)
	ctx := context.Background()

	atLimit := bytes.Repeat([]byte("k"), WinCredMaxBlobSize)
	if err := store.Put(ctx, "hometower:device:dev-1", atLimit); err != nil {
		t.Fatalf("a secret of exactly %d bytes must be accepted: %v", WinCredMaxBlobSize, err)
	}

	tooLarge := bytes.Repeat([]byte("k"), WinCredMaxBlobSize+1)
	err := store.Put(ctx, "hometower:device:dev-2", tooLarge)
	if !errors.Is(err, ErrSecretTooLarge) {
		t.Fatalf("an oversized secret must be refused with ErrSecretTooLarge, got %v", err)
	}
	if len(api.writes) != 1 {
		t.Fatalf("only the accepted secret may reach the credential manager: %v", api.writes)
	}
}

func TestWinCredRefusesAnInvalidReference(t *testing.T) {
	api := newFakeWinCred()
	store := newTestWinCred(t, api)
	ctx := context.Background()
	secret := []byte("secret")

	invalid := []string{
		"",
		"with space",
		"quote'",
		"semi;colon",
		"back" + string(rune(92)) + "slash",
		"new" + string(rune(10)) + "line",
		strings.Repeat("a", 200),
	}
	for _, ref := range invalid {
		if err := store.Put(ctx, ref, secret); err == nil {
			t.Fatalf("the reference %q must be refused", ref)
		}
		if _, err := store.Get(ctx, ref); err == nil {
			t.Fatalf("the reference %q must be refused on read", ref)
		}
		if err := store.Delete(ctx, ref); err == nil {
			t.Fatalf("the reference %q must be refused on delete", ref)
		}
	}
	if len(api.writes) != 0 || len(api.reads) != 0 || len(api.deletes) != 0 {
		t.Fatal("a refused reference must never reach the credential manager")
	}
}

func TestWinCredReportsAMissingSecret(t *testing.T) {
	store := newTestWinCred(t, newFakeWinCred())
	_, err := store.Get(context.Background(), "hometower:device:dev-absent")
	if !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("a missing secret must be ErrSecretNotFound, got %v", err)
	}
}

func TestWinCredDeleteIsIdempotent(t *testing.T) {
	api := newFakeWinCred()
	store := newTestWinCred(t, api)
	ctx := context.Background()

	if err := store.Delete(ctx, "hometower:device:dev-absent"); err != nil {
		t.Fatalf("deleting an absent secret must succeed, got %v", err)
	}
	if err := store.Put(ctx, "hometower:device:dev-1", []byte("secret")); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := store.Delete(ctx, "hometower:device:dev-1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := store.Delete(ctx, "hometower:device:dev-1"); err != nil {
		t.Fatalf("a repeated delete must stay successful, got %v", err)
	}
}

func TestWinCredMapsTheWin32Errors(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want error
	}{
		{"not found", syscall.Errno(winErrNotFound), ErrSecretNotFound},
		{"access denied", syscall.Errno(winErrAccessDenied), ErrKeyringLocked},
		{"no logon session", syscall.Errno(winErrNoSuchLogonSession), ErrKeyringUnavailable},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			api := newFakeWinCred()
			api.writeErr = testCase.err
			api.readErr = testCase.err
			api.deleteErr = testCase.err
			store := newTestWinCred(t, api)
			ctx := context.Background()

			if err := store.Put(ctx, "hometower:device:dev-1", []byte("secret")); !errors.Is(err, testCase.want) {
				t.Fatalf("put must map to %v, got %v", testCase.want, err)
			}
			if _, err := store.Get(ctx, "hometower:device:dev-1"); !errors.Is(err, testCase.want) {
				t.Fatalf("get must map to %v, got %v", testCase.want, err)
			}
			// A delete that reports a missing credential is idempotent, so it
			// succeeds. Every other failure must never be swallowed.
			deleteErr := store.Delete(ctx, "hometower:device:dev-1")
			if testCase.want == ErrSecretNotFound {
				if deleteErr != nil {
					t.Fatalf("deleting an absent secret must succeed, got %v", deleteErr)
				}
				return
			}
			if !errors.Is(deleteErr, testCase.want) {
				t.Fatalf("delete must map to %v, got %v", testCase.want, deleteErr)
			}
		})
	}
}

func TestWinCredPassesAnUnknownErrorThrough(t *testing.T) {
	sentinel := errors.New("the credential manager did something unexpected")
	api := newFakeWinCred()
	api.writeErr = sentinel
	store := newTestWinCred(t, api)

	err := store.Put(context.Background(), "hometower:device:dev-1", []byte("secret"))
	if !errors.Is(err, sentinel) {
		t.Fatalf("an unknown error must stay visible, got %v", err)
	}
	if errors.Is(err, ErrSecretNotFound) || errors.Is(err, ErrKeyringLocked) || errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("an unknown error must never be classified as a known condition: %v", err)
	}
}

func TestWinCredWithoutAnAPIIsUnavailable(t *testing.T) {
	if _, err := NewWinCredWith(nil); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("a backend without an API must be unavailable, got %v", err)
	}
}
