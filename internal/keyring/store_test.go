package keyring

import (
	"context"
	"errors"
	"testing"
)

func TestMemoryStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	store := NewMemory()
	if err := store.Put(ctx, DeviceRef("dev-1"), []byte("secret")); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, err := store.Get(ctx, DeviceRef("dev-1"))
	if err != nil || string(got) != "secret" {
		t.Fatalf("get: %q %v", got, err)
	}
	if err := store.Delete(ctx, DeviceRef("dev-1")); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := store.Get(ctx, DeviceRef("dev-1")); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}
	if err := store.Delete(ctx, DeviceRef("dev-1")); err != nil {
		t.Fatalf("deleting a missing ref must be idempotent: %v", err)
	}
	if refs := store.Refs(); len(refs) != 0 {
		t.Fatalf("the store must be empty, got %v", refs)
	}
}

func TestMemoryStoreRefusesWhenLockedOrUnavailable(t *testing.T) {
	ctx := context.Background()

	locked := NewMemory()
	locked.SetLocked(true)
	if err := locked.Put(ctx, "ref", []byte("x")); !errors.Is(err, ErrKeyringLocked) {
		t.Fatalf("expected ErrKeyringLocked, got %v", err)
	}
	if _, err := locked.Get(ctx, "ref"); !errors.Is(err, ErrKeyringLocked) {
		t.Fatalf("expected ErrKeyringLocked, got %v", err)
	}
	if !locked.Status().Locked {
		t.Fatal("a locked store must report it")
	}

	unavailable := NewMemory()
	unavailable.SetUnavailable(true)
	if err := unavailable.Put(ctx, "ref", []byte("x")); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable, got %v", err)
	}
	if unavailable.Status().Available {
		t.Fatal("an unavailable store must not report availability")
	}
}

func TestSecretServiceRefusesWithoutASecureKeyring(t *testing.T) {
	_, err := NewSecretServiceWith(context.Background(), Status{Backend: "none", DemoOnly: true}, nil)
	if !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable, got %v", err)
	}
}

func TestSecretServiceUsesStandardInputAndClassifiesErrors(t *testing.T) {
	ctx := context.Background()
	status := Status{Available: true, Backend: "secret-service", Checks: []Check{{Name: "secret-tool", OK: true, Detail: "found at /usr/bin/secret-tool"}}}

	var seenName string
	var seenStdin []byte
	var seenArgs []string
	run := func(_ context.Context, name string, stdin []byte, args ...string) ([]byte, []byte, error) {
		seenName, seenStdin, seenArgs = name, stdin, args
		switch args[0] {
		case "store":
			return nil, nil, nil
		case "lookup":
			return []byte("stored-secret"), nil, nil
		default:
			return nil, nil, nil
		}
	}

	backend, err := NewSecretServiceWith(ctx, status, run)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := backend.Put(ctx, DeviceRef("dev-1"), []byte("secret")); err != nil {
		t.Fatalf("put: %v", err)
	}
	if seenName != "/usr/bin/secret-tool" {
		t.Fatalf("unexpected binary %q", seenName)
	}
	if string(seenStdin) != "secret" {
		t.Fatalf("the secret must travel on standard input, got %q", seenStdin)
	}
	for _, arg := range seenArgs {
		if arg == "secret" {
			t.Fatal("the secret must never appear on the command line")
		}
	}
	got, err := backend.Get(ctx, DeviceRef("dev-1"))
	if err != nil || string(got) != "stored-secret" {
		t.Fatalf("get: %q %v", got, err)
	}

	locked := func(_ context.Context, _ string, _ []byte, _ ...string) ([]byte, []byte, error) {
		return nil, []byte("Cannot get secret: the collection is locked"), errors.New("exit status 1")
	}
	lockedBackend, err := NewSecretServiceWith(ctx, status, locked)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if _, err := lockedBackend.Get(ctx, DeviceRef("dev-1")); !errors.Is(err, ErrKeyringLocked) {
		t.Fatalf("expected ErrKeyringLocked, got %v", err)
	}

	noBus := func(_ context.Context, _ string, _ []byte, _ ...string) ([]byte, []byte, error) {
		return nil, []byte("Cannot autolaunch D-Bus without X11"), errors.New("exit status 1")
	}
	noBusBackend, err := NewSecretServiceWith(ctx, status, noBus)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := noBusBackend.Put(ctx, DeviceRef("dev-1"), []byte("secret")); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable, got %v", err)
	}

	missing := func(_ context.Context, _ string, _ []byte, _ ...string) ([]byte, []byte, error) {
		return nil, nil, errors.New("exit status 1")
	}
	missingBackend, err := NewSecretServiceWith(ctx, status, missing)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if _, err := missingBackend.Get(ctx, DeviceRef("dev-1")); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}
}

func TestProbeStillReportsDemoOnlyWithoutASecureKeyring(t *testing.T) {
	status := ProbeWith(context.Background(),
		func(string) (string, error) { return "", errors.New("not found") },
		func(string) (string, bool) { return "", false })
	if status.Available || !status.DemoOnly {
		t.Fatalf("a headless machine must stay demo only: %+v", status)
	}
	if err := Require(status); !errors.Is(err, ErrNoSecureStorage) {
		t.Fatalf("expected ErrNoSecureStorage, got %v", err)
	}
}
