package control

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/agentclient"
	"github.com/lba0zi/hometower/internal/keyring"
)

func TestDefaultClientLifecycle(t *testing.T) {
	m, _ := newGate(t)
	keys := m.keyring.(*keyring.Memory)
	ctx := context.Background()
	const base = "http://127.0.0.1:8080"
	manual, manualToken, _, err := m.CreateClient("HomeTower")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate two tabs copying together. The display name isn't an identity.
	ids := make([]string, 8)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := m.PrepareDefaultClient(ctx, base)
			if err != nil || c.AllowDiscoveryRead || c.AllowOnboardingRequest || c.ID == manual.ID {
				t.Errorf("unexpected initial permissions or client: %v", err)
			}
			ids[i] = c.ID
		}()
	}
	wg.Wait()
	id := ids[0]
	for _, got := range ids {
		if id != got {
			t.Fatal("duplicate defaults")
		}
	}
	clients, err := m.Clients()
	if err != nil || len(clients) != 2 || len(keys.Refs()) != 1 {
		t.Fatal("expected a manual and a default client")
	}
	token, err := agentclient.ReadCredential(ctx, keys, id, base)
	if err != nil || token == "" {
		t.Fatal("missing credential")
	}
	c, err := m.Authenticate(token)
	if err != nil || c.ID != id || len(visibleIDs(t, m, c)) != 0 {
		t.Fatal("wrong identity or automatic grant")
	}
	events, err := m.AuditEvents(100)
	raw, _ := json.Marshal([]any{clients, events})
	if err != nil || strings.Contains(string(raw), token) || strings.Contains(string(raw), c.TokenHash) {
		t.Fatal("secret exposed")
	}
	if _, err = m.PrepareDefaultClient(ctx, "http://127.0.0.1:9090"); !errors.Is(err, agentclient.ErrCredentialMismatch) {
		t.Fatal("origin change accepted")
	}
	if _, err = agentclient.ReadCredential(ctx, keys, manual.ID, base); !errors.Is(err, agentclient.ErrCredentialMismatch) {
		t.Fatal("manual ID accepted")
	}
	if _, _, err = m.PauseClient(id); err != nil {
		t.Fatal(err)
	}
	if _, err = m.PrepareDefaultClient(ctx, base); !errors.Is(err, ErrClientPaused) {
		t.Fatal("pause bypassed")
	}
	if _, _, err = m.ResumeClient(id); err != nil {
		t.Fatal(err)
	}
	keys.SetLocked(true)
	if _, _, err = m.RevokeClient(id); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Authenticate(token); !errors.Is(err, ErrClientRevoked) {
		t.Fatal("failed keyring cleanup undid revocation")
	}
	keys.SetLocked(false)
	if _, result, err := m.RevokeClient(id); err != nil || result.CredentialCleanupPending || len(keys.Refs()) != 0 {
		t.Fatal("credential cleanup did not retry")
	}
	if _, err = m.Authenticate(manualToken); err != nil {
		t.Fatal("manual client affected")
	}
	fresh, err := m.PrepareDefaultClient(ctx, base)
	if err != nil || fresh.ID == id || fresh.TokenHash == c.TokenHash {
		t.Fatal("revoked identity reused")
	}
}

type failedReadback struct{ keyring.Store }

func (failedReadback) Get(context.Context, string) ([]byte, error) {
	return nil, keyring.ErrSecretNotFound
}

func TestDefaultClientRefusals(t *testing.T) {
	m, _ := newGate(t)
	keys := m.keyring.(*keyring.Memory)
	const base = "http://127.0.0.1:8080"
	check := func(addr string, want error) {
		t.Helper()
		if _, err := m.PrepareDefaultClient(context.Background(), addr); !errors.Is(err, want) {
			t.Fatalf("unexpected result: %v", err)
		}
		if clients, err := m.Clients(); err != nil || len(clients) != 0 || len(keys.Refs()) != 0 {
			t.Fatal("failed setup left a credential")
		}
	}
	check("https://invalid.example", ErrInvalidInput)
	keys.SetLocked(true)
	check(base, keyring.ErrKeyringLocked)
	keys.SetLocked(false)
	keys.SetUnavailable(true)
	check(base, keyring.ErrKeyringUnavailable)
	keys.SetUnavailable(false)
	m.keyring = failedReadback{keys}
	check(base, keyring.ErrSecretNotFound)
	m.keyring = keys
	if _, err := m.EngageEmergencyStop(); err != nil {
		t.Fatal(err)
	}
	check(base, ErrEmergencyStopped)
}

type slowRing struct {
	keyring.Store
	started chan struct{}
	release chan struct{}
}

func (s slowRing) Get(ctx context.Context, ref string) ([]byte, error) {
	close(s.started)
	<-s.release
	return s.Store.Get(ctx, ref)
}

func TestDefaultClientDoesNotBlockStop(t *testing.T) {
	m, _ := newGate(t)
	keys := m.keyring.(*keyring.Memory)
	ring := slowRing{keys, make(chan struct{}), make(chan struct{})}
	m.keyring = ring
	result := make(chan error, 1)
	go func() { _, err := m.PrepareDefaultClient(context.Background(), "http://127.0.0.1:8080"); result <- err }()
	select {
	case <-ring.started:
	case <-time.After(2 * time.Second):
		t.Fatal("keyring did not start")
	}
	stopped := make(chan error, 1)
	go func() { _, err := m.EngageEmergencyStop(); stopped <- err }()
	select {
	case err := <-stopped:
		close(ring.release)
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		close(ring.release)
		t.Fatal("keyring blocked emergency stop")
	}
	if err := <-result; !errors.Is(err, ErrEmergencyStopped) {
		t.Fatalf("unexpected copy error: %v", err)
	}
	if clients, err := m.Clients(); err != nil || len(clients) != 0 || len(keys.Refs()) != 0 {
		t.Fatal("canceled default credential persisted")
	}
}
