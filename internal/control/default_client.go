package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/lba0zi/hometower/internal/agentclient"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/policy"
)

// PrepareDefaultClient is an explicit local-console action. Opening the page
// never provisions a credential. Concurrent copies reuse the same identity,
// including its policy and pause state. Revocation retires it permanently.
func (m *Manager) PrepareDefaultClient(ctx context.Context, server string) (domain.Client, error) {
	base, err := agentclient.ValidateServerURL(server)
	if err != nil {
		return domain.Client{}, ErrInvalidInput
	}
	ctx, done, err := m.RegisterOperation(ctx)
	if err != nil {
		return domain.Client{}, ErrEmergencyStopped
	}
	defer done()
	m.defaultMCP.Lock()
	defer m.defaultMCP.Unlock()
	if ctx.Err() != nil {
		return domain.Client{}, ctx.Err()
	}
	if !m.store.AuditWritable() {
		return domain.Client{}, ErrAuditUnavailable
	}
	clients, err := m.store.Clients()
	if err != nil {
		return domain.Client{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, c := range clients {
		if !agentclient.IsDefault(c.ID) || c.Revoked {
			continue
		}
		if c.Paused {
			return domain.Client{}, ErrClientPaused
		}
		token, err := agentclient.ReadCredential(ctx, m.keyring, c.ID, base)
		if err != nil {
			return domain.Client{}, err
		}
		if policy.HashToken(token) != c.TokenHash {
			return domain.Client{}, agentclient.ErrCredentialMismatch
		}
		// A concurrent pause, revocation or stop wins over a slow lookup.
		m.mu.Lock()
		defer m.mu.Unlock()
		if err := m.checkDefaultLocked(ctx); err != nil {
			return domain.Client{}, err
		}
		latest, err := m.store.Client(c.ID)
		if err != nil {
			return domain.Client{}, err
		}
		if latest.Revoked {
			return domain.Client{}, ErrClientRevoked
		}
		if latest.Paused {
			return domain.Client{}, ErrClientPaused
		}
		return latest, nil
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return domain.Client{}, err
	}
	id := "cli-local-" + hex.EncodeToString(buf[:])
	token, err := policy.NewToken()
	if err != nil {
		return domain.Client{}, err
	}
	c := domain.Client{ID: id, Code: "client-" + id[len(id)-6:], DisplayName: "HomeTower", TokenHash: policy.HashToken(token), CreatedAt: m.clock()}
	// Read back before saving a usable ledger entry. Some keyring backends
	// acknowledge writes even if the desktop session did not persist them.
	ref := agentclient.CredentialRef(id)
	saved := false
	defer func() {
		if !saved {
			_ = m.deleteMCPSecret(id)
		}
	}()
	if err = m.keyring.Put(ctx, ref, []byte(base+"\n"+token)); err != nil {
		return domain.Client{}, err
	}
	stored, err := agentclient.ReadCredential(ctx, m.keyring, id, base)
	if err != nil {
		return domain.Client{}, err
	}
	if stored != token {
		return domain.Client{}, agentclient.ErrCredentialMismatch
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkDefaultLocked(ctx); err != nil {
		return domain.Client{}, err
	}
	if err = m.recordAction("client_create", "", c.Code, domain.AuditDecisionAutoAllowed, domain.ResultOK, "prepared a local MCP keyring credential with no grants or discovery permissions"); err != nil {
		return domain.Client{}, ErrAuditUnavailable
	}
	if err = m.store.SaveClient(c); err != nil {
		return domain.Client{}, err
	}
	saved = true
	return c, nil
}

func (m *Manager) checkDefaultLocked(ctx context.Context) error {
	if m.stop {
		return ErrEmergencyStopped
	}
	if !m.store.AuditWritable() {
		return ErrAuditUnavailable
	}
	return ctx.Err()
}

func (m *Manager) deleteMCPSecret(id string) error {
	if !agentclient.IsDefault(id) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := m.keyring.Delete(ctx, agentclient.CredentialRef(id))
	if errors.Is(err, keyring.ErrSecretNotFound) {
		return nil
	}
	return err
}
