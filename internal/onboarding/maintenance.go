package onboarding

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/store"
)

// The owner confirms the same account and both pinned keys. Endpoint
// maintenance cannot change the account, device identity or permissions.
type Maintenance struct {
	Confirm     bool   `json:"confirm"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	Pin         string `json:"fingerprint"`
	Public      string `json:"publicKey"`
	NextAddress string `json:"nextAddress"`
	NextPort    int    `json:"nextPort"`
}

func (m *Manager) MaintainSSH(ctx context.Context, id string, q Maintenance, password []byte) (result error) {
	defer zeroBytes(password)
	login := len(password) > 0
	if !q.Confirm || q.Pin == "" || q.Public == "" || len(password) > 1024 || login && (q.NextAddress != "" || q.NextPort != 0 || q.Username != "root") {
		return ErrInvalidInput
	}
	if !login {
		_, ipErr := netip.ParseAddr(q.NextAddress)
		if q.NextPort <= 0 || q.NextPort > 65535 || (!importHost.MatchString(q.NextAddress) && ipErr != nil) || (q.NextAddress == q.Address && q.NextPort == q.Port) {
			return ErrInvalidInput
		}
	}
	op, done, err := m.registerOperation(ctx)
	if err != nil {
		return err
	}
	defer done()
	m.mu.Lock()
	d, err := m.load(id)
	if err != nil || d.Adoption != domain.AdoptionManaged || d.Paused || deviceProtocol(d) != domain.ProtocolSSH || !d.Bound() || d.Address != q.Address || d.Port != q.Port || d.Username != q.Username || d.PublicKey != q.Public || d.HostKeyFingerprint != q.Pin || m.rotationPending(d) || m.emergencyStopActive() {
		m.mu.Unlock()
		return ErrInvalidState
	}
	lease, err := m.newInstallLease(id, op)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	defer lease.finish()
	ctx, cancel := context.WithTimeout(lease.ctx, 2*m.networkTimeout())
	defer cancel()
	if !login {
		peers, err := m.store.Devices()
		if err != nil {
			return err
		}
		for _, p := range peers {
			if p.ID != id && p.Port == q.NextPort && strings.EqualFold(strings.TrimSuffix(p.Address, "."), strings.TrimSuffix(q.NextAddress, ".")) {
				return ErrInvalidState
			}
		}
	}
	if err = m.requireKeyring(); err != nil {
		return err
	}
	signer, err := m.signer(ctx, d)
	if err != nil {
		return err
	}
	action := "device_address_verify"
	if login {
		action = "root_credential_update"
	}
	if err = m.audit(action, &d, domain.AuditDecisionAutoAllowed, domain.ResultOK, "operator requested a pinned login check before updating local SSH settings"); err != nil {
		return err
	}
	defer func() {
		if result != nil {
			_ = m.audit(action, &d, domain.AuditDecisionFailed, domain.ResultError, "update not confirmed; inspect the account and local settings")
		}
	}()
	cfg := sshclient.Config{Username: d.Username, Expected: &sshclient.HostKey{Algorithm: d.HostKeyAlgorithm, Fingerprint: d.HostKeyFingerprint}, Timeout: m.networkTimeout()}
	if login {
		cfg.Address, cfg.Port, cfg.Password = d.Address, d.Port, bytes.Clone(password)
	} else {
		cfg.Address, cfg.Port, cfg.Signer = q.NextAddress, q.NextPort, signer
	}
	conn, err := sshclient.Dial(ctx, cfg)
	if err != nil {
		var mismatch *sshclient.MismatchError
		if errors.As(err, &mismatch) {
			return ErrHostKeyMismatch
		}
		return ErrInvalidState
	}
	conn.Close()
	m.mu.Lock()
	defer m.mu.Unlock()
	current, err := m.load(id)
	if err != nil || current.Adoption != domain.AdoptionManaged || current.Paused || rotationBinding(current) != rotationBinding(d) || current.KeyRef != d.KeyRef || current.PublicKey != d.PublicKey || m.emergencyStopActive() || ctx.Err() != nil {
		return ErrInvalidState
	}
	if login {
		if err = m.replaceRootLocked(ctx, d, password); err != nil {
			return err
		}
	} else {
		// Endpoint-bound passwords must never silently follow a changed address.
		if err = m.clearRootLocked(d); err != nil {
			return err
		}
		current.Address, current.Port = q.NextAddress, q.NextPort
		current.LastFailure = nil
		current.Reachability = domain.ReachabilityUnknown
		current.UpdatedAt = m.clock()
		current.ObservedAlgorithm, current.ObservedFingerprint, current.ObservedAt = current.HostKeyAlgorithm, current.HostKeyFingerprint, current.UpdatedAt
		current.HostKeyConfirmedAt = current.UpdatedAt
		if _, err = m.store.SaveDeviceAndCancelApprovals(current, current.UpdatedAt); err != nil {
			return err
		}
	}
	return m.audit(action, &d, domain.AuditDecisionAutoAllowed, domain.ResultOK, "verified local SSH settings updated; no remote commands")
}

func (m *Manager) replaceRootLocked(ctx context.Context, d domain.OnboardDevice, password []byte) error {
	state, err := m.store.RootPasswordState(d.ID)
	if err != nil || state == store.RootCleanup {
		return ErrInvalidState
	}
	encoded := base64.RawStdEncoding.AppendEncode(rootBinding(d), password)
	defer zeroBytes(encoded)
	if err = m.store.SetRootPasswordState(d.ID, store.RootCleanup); err != nil {
		return err
	}
	if err = m.keyring.Put(ctx, rootRef(d.ID), encoded); err != nil {
		return err
	}
	check, err := m.keyring.Get(ctx, rootRef(d.ID))
	defer zeroBytes(check)
	if err != nil || !bytes.Equal(bytes.TrimRight(check, "\r\n"), encoded) || ctx.Err() != nil || m.emergencyStopActive() {
		return ErrInvalidState
	}
	return m.store.SetRootPasswordState(d.ID, store.RootSaved)
}

// A device-key rotation leaves the host, SSH profile and account unchanged.
// Rewrap a previously saved password only after the verified local key switch.
// If interrupted, it can match only this journal's old or new binding.
func (m *Manager) finishRootRotation(ctx context.Context, id string, r *rotation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.load(id)
	if err != nil || d.Adoption != domain.AdoptionManaged || d.Paused || rotationBinding(d) != r.Binding || d.KeyRef != r.To || d.PublicKey != r.NewKey || ctx.Err() != nil || m.emergencyStopActive() {
		return ErrInvalidState
	}
	if d.Username != "root" {
		return nil
	}
	state, err := m.store.RootPasswordState(id)
	if err != nil || state == "" {
		return err
	}
	if state != store.RootSaved {
		return ErrInvalidState
	}
	encoded, err := m.keyring.Get(ctx, rootRef(id))
	defer zeroBytes(encoded)
	if err != nil {
		return err
	}
	if bytes.HasPrefix(encoded, rootBinding(d)) {
		return nil
	}
	old := d
	old.PublicKey = r.OldKey
	password, err := m.savedRootPassword(ctx, old)
	defer zeroBytes(password)
	if err != nil {
		return err
	}
	return m.replaceRootLocked(ctx, d, password)
}
