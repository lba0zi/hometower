package onboarding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/sshkey"
)

// Both identities remain recoverable through a crash or a lost SSH reply.
// Each attempt is explicit. No timer or startup hook performs remote writes.
type rotation struct {
	From, To, OldKey, NewKey, Binding string
}

func rotationRef(id string) string { return "hometower:rotation:" + id }

// Only the original per-device reference or an exact rotation generation
// belongs to this device. Never follow a foreign reference from a journal.
func deviceKeyRef(id, ref string) bool {
	base := keyring.DeviceRef(id)
	if ref == base {
		return true
	}
	suffix, ok := strings.CutPrefix(ref, base+":")
	if !ok || len(suffix) != 16 {
		return false
	}
	_, err := hex.DecodeString(suffix)
	return err == nil && suffix == strings.ToLower(suffix)
}

func rotationBinding(d domain.OnboardDevice) string {
	b, _ := json.Marshal([]any{d.ID, d.Address, d.Port, d.Username, d.HostKeyAlgorithm, d.HostKeyFingerprint, d.OSFamily, d.SSHProfile})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func (m *Manager) rotationState(ctx context.Context, d domain.OnboardDevice) (*rotation, error) {
	raw, err := m.keyring.Get(ctx, rotationRef(d.ID))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, keyring.ErrSecretNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r rotation
	base := keyring.DeviceRef(d.ID)
	if json.Unmarshal(raw, &r) != nil || r.Binding != rotationBinding(d) ||
		!deviceKeyRef(d.ID, r.From) || !deviceKeyRef(d.ID, r.To) || r.To == base || r.From == r.To || r.OldKey == r.NewKey ||
		!(r.From == d.KeyRef && r.OldKey == d.PublicKey || r.To == d.KeyRef && r.NewKey == d.PublicKey) {
		return nil, ErrInvalidState
	}
	for _, key := range []string{r.OldKey, r.NewKey} {
		pub, _, _, _, err := sshkeyParse(key)
		if err != nil || key != sshkey.PublicKeyLine(pub) {
			return nil, ErrInvalidState
		}
	}
	return &r, nil
}

func (m *Manager) stageRotation(ctx context.Context, d domain.OnboardDevice) (*rotation, error) {
	pair, err := sshkey.Generate()
	if err != nil {
		return nil, err
	}
	raw, err := sshkey.MarshalPrivate(pair)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(raw)
	r := &rotation{From: d.KeyRef, OldKey: d.PublicKey, To: keyring.DeviceRef(d.ID) + ":" + randomID(), NewKey: sshkey.PublicKeyLine(pair.Public), Binding: rotationBinding(d)}
	if !deviceKeyRef(d.ID, r.To) || r.From == r.To {
		return nil, ErrInvalidState
	}
	if _, err = m.keyring.Get(ctx, r.To); !errors.Is(err, keyring.ErrSecretNotFound) || ctx.Err() != nil {
		return nil, ErrInvalidState
	}
	if err = m.keyring.Put(ctx, r.To, raw); err != nil {
		return nil, err
	}
	marker, _ := json.Marshal(r)
	if err = m.keyring.Put(ctx, rotationRef(d.ID), marker); err != nil {
		// A lost acknowledgement can leave the marker present. Remove the
		// staged secret only when the marker is definitely absent.
		cleanup, cancel := context.WithTimeout(context.Background(), m.networkTimeout())
		defer cancel()
		if _, probeErr := m.keyring.Get(cleanup, rotationRef(d.ID)); errors.Is(probeErr, keyring.ErrSecretNotFound) {
			_ = m.keyring.Delete(cleanup, r.To)
		}
		return nil, err
	}
	// Confirm both keyring writes before touching the device.
	return m.rotationState(ctx, d)
}

func (m *Manager) dialRotation(ctx context.Context, d domain.OnboardDevice, ref, key string) (*sshclient.Conn, error) {
	d.KeyRef, d.PublicKey = ref, key
	signer, err := m.signer(ctx, d)
	if err != nil {
		return nil, ErrNoCredential
	}
	return sshclient.Dial(ctx, sshclient.Config{Address: d.Address, Port: d.Port, Username: d.Username, Signer: signer, Expected: &sshclient.HostKey{Algorithm: d.HostKeyAlgorithm, Fingerprint: d.HostKeyFingerprint}, Timeout: m.networkTimeout()})
}

func (m *Manager) RotateKey(ctx context.Context, id, pin, public string) (result error) {
	op, done, err := m.registerOperation(ctx)
	if err != nil {
		return err
	}
	defer done()
	m.mu.Lock()
	d, err := m.load(id)
	if err != nil || deviceProtocol(d) != domain.ProtocolSSH || d.Adoption != domain.AdoptionManaged || d.Paused || !d.Bound() || d.HostKeyFingerprint != pin || d.PublicKey != public || public == "" || d.KeyRef == "" {
		m.mu.Unlock()
		return ErrInvalidState
	}
	lease, err := m.newInstallLease(id, op)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	defer lease.finish()
	ctx, cancel := context.WithTimeout(lease.ctx, 5*m.networkTimeout())
	defer cancel()
	if err = m.audit("device_key_rotation", &d, domain.AuditDecisionAutoAllowed, domain.ResultOK, "operator requested rotation of a managed SSH key"); err != nil {
		return err
	}
	defer func() {
		if result != nil {
			_ = m.audit("device_key_rotation", &d, domain.AuditDecisionFailed, domain.ResultError, "rotation incomplete; check key state before resuming")
		}
	}()
	if err = m.requireKeyring(); err != nil {
		return err
	}
	r, err := m.rotationState(ctx, d)
	if err != nil {
		return err
	}
	if r == nil {
		// Avoid staging anything when the original login cannot be verified.
		c, err := m.dialRotation(ctx, d, d.KeyRef, d.PublicKey)
		if err != nil {
			return ErrInvalidState
		}
		defer c.Close()
		if d.SSHProfile == "" && d.Username == "root" && c.IsDropbear() {
			return ErrInvalidState
		}
		read, _ := keyFileOperations(c, d)
		b, err := read(ctx)
		if err != nil || !managedLine(b, d.PublicKey) {
			return ErrInvalidState
		}
		r, err = m.stageRotation(ctx, d)
		if err != nil || r == nil {
			return ErrInvalidState
		}
		if err = m.installRotation(ctx, c, d, r, b); err != nil {
			return err
		}
	} else if d.KeyRef == r.From {
		// Explicit recovery can resume an append only if the original restricted
		// key still works and the new public key is absent from the current file.
		c, err := m.dialRotation(ctx, d, r.From, r.OldKey)
		if err == nil {
			defer c.Close()
			read, _ := keyFileOperations(c, d)
			b, err := read(ctx)
			if err != nil || !managedLine(b, r.OldKey) {
				return ErrInvalidState
			}
			if err = m.installRotation(ctx, c, d, r, b); err != nil {
				return err
			}
		}
	}
	if d.KeyRef == r.From {
		if err = m.finishRemoteRotation(ctx, d, r); err != nil {
			return err
		}
		m.mu.Lock()
		current, loadErr := m.load(id)
		if loadErr != nil || current.KeyRef != d.KeyRef || current.Adoption != domain.AdoptionManaged || current.Paused || rotationBinding(current) != r.Binding || ctx.Err() != nil || m.emergencyStopActive() {
			m.mu.Unlock()
			return ErrInvalidState
		}
		current.KeyRef, current.PublicKey, current.UpdatedAt = r.To, r.NewKey, m.clock()
		_, err = m.store.SaveDeviceAndCancelApprovals(current, current.UpdatedAt)
		m.mu.Unlock()
		if err != nil {
			return err
		}
	}
	if d.KeyRef == r.To {
		// Recovery after the local switch must not generate a second key.
		c, err := m.dialRotation(ctx, d, r.To, r.NewKey)
		if err != nil {
			return ErrInvalidState
		}
		defer c.Close()
		read, _ := keyFileOperations(c, d)
		content, err := read(ctx)
		old, _, _, _, parseErr := sshkeyParse(r.OldKey)
		if err != nil || parseErr != nil || !managedLine(content, r.NewKey) || sshkey.HasLine(content, old) {
			return ErrInvalidState
		}
	}
	if err = m.finishRootRotation(ctx, id, r); err != nil {
		return err
	}
	if err = m.keyring.Delete(ctx, r.From); err != nil && !errors.Is(err, keyring.ErrSecretNotFound) {
		return ErrCredentialDeleteFailed
	}
	if err = m.keyring.Delete(ctx, rotationRef(id)); err != nil && !errors.Is(err, keyring.ErrSecretNotFound) {
		return ErrCredentialDeleteFailed
	}
	return m.audit("device_key_rotation", &d, domain.AuditDecisionAutoAllowed, domain.ResultOK, "new SSH key verified; former entry removed and read back")
}

func managedLine(content []byte, key string) bool {
	public, _, _, _, err := sshkeyParse(key)
	if err != nil {
		return false
	}
	state := sshkey.InspectKey(content, public)
	return state.Total == 1 && state.Restricted == 1
}

func (m *Manager) installRotation(ctx context.Context, c *sshclient.Conn, d domain.OnboardDevice, r *rotation, content []byte) error {
	if d.SSHProfile == "" && d.Username == "root" && c.IsDropbear() {
		return ErrInvalidState
	}
	next := d
	next.KeyRef, next.PublicKey = r.To, r.NewKey
	signer, err := m.signer(ctx, next)
	if err != nil {
		return ErrNoCredential
	}
	if sshkey.HasLine(content, signer.PublicKey()) {
		if !managedLine(content, r.NewKey) {
			return ErrInvalidState
		}
		return nil
	}
	updated := appendAuthorizedLine(content, sshkey.AuthorizedKeyLine(signer.PublicKey(), d.KeyComment))
	return m.writeRotation(ctx, c, d, content, updated)
}

func (m *Manager) finishRemoteRotation(ctx context.Context, d domain.OnboardDevice, r *rotation) error {
	c, err := m.dialRotation(ctx, d, r.To, r.NewKey)
	if err != nil {
		return ErrInvalidState
	}
	defer c.Close()
	read, _ := keyFileOperations(c, d)
	content, err := read(ctx)
	if err != nil || !managedLine(content, r.NewKey) {
		return ErrInvalidState
	}
	old, _, _, _, err := sshkeyParse(r.OldKey)
	if err != nil {
		return ErrInvalidState
	}
	if !sshkey.HasLine(content, old) {
		return nil
	}
	if !managedLine(content, r.OldKey) {
		return ErrInvalidState
	}
	updated, n, err := sshkey.RemoveLine(content, old)
	if err != nil || n != 1 || !managedLine(updated, r.NewKey) {
		return ErrInvalidState
	}
	return m.writeRotation(ctx, c, d, content, updated)
}

func (m *Manager) writeRotation(ctx context.Context, c *sshclient.Conn, d domain.OnboardDevice, before, after []byte) error {
	if err := m.recheckInstallable(d.ID, d); err != nil {
		return err
	}
	if m.emergencyStopActive() || ctx.Err() != nil {
		return ErrEmergencyStopEngaged
	}
	if err := m.audit("device_key_rotation", &d, domain.AuditDecisionAutoAllowed, domain.ResultOK, "authorized key list compare-and-swap starting"); err != nil {
		return err
	}
	read, write := keyFileOperations(c, d)
	if err := write(ctx, true, sshclient.AuthorizedKeysSHA256(before), after); err != nil {
		return ErrInvalidState
	}
	got, err := read(ctx)
	if err != nil || !bytes.Equal(got, after) {
		return ErrInvalidState
	}
	return nil
}

// Prevent changing a target while an interrupted rotation is recoverable.
func (m *Manager) rotationPending(d domain.OnboardDevice) bool {
	if deviceProtocol(d) != domain.ProtocolSSH || d.KeyRef == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), m.networkTimeout())
	defer cancel()
	marker, err := m.rotationState(ctx, d)
	return err != nil || marker != nil
}

// A revocation racing with rotation must account for both keys. Never
// report completion on a partially verified file.
func (m *Manager) removeRotatingKeys(ctx context.Context, d domain.OnboardDevice, r *rotation) bool {
	ctx, cancel := context.WithTimeout(ctx, m.networkTimeout())
	defer cancel()
	conn, err := m.dialRotation(ctx, d, r.To, r.NewKey)
	if err != nil {
		conn, err = m.dialRotation(ctx, d, r.From, r.OldKey)
	}
	if err != nil {
		return false
	}
	defer conn.Close()
	read, write := keyFileOperations(conn, d)
	original, err := read(ctx)
	if err != nil {
		return false
	}
	updated := original
	for _, line := range []string{r.OldKey, r.NewKey} {
		pub, _, _, _, err := sshkeyParse(line)
		if err != nil {
			return false
		}
		updated, _, err = sshkey.RemoveLine(updated, pub)
		if err != nil {
			return false
		}
	}
	if bytes.Equal(original, updated) {
		return false
	}
	if err = write(ctx, true, sshclient.AuthorizedKeysSHA256(original), updated); err != nil {
		return false
	}
	got, err := read(ctx)
	return err == nil && bytes.Equal(updated, got)
}
