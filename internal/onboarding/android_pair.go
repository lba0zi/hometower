package onboarding

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"

	"github.com/lba0zi/hometower/internal/adbclient"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/pgaskin/go-adb/adb/adbpair"
)

// ErrAndroidPair deliberately hides peer data, pairing codes and transport errors.
var ErrAndroidPair = errors.New("onboarding: Android pairing was not confirmed")

// PairAndroid exchanges the existing, isolated public key for the device's
// one-time code. It neither creates a new binding nor marks the device managed.
// The operator still runs the normal pinned, read-only verification.
func (m *Manager) PairAndroid(ctx context.Context, id, fingerprint string, port int, code []byte) error {
	defer zeroBytes(code)
	if len(code) != 6 || port < 1 || port > 65535 || fingerprint == "" {
		return ErrInvalidInput
	}
	for _, digit := range code {
		if digit < '0' || digit > '9' {
			return ErrInvalidInput
		}
	}

	op, done, err := m.registerOperation(ctx)
	if err != nil {
		return err
	}
	defer done()
	lease, err := m.newInstallLease(id, op)
	if err != nil {
		return err
	}
	defer lease.finish()

	m.mu.Lock()
	d, err := m.load(id)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if d.Paused {
		return ErrDevicePaused
	}
	if d.OSFamily != domain.OSFamilyAndroid || d.Protocol != domain.ProtocolADBTLS ||
		d.Adoption != domain.AdoptionPairable || !d.Bound() || d.KeyRef != keyring.DeviceRef(d.ID) {
		return ErrInvalidState
	}
	if d.HostKeyFingerprint != fingerprint || d.ObservedFingerprint != fingerprint ||
		d.HostKeyAlgorithm != d.ObservedAlgorithm ||
		(d.HostKeyAlgorithm != adbclient.TLSHostKeyAlgorithm && d.HostKeyAlgorithm != adbclient.LegacyTLSHostKeyAlgorithm) {
		return ErrObservationMismatch
	}
	// The pairing port is short lived. Never accept a second host or resolve
	// a name that could identify a different address between handshakes.
	ip, err := netip.ParseAddr(d.Address)
	if err != nil || !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) || port == d.Port {
		return ErrInvalidInput
	}
	if err := m.requireKeyring(); err != nil {
		return err
	}
	attempt, cancel := context.WithTimeout(lease.ctx, m.networkTimeout())
	defer cancel()
	identity, err := m.adbIdentity(attempt, d)
	if err != nil || identity.PublicKeyLine != d.PublicKey {
		return ErrNoCredential
	}
	// Persist an unknown outcome before any dispatch. A crash or failed
	// finalization must never turn an attempted pairing into a success.
	event := m.auditEvent("android_pair", &d, domain.AuditDecisionInterrupted, domain.ResultStatusUnknown,
		"wireless pairing outcome unknown; check paired devices on Android before retrying")
	if err := m.store.AppendAudit(event); err != nil {
		return err
	}
	finish := func(cause error) error {
		now := m.clock()
		event.DurationMS = now.Sub(event.Time).Milliseconds()
		event.Time = now
		switch {
		case m.emergencyStopActive():
			cause = ErrEmergencyStopEngaged
		case attempt.Err() != nil:
			cause = ErrAndroidPair
		case cause != nil:
			event.Decision, event.ResultCode = domain.AuditDecisionFailed, domain.ResultError
			event.Note = "wireless pairing was not confirmed; check paired devices on Android before retrying"
		default:
			event.Decision, event.ResultCode = domain.AuditDecisionAutoAllowed, domain.ResultOK
			event.Note = "wireless pairing exchange completed; pinned connection verification is still required"
		}
		return combineAuditErr(cause, m.store.FinalizeAudit(event))
	}

	// Check the current debugging endpoint before sending anything to the
	// separate pairing port. The pairing server has its own temporary key.
	observed, err := adbclient.ProbeTLSForPin(attempt, d.Address, d.Port, d.HostKeyAlgorithm)
	if err != nil {
		return finish(ErrAndroidPair)
	}
	if observed.Fingerprint != fingerprint || observed.Algorithm != d.HostKeyAlgorithm {
		return finish(ErrObservationMismatch)
	}
	if err := m.recheckInstallable(id, d); err != nil {
		return finish(err)
	}
	if m.emergencyStopActive() || attempt.Err() != nil || !m.store.AuditWritable() {
		return finish(ErrAndroidPair)
	}
	conn, err := (&net.Dialer{}).DialContext(attempt, "tcp", net.JoinHostPort(d.Address, strconv.Itoa(port)))
	if err != nil {
		return finish(ErrAndroidPair)
	}
	// Dialing can block. Recheck immediately before handing the key and
	// code to the pairing client.
	if m.emergencyStopActive() || attempt.Err() != nil || !m.store.AuditWritable() {
		_ = conn.Close()
		return finish(ErrAndroidPair)
	}
	client := adbpair.Client{Key: identity.Private, Name: identity.KeyComment}
	// Pair closes conn on every path. Discard the device GUID and raw errors.
	if _, err := client.Pair(attempt, conn, string(code)); err != nil || attempt.Err() != nil {
		return finish(ErrAndroidPair)
	}
	if err := m.recheckInstallable(id, d); err != nil {
		return finish(err)
	}
	return finish(nil)
}
