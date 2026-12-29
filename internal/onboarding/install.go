package onboarding

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/sshkey"
	"golang.org/x/crypto/ssh"
)

// zeroBytes overwrites a sensitive byte slice in place.
func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

// appendAuthorizedLine returns content with line appended while preserving
// every original byte verbatim.
func appendAuthorizedLine(content []byte, line string) []byte {
	updated := make([]byte, 0, len(content)+len(line)+2)
	updated = append(updated, content...)
	if len(updated) > 0 && updated[len(updated)-1] != '\n' {
		updated = append(updated, '\n')
	}
	updated = append(updated, []byte(line+"\n")...)
	return updated
}

// InstallKeyWithPassword is the local-console-only optional key installer.
//
// Legacy and default requests are single-use. The only persistent path is
// explicit local root opt-in after pinned login and key verification.
//
// The account file is never rewritten from an ambiguous read: a missing file
// is recognized only from the helper's explicit sentinel, an oversized read
// is refused as truncated, every occurrence of the device key is checked for
// the exact restricted options, and the resulting file is read back and
// compared with the exact expected bytes before the install is reported.
func (m *Manager) InstallKeyWithPassword(ctx context.Context, id string, password []byte) (VerifyResult, error) {
	return m.InstallLocalKey(ctx, id, password, "", "")
}

// InstallLocalKey accepts either a fresh password or an explicit request to
// reuse this device's credential, never both. Root modes require the pin from
// the wizard the operator saw, even if a different console rebinds the host.
func (m *Manager) InstallLocalKey(ctx context.Context, id string, password []byte, mode, pin string) (VerifyResult, error) {
	return m.installKey(ctx, id, password, mode, pin, "", nil)
}

func (m *Manager) InstallWithProfile(ctx context.Context, id, name, pin string) (VerifyResult, error) {
	if !profileName.MatchString(name) || pin == "" {
		return VerifyResult{}, fmt.Errorf("%w: choose a local SSH profile and confirm the host first", ErrInvalidInput)
	}
	return m.installKey(ctx, id, nil, "", pin, name, nil)
}

// InstallWithIdentity uses an operator-supplied identity once, only for a
// confirmed host. The managed credential is always generated separately.
func (m *Manager) InstallWithIdentity(ctx context.Context, id, pin string, key, passphrase []byte) (VerifyResult, error) {
	defer zeroBytes(key)
	defer zeroBytes(passphrase)
	if pin == "" || len(key) == 0 || len(key) > 32768 || len(passphrase) > 1024 {
		return VerifyResult{}, ErrInvalidInput
	}
	var signer ssh.Signer
	var err error
	if len(passphrase) == 0 {
		signer, err = ssh.ParsePrivateKey(key)
	} else {
		signer, err = ssh.ParsePrivateKeyWithPassphrase(key, passphrase)
	}
	if err != nil {
		return VerifyResult{}, fmt.Errorf("%w: cannot open SSH identity", ErrInvalidInput)
	}
	return m.installKey(ctx, id, nil, "", pin, "", signer)
}

func (m *Manager) installKey(ctx context.Context, id string, password []byte, mode, pin, profile string, bootstrap ssh.Signer) (VerifyResult, error) {
	defer zeroBytes(password)
	switch mode {
	case "", PasswordRemember:
	case PasswordSaved:
		if len(password) != 0 {
			return VerifyResult{}, fmt.Errorf("%w: choose one credential source", ErrInvalidInput)
		}
	default:
		return VerifyResult{}, fmt.Errorf("%w: unknown password mode", ErrInvalidInput)
	}
	if bootstrap == nil && profile == "" && mode != PasswordSaved && len(password) == 0 {
		return VerifyResult{}, fmt.Errorf("%w: a password is required", ErrInvalidInput)
	}
	if err := m.requireKeyring(); err != nil {
		failure := newFailure("credentials", "keyring_unavailable", "No usable secure system keyring is available for the device key.", domain.OnboardDevice{}, true)
		if errors.Is(err, keyring.ErrKeyringLocked) {
			failure = newFailure("credentials", "keyring_locked", "The system keyring is locked, so the device key cannot be used.", domain.OnboardDevice{}, true)
		}
		return VerifyResult{Failure: failure}, err
	}

	m.mu.Lock()
	device, err := m.load(id)
	if err != nil {
		m.mu.Unlock()
		return VerifyResult{}, err
	}
	if device.Paused {
		m.mu.Unlock()
		failure := newFailure("connection", "device_paused", "Access to this device is paused; no key installation was attempted.", device, true)
		m.audit("device_key_install", &device, domain.AuditDecisionBlocked, domain.ResultDeniedDevicePaused,
			"SSH key installation refused: access to the device is paused")
		return VerifyResult{Device: m.present(device), Failure: failure}, ErrDevicePaused
	}
	if deviceProtocol(device) != domain.ProtocolSSH {
		m.mu.Unlock()
		m.audit("device_key_install", &device, domain.AuditDecisionDenied, domain.ResultError,
			"SSH key installation refused: the device is not an SSH device")
		return VerifyResult{Device: device}, fmt.Errorf("%w: password installation is only available for SSH devices", ErrInvalidState)
	}
	if !device.Bound() || strings.TrimSpace(device.HostKeyFingerprint) == "" {
		m.mu.Unlock()
		m.audit("device_key_install", &device, domain.AuditDecisionDenied, domain.ResultError,
			"SSH key installation refused: the host key is not confirmed yet")
		return VerifyResult{Device: device}, ErrNotBound
	}
	switch device.Adoption {
	case domain.AdoptionRevoked, domain.AdoptionUnsupported:
		m.mu.Unlock()
		return VerifyResult{Device: device}, fmt.Errorf("%w: a %s device cannot install a key", ErrInvalidState, device.Adoption)
	}
	if device.Adoption == domain.AdoptionManaged && m.rotationPending(device) {
		m.mu.Unlock()
		return VerifyResult{}, ErrInvalidState
	}
	if (bootstrap != nil || profile != "") && (device.Adoption != domain.AdoptionPairable || device.SSHProfile != "" || pin != device.HostKeyFingerprint) {
		m.mu.Unlock()
		return VerifyResult{}, fmt.Errorf("%w: the local profile no longer matches the device", ErrInvalidState)
	}
	if mode != "" {
		if device.Username != "root" || pin != device.HostKeyFingerprint {
			m.mu.Unlock()
			return VerifyResult{}, fmt.Errorf("%w: a confirmed root SSH device with the same fingerprint is required", ErrInvalidState)
		}
		if mode == PasswordRemember {
			state, err := m.store.RootPasswordState(id)
			if err != nil || state != "" {
				m.mu.Unlock()
				return VerifyResult{}, fmt.Errorf("%w: forget the previous password before saving another", ErrInvalidState)
			}
		}
	}
	if strings.TrimSpace(device.PublicKey) == "" {
		m.mu.Unlock()
		return VerifyResult{Device: device}, ErrNoCredential
	}
	public, _, _, _, err := sshkeyParse(device.PublicKey)
	if err != nil {
		m.mu.Unlock()
		m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
			"SSH key installation refused: the stored public key could not be parsed")
		return VerifyResult{Device: device}, fmt.Errorf("%w: the stored public key could not be parsed", ErrInvalidState)
	}
	line := sshkey.AuthorizedKeyLine(public, device.KeyComment)
	expected := sshclient.HostKey{Algorithm: device.HostKeyAlgorithm, Fingerprint: device.HostKeyFingerprint}
	address, port, username := device.Address, device.Port, device.Username

	if m.emergencyStopActive() {
		m.mu.Unlock()
		m.audit("device_key_install", &device, domain.AuditDecisionDenied, domain.ResultError,
			"SSH key installation refused: the emergency stop is engaged")
		return VerifyResult{Device: device}, ErrEmergencyStopEngaged
	}
	opCtx, finishOp, err := m.registerOperation(ctx)
	if err != nil {
		m.mu.Unlock()
		m.audit("device_key_install", &device, domain.AuditDecisionDenied, domain.ResultError,
			"SSH key installation refused: the emergency stop is engaged")
		return VerifyResult{Device: device}, err
	}
	lease, err := m.newInstallLease(id, opCtx)
	if err != nil {
		m.mu.Unlock()
		finishOp()
		m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
			"SSH key installation refused: another operation is changing this device")
		return VerifyResult{Device: device}, err
	}
	m.mu.Unlock()

	defer func() {
		lease.finish()
		finishOp()
	}()

	if bootstrap != nil {
		// A one-time identity must never install a key whose private half
		// is missing, mismatched or borrowed from another managed account.
		if _, err := m.signer(lease.ctx, device); err != nil || sshkey.PublicKeyLine(bootstrap.PublicKey()) == device.PublicKey {
			return VerifyResult{}, ErrNoCredential
		}
		if err = m.audit("ssh_identity_use", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK, "operator supplied one-time SSH identity for key installation"); err != nil {
			return VerifyResult{}, err
		}
		if err = m.recheckInstallable(id, device); err != nil {
			return VerifyResult{}, err
		}
	}
	if profile != "" {
		if err = m.audit("ssh_profile_use", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK, "operator selected a matching local SSH profile for one key installation"); err != nil {
			return VerifyResult{}, err
		}
		_, bootstrap, err = m.profiles(device, profile)
		if err != nil {
			m.audit("device_key_install", &device, domain.AuditDecisionBlocked, domain.ResultError, "local SSH profile refused before login")
			return VerifyResult{}, fmt.Errorf("%w: the local SSH profile could not be used", ErrInvalidInput)
		}
		if err = m.recheckInstallable(id, device); err != nil {
			return VerifyResult{}, err
		}
	}
	var toRemember []byte
	if mode == PasswordSaved {
		if err = m.audit("root_credential_use", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK, "operator requested local credential reuse for restricted key installation"); err != nil {
			return VerifyResult{}, err
		}
		readCtx, stop := context.WithTimeout(lease.ctx, m.networkTimeout())
		password, err = m.savedRootPassword(readCtx, device)
		stop()
		if err != nil {
			return VerifyResult{}, err
		}
		defer zeroBytes(password)
		if err = m.recheckInstallable(id, device); err != nil {
			return VerifyResult{}, err
		}
	} else if mode == PasswordRemember {
		// Dial wipes its input as soon as the handshake is over.
		toRemember = bytes.Clone(password)
		defer zeroBytes(toRemember)
	}
	dialCtx, cancel := context.WithTimeout(lease.ctx, m.networkTimeout())
	defer cancel()
	conn, err := sshclient.Dial(dialCtx, sshclient.Config{
		Address:  address,
		Port:     port,
		Username: username,
		Password: password,
		Signer:   bootstrap,
		Expected: &expected,
		Timeout:  m.networkTimeout(),
	})
	if err != nil {
		var mismatch *sshclient.MismatchError
		if errors.As(err, &mismatch) {
			diff := HostKeyDiff{
				ExpectedAlgorithm:    mismatch.Expected.Algorithm,
				ExpectedFingerprint:  mismatch.Expected.Fingerprint,
				PresentedAlgorithm:   mismatch.Presented.Algorithm,
				PresentedFingerprint: mismatch.Presented.Fingerprint,
			}
			failure := newFailure("fingerprint", "host_key_mismatch",
				"The device presented a different host key; the SSH connection was aborted and the binding was kept.", device, true)
			m.mu.Lock()
			if current, loadErr := m.load(id); loadErr == nil {
				current.LastFailure = failure
				device = m.present(current)
				_ = m.save(current)
			}
			m.mu.Unlock()
			m.audit("device_key_install", &device, domain.AuditDecisionBlocked, domain.ResultError,
				"host key mismatch: the SSH connection was aborted and the binding was kept")
			return VerifyResult{Device: device, HostKeyMismatch: &diff, Failure: failure}, &HostKeyMismatchError{Diff: diff}
		}
		if m.emergencyStopActive() || errors.Is(err, ErrEmergencyStopEngaged) {
			m.audit("device_key_install", &device, domain.AuditDecisionDenied, domain.ResultError,
				"SSH key installation was aborted before any command ran: the emergency stop is engaged")
			return VerifyResult{Device: m.present(device), Failure: newFailure("connection", "emergency_stop", "The emergency stop is engaged; the installation was refused.", device, true)}, ErrEmergencyStopEngaged
		}
		stage := "credentials"
		if bootstrap != nil {
			// Legacy failures with "credentials" and "ssh_key_rejected"
			// are displayed as password failures, so distinguish public keys.
			stage = "connection"
		}
		failure := classifyConnectFailure(stage, device, err, false)
		if bootstrap != nil && failure.Code == "ssh_key_rejected" {
			failure.Message = "The device rejected the selected SSH identity for this account."
		}
		m.mu.Lock()
		if current, loadErr := m.load(id); loadErr == nil {
			current.LastFailure = failure
			_ = m.save(current)
			device = m.present(current)
		}
		m.mu.Unlock()
		m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
			"SSH key installation stopped before any command ran: "+failure.Code)
		return VerifyResult{Device: device, Failure: failure}, fmt.Errorf("%w: %s", ErrInvalidInput, failure.Message)
	}
	defer conn.Close()

	// A generic Linux profile is not consent to edit a router system file.
	// An unselected Dropbear root layout is ambiguous. Refuse rather than
	// leaving an orphaned key in the home directory.
	if device.SSHProfile == "" && device.Username == "root" && conn.IsDropbear() {
		m.audit("device_key_install", &device, domain.AuditDecisionBlocked, domain.ResultError,
			"automatic root installation refused for an unspecified Dropbear layout")
		return VerifyResult{Device: device}, fmt.Errorf("%w: confirm the router firmware and choose the OpenWrt profile for Dropbear root, or use a dedicated SSH account", ErrInvalidState)
	}
	if device.SSHProfile == "" {
		// Do not choose an account file from the device name. Verify its
		// layout before even reading authorized_keys.
		out, detectErr := detectSSH(dialCtx, conn, device)
		family, familyErr := observedFamily(out)
		if detectErr != nil || familyErr != nil || family != deviceOSFamily(device) {
			m.audit("device_key_install", &device, domain.AuditDecisionBlocked, domain.ResultError, "platform check failed or disagreed with the selected system; no keys written")
			failure := newFailure("connection", "platform_mismatch", "Check the selected operating system. No key was written.", device, true)
			return VerifyResult{Device: m.present(device), Failure: failure}, fmt.Errorf("%w: check the operating system before installing a key", ErrInvalidState)
		}
	}
	read, write := keyFileOperations(conn, device)
	content, readErr := read(dialCtx)
	present := true
	if readErr != nil {
		if errors.Is(readErr, sshclient.ErrOutputTooLarge) {
			m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
				"SSH key installation failed: the remote account file was too large and its read was truncated; the existing file was left untouched")
			return VerifyResult{Device: device}, fmt.Errorf("%w: the remote authorized_keys file is too large and its read was truncated; refusing to modify it", ErrInvalidState)
		}
		if errors.Is(readErr, sshclient.ErrAuthorizedKeysNotFound) {
			content = nil
			present = false
		} else {
			m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
				"SSH key installation failed while reading the remote account file; the existing file was left untouched")
			if device.SSHProfile == domain.SSHProfileOpenWrt {
				failure := classifyConnectFailure("credentials", device, errRouterKeyUnconfirmed, true)
				return VerifyResult{Device: m.present(device), Failure: failure}, fmt.Errorf("%w: the OpenWrt Dropbear layout could not be verified; no key was written", ErrInvalidState)
			}
			return VerifyResult{Device: device}, fmt.Errorf("%w: the remote account file could not be read safely", ErrInvalidState)
		}
	}
	original := append([]byte(nil), content...)
	oldSHA := ""
	if present {
		oldSHA = sshclient.AuthorizedKeysSHA256(original)
	}

	state := sshkey.InspectKey(content, public)
	if state.Unrestricted > 0 {
		m.audit("device_key_install", &device, domain.AuditDecisionDenied, domain.ResultError,
			"SSH key installation refused: authorized_keys already contains an unrestricted or differently restricted copy of the device key; remove that entry before installing")
		return VerifyResult{Device: device}, fmt.Errorf("%w: %w: authorized_keys already contains an unrestricted or differently restricted copy of the HomeTower device key; remove that entry manually before installing the restricted key", ErrInvalidState, sshkey.ErrUnrestrictedKeyPresent)
	}
	if state.Total == 0 {
		updated := appendAuthorizedLine(original, line)
		if err := m.recheckInstallable(id, device); err != nil {
			m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
				"SSH key installation aborted before writing: the device state changed")
			return VerifyResult{Device: device}, err
		}
		if m.emergencyStopActive() {
			m.audit("device_key_install", &device, domain.AuditDecisionDenied, domain.ResultError,
				"SSH key installation aborted before writing: the emergency stop is engaged")
			return VerifyResult{Device: device}, ErrEmergencyStopEngaged
		}
		if err := lease.ctx.Err(); err != nil {
			m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
				"SSH key installation aborted before writing: the operation was cancelled")
			return VerifyResult{Device: device}, err
		}
		// Durable start record before any remote write. If the audit record
		// cannot be written the install fails closed and the remote key is
		// never touched.
		startEvent := domain.AuditEvent{
			ID:            "aud-" + m.newID(),
			Time:          m.clock(),
			ClientCode:    "operator",
			DeviceCode:    device.Code,
			Action:        "device_key_install_start",
			Decision:      domain.AuditDecisionAutoAllowed,
			ResultCode:    domain.ResultOK,
			PolicyVersion: PolicyVersion,
			Note:          "durable start record: the operator authorized the write of the restricted device key; the audit contains no credential",
		}
		if err := m.store.AppendAudit(startEvent); err != nil {
			m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
				"SSH key installation aborted before writing: the durable start audit record could not be written")
			return VerifyResult{Device: device}, fmt.Errorf("%w: the durable start audit record could not be written, so the remote key was not written: %v", ErrInvalidState, err)
		}
		// Once the compare-and-swap write is dispatched, a concurrent revoke
		// waits for the write to settle instead of aborting the transport
		// mid-command: this context follows the caller and the emergency stop.
		writeCtx, cancelWrite := context.WithTimeout(opCtx, m.networkTimeout())
		err := write(writeCtx, present, oldSHA, updated)
		cancelWrite()
		if err != nil {
			auditErr := m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
				"SSH key installation failed while writing the restricted key; no remote change is confirmed")
			var base error
			if errors.Is(err, sshclient.ErrAuthorizedKeysChanged) {
				base = fmt.Errorf("%w: %w: the remote authorized_keys changed concurrently and was not overwritten", ErrInvalidState, sshclient.ErrAuthorizedKeysChanged)
			} else if m.emergencyStopActive() {
				base = ErrEmergencyStopEngaged
			} else if leaseErr := lease.ctx.Err(); leaseErr != nil {
				base = leaseErr
			} else if ctxErr := opCtx.Err(); ctxErr != nil {
				base = ctxErr
			} else {
				base = fmt.Errorf("%w: the restricted key could not be installed", ErrInvalidState)
			}
			return VerifyResult{Device: device}, combineAuditErr(base, auditErr)
		}
		readbackCtx, cancelReadback := context.WithTimeout(opCtx, m.networkTimeout())
		verify, err := read(readbackCtx)
		cancelReadback()
		if err != nil {
			auditErr := m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
				"SSH key installation failed: the rewritten remote account file could not be read back for verification")
			return VerifyResult{Device: device}, combineAuditErr(fmt.Errorf("%w: the rewritten remote account file could not be read back for verification", ErrInvalidState), auditErr)
		}
		if !bytes.Equal(verify, updated) {
			auditErr := m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
				"SSH key installation failed: the read back account file did not match the expected content; failing closed")
			return VerifyResult{Device: device}, combineAuditErr(fmt.Errorf("%w: the remote account file did not match the expected content after the rewrite; failing closed", ErrInvalidState), auditErr)
		}
		verified := sshkey.InspectKey(verify, public)
		if verified.Total == 0 || verified.Restricted != verified.Total || verified.Unrestricted > 0 {
			auditErr := m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
				"SSH key installation failed: the read back account file does not carry exactly the restricted device key")
			return VerifyResult{Device: device}, combineAuditErr(fmt.Errorf("%w: the rewritten remote account file does not carry exactly the restricted device key", ErrInvalidState), auditErr)
		}
		if err := lease.ctx.Err(); err != nil {
			auditErr := m.audit("device_key_install", &device, domain.AuditDecisionFailed, domain.ResultError,
				"the device was revoked while the key write was settling; the installation is aborted so the revocation cleanup can remove the key")
			return VerifyResult{Device: device}, combineAuditErr(err, auditErr)
		}
		if m.emergencyStopActive() {
			auditErr := m.audit("device_key_install", &device, domain.AuditDecisionDenied, domain.ResultError,
				"the emergency stop was engaged while the key write was settling; verification is aborted")
			return VerifyResult{Device: device}, combineAuditErr(ErrEmergencyStopEngaged, auditErr)
		}
	}
	_ = conn.Close()

	if err := m.audit("device_key_install", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"operator installed the restricted device key over the pinned host key; the audit contains no credential"); err != nil {
		return VerifyResult{Device: device}, fmt.Errorf("%w: the key was installed but the final audit record could not be written: %v", ErrInvalidState, err)
	}

	result, err := m.Verify(opCtx, id)
	if err != nil {
		return result, err
	}
	if result.Online && mode == PasswordRemember {
		result.RootPasswordState = m.rememberRoot(lease.ctx, device, toRemember)
	}
	return result, nil
}

// recheckInstallable verifies right before a remote write that the device is
// still the same, still bound and has not been revoked or marked unsupported.
func (m *Manager) recheckInstallable(id string, original domain.OnboardDevice) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, err := m.load(id)
	if err != nil {
		return err
	}
	if current.Adoption == domain.AdoptionRevoked || current.Adoption == domain.AdoptionUnsupported {
		return fmt.Errorf("%w: the device state changed to %s before the key could be written", ErrInvalidState, current.Adoption)
	}
	if current.Paused {
		return ErrDevicePaused
	}
	if current.Adoption != original.Adoption {
		return fmt.Errorf("%w: the device adoption state changed to %s before the key could be written", ErrInvalidState, current.Adoption)
	}
	if !current.Bound() {
		return ErrNotBound
	}
	if current.OSFamily != original.OSFamily || current.SSHProfile != original.SSHProfile || current.Username != original.Username ||
		current.Address != original.Address || current.Port != original.Port ||
		current.HostKeyAlgorithm != original.HostKeyAlgorithm ||
		current.HostKeyFingerprint != original.HostKeyFingerprint ||
		current.PublicKey != original.PublicKey ||
		current.KeyRef != original.KeyRef {
		return fmt.Errorf("%w: the device changed before the key could be written", ErrInvalidState)
	}
	return nil
}

// keyFileOperations binds both installation and revocation to the same
// persisted layout. Never search other directories on a failed read.
func keyFileOperations(conn *sshclient.Conn, device domain.OnboardDevice) (
	func(context.Context) ([]byte, error),
	func(context.Context, bool, string, []byte) error,
) {
	if device.SSHProfile == domain.SSHProfileOpenWrt {
		return conn.ReadOpenWrtKeys, conn.WriteOpenWrtKeysCAS
	}
	read, write := conn.ReadAuthorizedKeys, conn.WriteAuthorizedKeysCAS
	if deviceOSFamily(device) == domain.OSFamilyWindows {
		read, write = conn.ReadWindowsAuthorizedKeys, conn.WriteWindowsAuthorizedKeysCAS
	}
	return read, func(ctx context.Context, present bool, oldSHA string, content []byte) error {
		return write(ctx, present, oldSHA, content, len(content), sshclient.AuthorizedKeysSHA256(content))
	}
}
