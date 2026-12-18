package onboarding

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/adbclient"
	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/sshkey"
	"golang.org/x/crypto/ssh"
)

// probeCommand is the only command a verification runs. It is read-only.
const probeCommand = "uname -srm"

// windowsProbeCommand is the only command a verification runs against a
// Windows device. It is read-only and fixed: it prints the Windows version and
// the processor architecture, with the output encoding forced to UTF-8 so the
// answer parses the same way on every Windows edition.
const windowsProbeCommand = "powershell -NoProfile -NonInteractive -Command \"[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); $o=Get-CimInstance Win32_OperatingSystem; Write-Output ('Windows ' + $o.Version + ' ' + $env:PROCESSOR_ARCHITECTURE)\""

// AndroidProbeCommand is the single fixed read-only probe of an Android
// device. It prints the Android release and the product model on separate
// lines and is the only command verification runs.
const AndroidProbeCommand = executor.AndroidProbeCommand

// probeCommandFor returns the fixed read-only probe of a device family.
func probeCommandFor(device domain.OnboardDevice) string {
	switch deviceOSFamily(device) {
	case domain.OSFamilyWindows:
		return windowsProbeCommand
	case domain.OSFamilyAndroid:
		return AndroidProbeCommand
	default:
		return probeCommand
	}
}

// androidCleanupNote is the honest explanation left on a revoked Android
// device: Android offers no protocol for a client to delete its own ADB
// authorization from the device.
const androidCleanupNote = "Android does not allow a client to delete its own ADB authorization remotely; revoke this host in Android Developer Options and then confirm the cleanup"

func sshkeyParse(line string) (ssh.PublicKey, string, []string, []byte, error) {
	return ssh.ParseAuthorizedKey([]byte(line))
}

// osFamilyFromUname reads the OS family out of a "uname -srm" answer.
//
// Only the two families this milestone can inspect are recognized; anything
// else reports false, so the caller keeps whatever it already knew.
func osFamilyFromUname(platform string) (domain.OSFamily, bool) {
	trimmed := strings.TrimSpace(platform)
	switch {
	case strings.HasPrefix(trimmed, "Darwin"):
		return domain.OSFamilyMacOS, true
	case strings.HasPrefix(trimmed, "Linux"):
		return domain.OSFamilyLinux, true
	case strings.HasPrefix(trimmed, "Windows"):
		return domain.OSFamilyWindows, true
	default:
		return "", false
	}
}

func (m *Manager) networkTimeout() time.Duration { return m.timeout }

// ProbeResult is what a probe observed. An observation is never a binding.
type ProbeResult struct {
	Device      domain.OnboardDevice `json:"device"`
	Algorithm   string               `json:"algorithm"`
	Fingerprint string               `json:"fingerprint"`
	ObservedAt  time.Time            `json:"observedAt"`
}

// Probe contacts the device, records the presented host key and returns it
// for the operator to confirm out of band.
//
// Nothing is bound, nothing is authenticated and no command runs.
func (m *Manager) Probe(ctx context.Context, id string) (ProbeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.load(id)
	if err != nil {
		return ProbeResult{}, err
	}
	if err := m.requireKeyring(); err != nil {
		m.audit("device_probe", &device, domain.AuditDecisionBlocked, domain.ResultError,
			"probe refused: no usable secure keyring")
		return ProbeResult{Device: device}, err
	}
	switch device.Adoption {
	case domain.AdoptionRevoked, domain.AdoptionUnsupported:
		return ProbeResult{Device: device}, fmt.Errorf("%w: a %s device is not probed", ErrInvalidState, device.Adoption)
	}

	ctx, cancel := context.WithTimeout(ctx, m.networkTimeout())
	defer cancel()

	var algorithm, fingerprint string
	var probeErr error
	switch deviceProtocol(device) {
	case domain.ProtocolADBTLS:
		var presented adbclient.HostKey
		presented, probeErr = adbclient.ProbeTLS(ctx, device.Address, device.Port)
		algorithm, fingerprint = presented.Algorithm, presented.Fingerprint
	case domain.ProtocolADBTCP:
		var presented adbclient.HostKey
		presented, probeErr = adbclient.ProbeTCP(ctx, device.Address, device.Port)
		algorithm, fingerprint = presented.Algorithm, presented.Fingerprint
	default:
		var presented sshclient.HostKey
		presented, probeErr = sshclient.Probe(ctx, sshclient.Config{
			Address:  device.Address,
			Port:     device.Port,
			Username: device.Username,
			Timeout:  m.networkTimeout(),
		})
		algorithm, fingerprint = presented.Algorithm, presented.Fingerprint
	}
	if probeErr != nil {
		device.Reachability = domain.ReachabilityOffline
		_ = m.save(device)
		m.audit("device_probe", &device, domain.AuditDecisionFailed, domain.ResultError, "the device did not answer the probe")
		return ProbeResult{Device: device}, probeErr
	}

	device.ObservedAlgorithm = algorithm
	device.ObservedFingerprint = fingerprint
	device.ObservedAt = m.clock()
	if device.Reachability == domain.ReachabilityUnknown {
		device.Reachability = domain.ReachabilityOnline
	}
	if err := m.save(device); err != nil {
		return ProbeResult{Device: device}, err
	}
	m.audit("device_probe", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"host key observed; the operator must confirm it out of band")
	return ProbeResult{
		Device:      device,
		Algorithm:   algorithm,
		Fingerprint: fingerprint,
		ObservedAt:  device.ObservedAt,
	}, nil
}

// ConfirmHostKey binds the host key an operator confirmed and makes the device
// pairable.
//
// The confirmed algorithm and fingerprint must be exactly the ones the last
// probe observed, so a binding can never be created for a key HomeTower has not
// seen. The device key is generated here and stored in the system keyring.
func (m *Manager) ConfirmHostKey(ctx context.Context, id, algorithm, fingerprint string) (Wizard, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.load(id)
	if err != nil {
		return Wizard{}, err
	}
	if err := m.requireKeyring(); err != nil {
		m.audit("host_key_confirm", &device, domain.AuditDecisionBlocked, domain.ResultError,
			"confirmation refused: no usable secure keyring")
		return Wizard{}, err
	}
	switch device.Adoption {
	case domain.AdoptionRevoked, domain.AdoptionUnsupported:
		return Wizard{}, fmt.Errorf("%w: a %s device cannot be bound", ErrInvalidState, device.Adoption)
	}
	if device.ObservedFingerprint == "" {
		return Wizard{}, ErrNotObserved
	}
	if strings.TrimSpace(fingerprint) == "" || strings.TrimSpace(algorithm) == "" {
		return Wizard{}, fmt.Errorf("%w: the algorithm and the fingerprint are required", ErrInvalidInput)
	}
	if device.ObservedFingerprint != fingerprint || device.ObservedAlgorithm != algorithm {
		m.audit("host_key_confirm", &device, domain.AuditDecisionDenied, domain.ResultDeniedNotAuthorized,
			"the confirmed host key is not the one that was observed")
		return Wizard{}, ErrObservationMismatch
	}

	device.HostKeyAlgorithm = algorithm
	device.HostKeyFingerprint = fingerprint
	device.HostKeyConfirmedAt = m.clock()
	device.Adoption = domain.AdoptionPairable

	if device.KeyRef == "" {
		ref := keyring.DeviceRef(device.ID)
		if isADBProtocol(deviceProtocol(device)) {
			identity, err := adbclient.GenerateIdentity(device.ID)
			if err != nil {
				return Wizard{}, err
			}
			encoded, err := adbclient.MarshalPrivate(identity)
			if err != nil {
				return Wizard{}, err
			}
			if err := m.keyring.Put(ctx, ref, encoded); err != nil {
				m.audit("host_key_confirm", &device, domain.AuditDecisionFailed, domain.ResultError,
					"the device credential could not be stored in the secure keyring")
				return Wizard{}, err
			}
			device.KeyRef = ref
			device.PublicKey = identity.PublicKeyLine
			device.KeyComment = identity.KeyComment
		} else {
			pair, err := sshkey.Generate()
			if err != nil {
				return Wizard{}, err
			}
			encoded, err := sshkey.MarshalPrivate(pair)
			if err != nil {
				return Wizard{}, err
			}
			if err := m.keyring.Put(ctx, ref, encoded); err != nil {
				m.audit("host_key_confirm", &device, domain.AuditDecisionFailed, domain.ResultError,
					"the device credential could not be stored in the secure keyring")
				return Wizard{}, err
			}
			device.KeyRef = ref
			device.PublicKey = sshkey.PublicKeyLine(pair.Public)
			device.KeyComment = sshkey.Comment(device.ID)
		}
	}

	if err := m.save(device); err != nil {
		return Wizard{}, err
	}
	m.audit("host_key_confirm", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"operator confirmed the host key; the device key was generated and stored in the secure keyring")
	return wizardFor(device)
}

// VerifyResult is the outcome of a read-only connection.
type VerifyResult struct {
	Device          domain.OnboardDevice `json:"device"`
	Online          bool                 `json:"online"`
	HostKeyMismatch *HostKeyDiff         `json:"hostKeyMismatch,omitempty"`
	Message         string               `json:"message,omitempty"`
}

// Verify performs the read-only takeover verification of a pairable device.
func (m *Manager) Verify(ctx context.Context, id string) (VerifyResult, error) {
	return m.connect(ctx, id, false)
}

// Reconnect re-checks a managed device: it verifies the pinned host key again
// and refreshes the online state.
func (m *Manager) Reconnect(ctx context.Context, id string) (VerifyResult, error) {
	return m.connect(ctx, id, true)
}

func (m *Manager) connect(ctx context.Context, id string, reconnect bool) (VerifyResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.load(id)
	if err != nil {
		return VerifyResult{}, err
	}
	action := "device_verify"
	if reconnect {
		action = "device_reconnect"
	}
	if err := m.requireKeyring(); err != nil {
		m.audit(action, &device, domain.AuditDecisionBlocked, domain.ResultError,
			"connection refused: no usable secure keyring")
		return VerifyResult{Device: device}, err
	}
	switch device.Adoption {
	case domain.AdoptionRevoked:
		m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultDeniedDeviceNotManaged,
			"connection refused: the device was revoked")
		return VerifyResult{Device: device}, fmt.Errorf("%w: the device was revoked", ErrInvalidState)
	case domain.AdoptionUnsupported:
		return VerifyResult{Device: device}, fmt.Errorf("%w: the device is marked unsupported", ErrInvalidState)
	case domain.AdoptionPendingVerify:
		return VerifyResult{Device: device}, fmt.Errorf("%w: the host key is not confirmed", ErrInvalidState)
	}
	if reconnect && device.Adoption != domain.AdoptionManaged {
		return VerifyResult{Device: device}, fmt.Errorf("%w: only a managed device can be reconnected", ErrInvalidState)
	}
	if !device.Bound() {
		return VerifyResult{Device: device}, ErrNotBound
	}

	protocol := deviceProtocol(device)
	dialCtx, cancel := context.WithTimeout(ctx, m.networkTimeout())
	defer cancel()

	var out []byte
	if isADBProtocol(protocol) {
		identity, err := m.adbIdentity(ctx, device)
		if err != nil {
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultError,
				"the device credential could not be read from the secure keyring")
			return VerifyResult{Device: device}, err
		}
		expected := adbclient.HostKey{Algorithm: device.HostKeyAlgorithm, Fingerprint: device.HostKeyFingerprint}
		cfg := adbclient.Config{
			Address:  device.Address,
			Port:     device.Port,
			Identity: identity,
			Expected: &expected,
			Timeout:  m.networkTimeout(),
		}
		var conn *adbclient.Conn
		if protocol == domain.ProtocolADBTLS {
			conn, err = adbclient.DialTLS(dialCtx, cfg)
		} else {
			conn, err = adbclient.DialTCP(dialCtx, cfg)
		}
		if err != nil {
			var mismatch *adbclient.MismatchError
			if errors.As(err, &mismatch) {
				return m.hostKeyMismatch(action, &device,
					mismatch.Expected.Algorithm, mismatch.Expected.Fingerprint,
					mismatch.Presented.Algorithm, mismatch.Presented.Fingerprint)
			}
			device.Reachability = domain.ReachabilityOffline
			_ = m.save(device)
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultDeniedDeviceOffline,
				"the device could not be reached; the binding and the credential were kept")
			return VerifyResult{Device: device, Message: "the device could not be reached"}, err
		}
		defer conn.Close()
		out, err = conn.RunLimited(dialCtx, executor.AndroidProbeCommand, 64*1024)
		if err != nil {
			device.Reachability = domain.ReachabilityOffline
			_ = m.save(device)
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultError,
				"the read-only probe command failed")
			return VerifyResult{Device: device, Message: "the read-only probe failed"}, err
		}
	} else {
		signer, err := m.signer(ctx, device)
		if err != nil {
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultError,
				"the device credential could not be read from the secure keyring")
			return VerifyResult{Device: device}, err
		}

		expected := sshclient.HostKey{Algorithm: device.HostKeyAlgorithm, Fingerprint: device.HostKeyFingerprint}
		conn, err := sshclient.Dial(dialCtx, sshclient.Config{
			Address:  device.Address,
			Port:     device.Port,
			Username: device.Username,
			Signer:   signer,
			Expected: &expected,
			Timeout:  m.networkTimeout(),
		})
		if err != nil {
			var mismatch *sshclient.MismatchError
			if errors.As(err, &mismatch) {
				// The binding is never overwritten and the device stays unusable
				// until an operator explicitly confirms the new key.
				return m.hostKeyMismatch(action, &device,
					mismatch.Expected.Algorithm, mismatch.Expected.Fingerprint,
					mismatch.Presented.Algorithm, mismatch.Presented.Fingerprint)
			}
			device.Reachability = domain.ReachabilityOffline
			_ = m.save(device)
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultDeniedDeviceOffline,
				"the device could not be reached; the binding and the credential were kept")
			return VerifyResult{Device: device, Message: "the device could not be reached"}, err
		}
		defer conn.Close()

		out, err = conn.Run(dialCtx, probeCommandFor(device), nil)
		if err != nil {
			device.Reachability = domain.ReachabilityOffline
			_ = m.save(device)
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultError,
				"the read-only probe command failed")
			return VerifyResult{Device: device, Message: "the read-only probe failed"}, err
		}
	}

	device.Adoption = domain.AdoptionManaged
	device.Reachability = domain.ReachabilityOnline
	device.LastSeen = m.clock()
	if isADBProtocol(protocol) {
		if platform := androidPlatform(out); platform != "" {
			device.Platform = platform
		}
		device.OSFamily = domain.OSFamilyAndroid
	} else if platform := strings.TrimSpace(string(out)); platform != "" {
		if len(platform) > 120 {
			platform = platform[:120]
		}
		device.Platform = platform
		// The read-only probe answer is the only source of the OS family. An
		// answer HomeTower does not recognize leaves the recorded family alone
		// rather than guessing which fixed command belongs to the device.
		if family, ok := osFamilyFromUname(platform); ok {
			device.OSFamily = family
		}
	}
	if device.Protocol == "" {
		device.Protocol = domain.ProtocolSSH
	}
	if err := m.save(device); err != nil {
		return VerifyResult{Device: device}, err
	}
	m.audit(action, &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"read-only verification succeeded against the pinned host key")
	return VerifyResult{Device: device, Online: true, Message: "read-only verification succeeded"}, nil
}

// hostKeyMismatch records a refused connection and returns the structured
// difference without overwriting the confirmed binding.
func (m *Manager) hostKeyMismatch(action string, device *domain.OnboardDevice, expectedAlgorithm, expectedFingerprint, presentedAlgorithm, presentedFingerprint string) (VerifyResult, error) {
	diff := HostKeyDiff{
		ExpectedAlgorithm:    expectedAlgorithm,
		ExpectedFingerprint:  expectedFingerprint,
		PresentedAlgorithm:   presentedAlgorithm,
		PresentedFingerprint: presentedFingerprint,
	}
	m.audit(action, device, domain.AuditDecisionBlocked, domain.ResultError,
		"host key mismatch: the connection was aborted and the binding was kept")
	return VerifyResult{Device: *device, HostKeyMismatch: &diff},
		&HostKeyMismatchError{Diff: diff}
}

// androidPlatform turns the fixed Android probe answer into the bounded
// platform label recorded on the device.
func androidPlatform(out []byte) string {
	lines := make([]string, 0, 2)
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" {
			continue
		}
		lines = append(lines, line)
		if len(lines) == 2 {
			break
		}
	}
	if len(lines) == 0 {
		return ""
	}
	release := audit.SanitizeText(lines[0])
	model := ""
	if len(lines) > 1 {
		model = audit.SanitizeText(lines[1])
	}
	platform := "Android"
	if release != "" {
		platform += " " + release
	}
	if model != "" {
		platform += " (" + model + ")"
	}
	platform = audit.SanitizeText(platform)
	if len(platform) > 120 {
		platform = platform[:120]
	}
	return strings.TrimSpace(platform)
}

func (m *Manager) adbIdentity(ctx context.Context, device domain.OnboardDevice) (*adbclient.Identity, error) {
	if device.KeyRef == "" {
		return nil, ErrNoCredential
	}
	secret, err := m.keyring.Get(ctx, device.KeyRef)
	if err != nil {
		return nil, err
	}
	identity, err := adbclient.ParseIdentity(device.ID, secret)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoCredential, err)
	}
	return identity, nil
}

func (m *Manager) signer(ctx context.Context, device domain.OnboardDevice) (ssh.Signer, error) {
	if device.KeyRef == "" {
		return nil, ErrNoCredential
	}
	secret, err := m.keyring.Get(ctx, device.KeyRef)
	if err != nil {
		return nil, err
	}
	return sshkey.ParsePrivate(secret)
}

// RevokeResult is the outcome of a revocation.
type RevokeResult struct {
	Device               domain.OnboardDevice `json:"device"`
	RemoteCleanupPending bool                 `json:"remoteCleanupPending"`
	Cleaned              bool                 `json:"cleaned"`
	Detail               string               `json:"detail,omitempty"`
	VoidedApprovals      int                  `json:"voidedApprovals"`
	// CleanupVerification tells whether HomeTower verified the removal itself
	// (remote_verified) or an operator declared it (operator_declared).
	CleanupVerification domain.CleanupVerification `json:"cleanupVerification,omitempty"`
}

// deleteCredential removes the private key of a device from the secure
// keyring.
//
// A ref that holds nothing is an idempotent success. Every other failure is
// returned, so a locked or unavailable keyring can never be mistaken for a
// deleted credential.
func (m *Manager) deleteCredential(ctx context.Context, device domain.OnboardDevice) error {
	if device.KeyRef == "" {
		return nil
	}
	if err := m.keyring.Delete(ctx, device.KeyRef); err != nil && !errors.Is(err, keyring.ErrSecretNotFound) {
		return fmt.Errorf("%w: %w", ErrCredentialDeleteFailed, err)
	}
	return nil
}

// Revoke removes the local authorization of a device immediately and then
// tries to remove exactly the device key from the remote account.
//
// The order matters: the device is marked revoked and every pending or unused
// approval is voided before any network work, so a failure during cleanup can
// never leave local access open.
func (m *Manager) Revoke(ctx context.Context, id string) (RevokeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.load(id)
	if err != nil {
		return RevokeResult{}, err
	}
	if device.Adoption == domain.AdoptionRevoked {
		return RevokeResult{Device: device, RemoteCleanupPending: device.RemoteCleanupPending, Detail: "already revoked"}, nil
	}

	device.Adoption = domain.AdoptionRevoked
	device.RemoteCleanupPending = true
	device.CleanupNote = "remote cleanup has not been confirmed yet"
	voided := m.voidApprovals(device.ID)
	if err := m.save(device); err != nil {
		return RevokeResult{Device: device}, err
	}
	m.audit("device_revoke", &device, domain.AuditDecisionBlocked, domain.ResultOK,
		"local authorization removed first; every unused approval was voided")

	if isADBProtocol(deviceProtocol(device)) {
		if err := m.deleteCredential(ctx, device); err != nil {
			device.CleanupNote = "the local ADB credential could not be deleted from the secure keyring; " + androidCleanupNote
			if saveErr := m.save(device); saveErr != nil {
				return RevokeResult{Device: device, RemoteCleanupPending: true, VoidedApprovals: voided}, saveErr
			}
			m.audit("device_revoke_cleanup", &device, domain.AuditDecisionFailed, domain.ResultError,
				"the local ADB credential could not be deleted; the cleanup stays pending")
			return RevokeResult{
				Device:               device,
				RemoteCleanupPending: true,
				Detail:               device.CleanupNote,
				VoidedApprovals:      voided,
			}, err
		}
		device.RemoteCleanupPending = true
		device.CleanupNote = androidCleanupNote
		device.CleanupVerification = domain.CleanupVerificationNone
		if err := m.save(device); err != nil {
			return RevokeResult{Device: device}, err
		}
		m.audit("device_revoke_cleanup", &device, domain.AuditDecisionBlocked, domain.ResultOK,
			"remote cleanup pending: Android does not allow a client to delete its own ADB authorization remotely; the operator must revoke the host in Developer Options")
		return RevokeResult{
			Device:               device,
			RemoteCleanupPending: true,
			Detail:               androidCleanupNote,
			VoidedApprovals:      voided,
		}, nil
	}

	detail, cleaned := m.tryRemoteCleanup(ctx, device)
	if cleaned {
		if err := m.deleteCredential(ctx, device); err != nil {
			// The remote key is gone, but the private key is still in the
			// keyring. The device stays pending so the deletion can be
			// retried, and nothing claims a deletion that did not happen.
			device.CleanupNote = "the remote key was removed, but the local credential could not be deleted from the secure keyring"
			if saveErr := m.save(device); saveErr != nil {
				return RevokeResult{Device: device, RemoteCleanupPending: true, VoidedApprovals: voided}, saveErr
			}
			m.audit("device_revoke_cleanup", &device, domain.AuditDecisionFailed, domain.ResultError,
				"the remote key was removed, but the local credential could not be deleted; the cleanup stays pending")
			return RevokeResult{
				Device:               device,
				RemoteCleanupPending: true,
				Detail:               device.CleanupNote,
				VoidedApprovals:      voided,
			}, err
		}
		device.RemoteCleanupPending = false
		device.CleanupNote = ""
		device.CleanupVerification = domain.CleanupVerificationRemote
		if err := m.save(device); err != nil {
			return RevokeResult{Device: device}, err
		}
		m.audit("device_revoke_cleanup", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
			"the device key was removed from the remote account, the removal was read back and the local credential was deleted")
		return RevokeResult{
			Device:              device,
			Cleaned:             true,
			VoidedApprovals:     voided,
			Detail:              "remote key removed",
			CleanupVerification: domain.CleanupVerificationRemote,
		}, nil
	}

	device.CleanupNote = detail
	if err := m.save(device); err != nil {
		return RevokeResult{Device: device}, err
	}
	m.audit("device_revoke_cleanup", &device, domain.AuditDecisionBlocked, domain.ResultOK,
		"remote cleanup pending: the device key may still be installed remotely")
	return RevokeResult{
		Device:               device,
		RemoteCleanupPending: true,
		Detail:               detail,
		VoidedApprovals:      voided,
	}, nil
}

// ReviewCleanup retries the remote cleanup of a revoked device.
//
// Local access stays refused the whole time. Only a confirmed removal of the
// device key clears the pending state.
func (m *Manager) ReviewCleanup(ctx context.Context, id string) (RevokeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.load(id)
	if err != nil {
		return RevokeResult{}, err
	}
	if device.Adoption != domain.AdoptionRevoked {
		return RevokeResult{Device: device}, fmt.Errorf("%w: only a revoked device has a cleanup to review", ErrInvalidState)
	}
	if !device.RemoteCleanupPending {
		return RevokeResult{
			Device:              device,
			Cleaned:             true,
			Detail:              "no cleanup is pending",
			CleanupVerification: device.CleanupVerification,
		}, nil
	}

	if isADBProtocol(deviceProtocol(device)) {
		if err := m.deleteCredential(ctx, device); err != nil {
			device.CleanupNote = "the local ADB credential could not be deleted from the secure keyring; " + androidCleanupNote
			_ = m.save(device)
			m.audit("device_cleanup_review", &device, domain.AuditDecisionFailed, domain.ResultError,
				"the local ADB credential could not be deleted; the cleanup stays pending")
			return RevokeResult{Device: device, RemoteCleanupPending: true, Detail: device.CleanupNote}, err
		}
		device.CleanupNote = androidCleanupNote
		_ = m.save(device)
		m.audit("device_cleanup_review", &device, domain.AuditDecisionBlocked, domain.ResultError,
			"remote cleanup still pending: Android does not allow a client to delete its own ADB authorization remotely; the operator must revoke the host in Developer Options and confirm the cleanup")
		return RevokeResult{Device: device, RemoteCleanupPending: true, Detail: androidCleanupNote}, nil
	}

	detail, cleaned := m.tryRemoteCleanup(ctx, device)
	if !cleaned {
		device.CleanupNote = detail
		_ = m.save(device)
		m.audit("device_cleanup_review", &device, domain.AuditDecisionBlocked, domain.ResultError,
			"remote cleanup still pending")
		return RevokeResult{Device: device, RemoteCleanupPending: true, Detail: detail}, nil
	}

	if err := m.deleteCredential(ctx, device); err != nil {
		device.CleanupNote = "the remote key was removed, but the local credential could not be deleted from the secure keyring"
		if saveErr := m.save(device); saveErr != nil {
			return RevokeResult{Device: device, RemoteCleanupPending: true}, saveErr
		}
		m.audit("device_cleanup_review", &device, domain.AuditDecisionFailed, domain.ResultError,
			"the remote key was removed, but the local credential could not be deleted; the cleanup stays pending")
		return RevokeResult{Device: device, RemoteCleanupPending: true, Detail: device.CleanupNote}, err
	}

	device.RemoteCleanupPending = false
	device.CleanupNote = ""
	device.CleanupVerification = domain.CleanupVerificationRemote
	if err := m.save(device); err != nil {
		return RevokeResult{Device: device}, err
	}
	m.audit("device_cleanup_review", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"remote cleanup confirmed by reading the account file back; the local credential was deleted")
	return RevokeResult{
		Device:              device,
		Cleaned:             true,
		Detail:              "remote key removed",
		CleanupVerification: domain.CleanupVerificationRemote,
	}, nil
}

// ConfirmManualCleanup records that an operator removed the device key by
// hand and verified it.
//
// This is the only way to clear a pending cleanup for a device that is gone or
// whose account was deleted, and it is deliberately marked as an operator
// claim: the record carries operator_declared, never remote_verified.
//
// The local private key is deleted first. When that fails the confirmation is
// refused, so an operator claim can never leave a usable credential behind.
func (m *Manager) ConfirmManualCleanup(ctx context.Context, id, note string) (RevokeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.load(id)
	if err != nil {
		return RevokeResult{}, err
	}
	if device.Adoption != domain.AdoptionRevoked {
		return RevokeResult{Device: device}, fmt.Errorf("%w: only a revoked device has a cleanup to confirm", ErrInvalidState)
	}
	if !device.RemoteCleanupPending {
		return RevokeResult{
			Device:              device,
			Cleaned:             true,
			Detail:              "no cleanup is pending",
			CleanupVerification: device.CleanupVerification,
		}, nil
	}
	note = strings.TrimSpace(note)
	if note == "" {
		return RevokeResult{Device: device}, fmt.Errorf("%w: a short note about the manual removal is required", ErrInvalidInput)
	}
	if len(note) > 200 {
		note = note[:200]
	}

	// The claim is only accepted once the private key is really gone.
	if err := m.deleteCredential(ctx, device); err != nil {
		device.CleanupNote = "the manual removal cannot be confirmed: the local credential could not be deleted from the secure keyring"
		if saveErr := m.save(device); saveErr != nil {
			return RevokeResult{Device: device, RemoteCleanupPending: true}, saveErr
		}
		m.audit("device_cleanup_manual", &device, domain.AuditDecisionFailed, domain.ResultError,
			"the manual removal was refused: the local credential could not be deleted; the cleanup stays pending")
		return RevokeResult{Device: device, RemoteCleanupPending: true, Detail: device.CleanupNote}, err
	}

	device.RemoteCleanupPending = false
	device.CleanupNote = "operator confirmed the manual removal: " + note
	device.CleanupVerification = domain.CleanupVerificationOperator
	if err := m.save(device); err != nil {
		return RevokeResult{Device: device}, err
	}
	m.audit("device_cleanup_manual", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"operator declared the manual removal of the remote key; the local credential was deleted; the removal is operator_declared, not machine verified")
	return RevokeResult{
		Device:              device,
		Cleaned:             true,
		Detail:              "manual removal confirmed",
		CleanupVerification: domain.CleanupVerificationOperator,
	}, nil
}

// tryRemoteCleanup removes exactly the device key from the remote account.
//
// It reports whether the removal is confirmed. A failure never deletes the
// local credential, so the retry stays possible.
func (m *Manager) tryRemoteCleanup(ctx context.Context, device domain.OnboardDevice) (string, bool) {
	if isADBProtocol(deviceProtocol(device)) {
		return androidCleanupNote, false
	}
	if device.KeyRef == "" || device.PublicKey == "" {
		return "", true
	}
	if !device.Bound() {
		return "no confirmed host key binding, so the remote key cannot be verified", false
	}
	if err := m.requireKeyring(); err != nil {
		return err.Error(), false
	}
	signer, err := m.signer(ctx, device)
	if err != nil {
		return "the device credential could not be read from the secure keyring", false
	}
	public, _, _, _, err := sshkeyParse(device.PublicKey)
	if err != nil {
		return "the stored public key could not be parsed", false
	}

	expected := sshclient.HostKey{Algorithm: device.HostKeyAlgorithm, Fingerprint: device.HostKeyFingerprint}
	dialCtx, cancel := context.WithTimeout(ctx, m.networkTimeout())
	defer cancel()

	conn, err := sshclient.Dial(dialCtx, sshclient.Config{
		Address:  device.Address,
		Port:     device.Port,
		Username: device.Username,
		Signer:   signer,
		Expected: &expected,
		Timeout:  m.networkTimeout(),
	})
	if err != nil {
		var mismatch *sshclient.MismatchError
		if errors.As(err, &mismatch) {
			return "the remote presented a different host key, so the cleanup was refused", false
		}
		return "the device could not be reached, or it no longer accepts the device credential", false
	}
	defer conn.Close()

	// A Windows OpenSSH target is read and rewritten with its own fixed
	// PowerShell commands; the POSIX commands stay untouched for every
	// other family.
	read := conn.ReadAuthorizedKeys
	write := conn.WriteAuthorizedKeys
	if deviceOSFamily(device) == domain.OSFamilyWindows {
		read = conn.ReadWindowsAuthorizedKeys
		write = conn.WriteWindowsAuthorizedKeys
	}

	content, err := read(dialCtx)
	if err != nil {
		return "the remote account file could not be read", false
	}
	updated, removed, err := sshkey.RemoveLine(content, public)
	if err != nil {
		return "the remote account file could not be processed", false
	}
	if removed == 0 {
		return "", true
	}
	if err := write(dialCtx, updated); err != nil {
		return "the remote account file could not be rewritten", false
	}
	// The removal only counts once the account file, read back from the
	// device, no longer carries the device key. A rewrite that was accepted
	// but not applied is never reported as a cleanup.
	verify, err := read(dialCtx)
	if err != nil {
		return "the rewritten account file could not be read back", false
	}
	if sshkey.HasLine(verify, public) {
		return "the device key is still present in the remote account after the rewrite", false
	}
	return "", true
}
