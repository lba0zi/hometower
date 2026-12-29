package onboarding

import (
	"bytes"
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

var errRouterKeyUnconfirmed = errors.New("onboarding: cannot confirm the OpenWrt restricted key")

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
// Accept an exact, known system word on one line only.
func osFamilyFromUname(platform string) (domain.OSFamily, bool) {
	trimmed := strings.TrimSpace(platform)
	if strings.ContainsAny(trimmed, "\r\n\x00") || len(trimmed) > 120 {
		return "", false
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return "", false
	}
	switch fields[0] {
	case "Darwin":
		return domain.OSFamilyMacOS, true
	case "Linux":
		return domain.OSFamilyLinux, true
	case "Windows":
		return domain.OSFamilyWindows, true
	default:
		return "", false
	}
}

func (m *Manager) networkTimeout() time.Duration { return m.timeout }

// ProbeResult is what a probe observed. An observation is never a binding.
type ProbeResult struct {
	Device      domain.OnboardDevice     `json:"device"`
	Algorithm   string                   `json:"algorithm"`
	Fingerprint string                   `json:"fingerprint"`
	ObservedAt  time.Time                `json:"observedAt"`
	Failure     *domain.OperationFailure `json:"failure,omitempty"`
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
		failure := classifyConnectFailure("reachability", device, err, false)
		device = m.present(device)
		device.LastFailure = failure
		_ = m.save(device)
		m.audit("device_probe", &device, domain.AuditDecisionBlocked, domain.ResultError,
			"probe refused: no usable secure keyring")
		return ProbeResult{Device: m.present(device), Failure: failure}, err
	}
	if device.Paused {
		failure := newFailure("reachability", "device_paused", "Access to this device is paused; no probe was sent.", device, true)
		m.audit("device_probe", &device, domain.AuditDecisionBlocked, domain.ResultError,
			"probe refused: access to this device is paused")
		return ProbeResult{Device: m.present(device), Failure: failure}, ErrDevicePaused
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
		// Keep the owner's observation stable during pairing.
		lease, err := m.newInstallLease(id, ctx)
		if err != nil {
			return ProbeResult{}, err
		}
		defer lease.finish()
		var presented adbclient.HostKey
		presented, probeErr = adbclient.ProbeTLSForPin(ctx, device.Address, device.Port, device.HostKeyAlgorithm)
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
		// A failed retry invalidates a pending observation, never a trusted pin.
		if !device.Bound() {
			device.ObservedAlgorithm, device.ObservedFingerprint = "", ""
			device.ObservedAt = time.Time{}
		}
		device.Reachability = domain.ReachabilityOffline
		failure := classifyConnectFailure("reachability", device, probeErr, false)
		device.LastFailure = failure
		_ = m.save(device)
		m.audit("device_probe", &device, domain.AuditDecisionFailed, domain.ResultError, "the device did not answer the probe")
		return ProbeResult{Device: m.present(device), Failure: failure}, probeErr
	}

	device.ObservedAlgorithm = algorithm
	device.ObservedFingerprint = fingerprint
	device.ObservedAt = m.clock()
	device.LastFailure = nil
	if device.Reachability == domain.ReachabilityUnknown || device.Reachability == domain.ReachabilityOffline {
		device.Reachability = domain.ReachabilityOnline
	}
	if err := m.save(device); err != nil {
		return ProbeResult{Device: device}, err
	}
	if auditErr := m.audit("device_probe", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"host key observed; the operator must confirm it out of band"); auditErr != nil {
		return ProbeResult{Device: m.present(device), Algorithm: algorithm, Fingerprint: fingerprint, ObservedAt: device.ObservedAt}, auditErr
	}
	return ProbeResult{
		Device:      m.present(device),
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
	if device.Paused {
		return Wizard{}, ErrDevicePaused
	}
	switch device.Adoption {
	case domain.AdoptionRevoked, domain.AdoptionUnsupported:
		return Wizard{}, fmt.Errorf("%w: a %s device cannot be bound", ErrInvalidState, device.Adoption)
	}
	lease, err := m.newInstallLease(id, ctx)
	if err != nil {
		m.audit("host_key_confirm", &device, domain.AuditDecisionBlocked, domain.ResultError,
			"host key confirmation refused: another install or device mutation is in flight for this device")
		return Wizard{}, err
	}
	defer lease.finish()
	if m.rotationPending(device) {
		return Wizard{}, ErrInvalidState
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

	if device.HostKeyAlgorithm != algorithm || device.HostKeyFingerprint != fingerprint {
		if err := m.clearRootLocked(device); err != nil {
			return Wizard{}, err
		}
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

	device.LastFailure = nil
	if err := m.save(device); err != nil {
		return Wizard{}, err
	}
	wizard, wizardErr := m.wizardForDeviceLocked(device)
	if wizardErr != nil {
		return Wizard{}, wizardErr
	}
	if auditErr := m.audit("host_key_confirm", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"operator confirmed the host key; the device key was generated and stored in the secure keyring"); auditErr != nil {
		return wizard, auditErr
	}
	return wizard, nil
}

// VerifyResult is the outcome of a read-only connection.
type VerifyResult struct {
	RootPasswordState string                   `json:"rootPasswordState,omitempty"`
	Device            domain.OnboardDevice     `json:"device"`
	Online            bool                     `json:"online"`
	HostKeyMismatch   *HostKeyDiff             `json:"hostKeyMismatch,omitempty"`
	Message           string                   `json:"message,omitempty"`
	Failure           *domain.OperationFailure `json:"failure,omitempty"`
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
	if device.Protocol == domain.ProtocolADBTLS {
		// Do not allow another tab to promote a device mid-pairing.
		lease, err := m.newInstallLease(id, ctx)
		if err != nil {
			return VerifyResult{}, err
		}
		defer lease.finish()
	}
	return m.connectLocked(ctx, device, reconnect, "")
}

func (m *Manager) connectLocked(ctx context.Context, device domain.OnboardDevice, reconnect bool, want domain.OSFamily) (VerifyResult, error) {
	action := "device_verify"
	if reconnect {
		action = "device_reconnect"
	}
	if device.Paused {
		failure := newFailure("connection", "device_paused", "Access to this device is paused; no connection was attempted.", device, true)
		m.audit(action, &device, domain.AuditDecisionBlocked, domain.ResultDeniedDevicePaused,
			"connection refused: access to this device is paused")
		return VerifyResult{Device: m.present(device), Failure: failure}, ErrDevicePaused
	}
	if err := m.requireKeyring(); err != nil {
		failure := classifyConnectFailure("connection", device, err, false)
		m.audit(action, &device, domain.AuditDecisionBlocked, domain.ResultError,
			"connection refused: no usable secure keyring")
		return VerifyResult{Device: m.present(device), Failure: failure}, err
	}
	switch device.Adoption {
	case domain.AdoptionRevoked:
		m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultDeniedDeviceNotManaged,
			"connection refused: the device was revoked")
		return VerifyResult{Device: m.present(device)}, fmt.Errorf("%w: the device was revoked", ErrInvalidState)
	case domain.AdoptionUnsupported:
		return VerifyResult{Device: m.present(device)}, fmt.Errorf("%w: the device is marked unsupported", ErrInvalidState)
	case domain.AdoptionPendingVerify:
		return VerifyResult{Device: m.present(device)}, fmt.Errorf("%w: the host key is not confirmed", ErrInvalidState)
	}
	if reconnect && device.Adoption != domain.AdoptionManaged {
		return VerifyResult{Device: m.present(device)}, fmt.Errorf("%w: only a managed device can be reconnected", ErrInvalidState)
	}
	if !device.Bound() {
		return VerifyResult{Device: m.present(device)}, ErrNotBound
	}
	if m.emergencyStopActive() {
		failure := newFailure("connection", "emergency_stop", "The emergency stop is engaged; the connection was refused.", device, true)
		m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultError,
			"connection refused: the emergency stop is engaged")
		return VerifyResult{Device: m.present(device), Failure: failure}, ErrEmergencyStopEngaged
	}

	protocol := deviceProtocol(device)
	dialCtx, cancel := context.WithTimeout(ctx, m.networkTimeout())
	defer cancel()
	failVerify := func(stage, message string, cause error, commandPhase bool) (VerifyResult, error) {
		failure := classifyConnectFailure(stage, device, cause, commandPhase)
		device.LastFailure = failure
		switch failure.Code {
		case "ssh_key_rejected", "account_permission_insufficient", "probe_command_failed":
			// The port answered and reached authentication or the remote
			// command phase, so reachability succeeded even though the
			// credential or account permission check failed.
			device.Reachability = domain.ReachabilityOnline
		case "host_key_mismatch":
			device.Reachability = domain.ReachabilityOnline
		}
		_ = m.save(device)
		return VerifyResult{Device: m.present(device), Message: message, Failure: failure}, cause
	}

	var out []byte
	if isADBProtocol(protocol) {
		identity, err := m.adbIdentity(ctx, device)
		if err != nil {
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultError,
				"the device credential could not be read from the secure keyring")
			return failVerify("connection", "", err, false)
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
		if m.emergencyStopActive() {
			m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultError,
				"connection refused before the ADB dispatch: the emergency stop is engaged")
			return VerifyResult{Device: device}, ErrEmergencyStopEngaged
		}
		if protocol == domain.ProtocolADBTLS {
			conn, err = adbclient.DialTLS(dialCtx, cfg)
		} else {
			conn, err = adbclient.DialTCP(dialCtx, cfg)
		}
		if err != nil {
			if m.emergencyStopActive() {
				m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultError,
					"the emergency stop aborted the ADB verification")
				return failVerify("connection", "", ErrEmergencyStopEngaged, false)
			}
			var mismatch *adbclient.MismatchError
			if errors.As(err, &mismatch) {
				return m.hostKeyMismatch(action, &device,
					mismatch.Expected.Algorithm, mismatch.Expected.Fingerprint,
					mismatch.Presented.Algorithm, mismatch.Presented.Fingerprint)
			}
			device.Reachability = domain.ReachabilityOffline
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultDeniedDeviceOffline,
				"the device could not be reached; the binding and the credential were kept")
			return failVerify("connection", "the device could not be reached", err, false)
		}
		defer conn.Close()
		if m.emergencyStopActive() {
			m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultError,
				"the emergency stop engaged before the ADB probe dispatch")
			return failVerify("connection", "", ErrEmergencyStopEngaged, false)
		}
		out, err = conn.RunLimited(dialCtx, executor.AndroidProbeCommand, 64*1024)
		if err != nil {
			if m.emergencyStopActive() {
				m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultError,
					"the emergency stop aborted the ADB verification before it could be confirmed")
				return failVerify("connection", "", ErrEmergencyStopEngaged, true)
			}
			device.Reachability = domain.ReachabilityOffline
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultError,
				"the read-only probe command failed")
			return failVerify("connection", "the read-only probe failed", err, true)
		}
	} else {
		signer, err := m.signer(ctx, device)
		if err != nil {
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultError,
				"the device credential could not be read from the secure keyring")
			return failVerify("credentials", "", err, false)
		}

		expected := sshclient.HostKey{Algorithm: device.HostKeyAlgorithm, Fingerprint: device.HostKeyFingerprint}
		if m.emergencyStopActive() {
			m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultError,
				"connection refused before the SSH dispatch: the emergency stop is engaged")
			return failVerify("connection", "", ErrEmergencyStopEngaged, false)
		}
		conn, err := sshclient.Dial(dialCtx, sshclient.Config{
			Address:  device.Address,
			Port:     device.Port,
			Username: device.Username,
			Signer:   signer,
			Expected: &expected,
			Timeout:  m.networkTimeout(),
		})
		if err != nil {
			if m.emergencyStopActive() {
				m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultError,
					"the emergency stop aborted the SSH verification")
				return failVerify("connection", "", ErrEmergencyStopEngaged, false)
			}
			var mismatch *sshclient.MismatchError
			if errors.As(err, &mismatch) {
				// The binding is never overwritten and the device stays unusable
				// until an operator explicitly confirms the new key.
				return m.hostKeyMismatch(action, &device,
					mismatch.Expected.Algorithm, mismatch.Expected.Fingerprint,
					mismatch.Presented.Algorithm, mismatch.Presented.Fingerprint)
			}
			device.Reachability = domain.ReachabilityOffline
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultDeniedDeviceOffline,
				"the device could not be reached; the binding and the credential were kept")
			return failVerify("connection", "the device could not be reached", err, false)
		}
		defer conn.Close()

		if m.emergencyStopActive() {
			m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultError,
				"the emergency stop engaged before the SSH probe dispatch")
			return failVerify("connection", "", ErrEmergencyStopEngaged, false)
		}
		// Manual LuCI installation must preserve every restriction too.
		// Do not promote a router using a key from an unexpected location.
		if device.SSHProfile == domain.SSHProfileOpenWrt {
			contents, readErr := conn.ReadOpenWrtKeys(dialCtx)
			state := sshkey.InspectKey(contents, signer.PublicKey())
			if readErr != nil || state.Total == 0 || state.Unrestricted != 0 {
				m.audit(action, &device, domain.AuditDecisionBlocked, domain.ResultError,
					"the restricted key could not be confirmed in the OpenWrt account file")
				return failVerify("credentials", "Check the complete restricted key in the router SSH settings.", errRouterKeyUnconfirmed, true)
			}
		}
		probeDevice := device
		if want != "" {
			probeDevice.OSFamily = want
		}
		out, err = detectSSH(dialCtx, conn, probeDevice)
		if err == nil && want != "" {
			got, probeErr := observedFamily(out)
			if probeErr != nil || got != want {
				m.audit(action, &device, domain.AuditDecisionBlocked, domain.ResultError, "the verified platform did not match the requested correction")
				return VerifyResult{Device: m.present(device)}, fmt.Errorf("%w: selected platform does not match the SSH probe", ErrInvalidState)
			}
		}
		if err != nil {
			if m.emergencyStopActive() {
				m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultError,
					"the emergency stop aborted the SSH verification before it could be confirmed")
				return failVerify("connection", "", ErrEmergencyStopEngaged, true)
			}
			device.Reachability = domain.ReachabilityOffline
			m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultError,
				"the read-only probe command failed")
			return failVerify("connection", "the read-only probe failed", err, true)
		}
	}

	// Re-check the emergency stop and the operation context immediately
	// before the managed state transition is persisted. A stop that fired
	// while the probe was in flight must never leave the device managed.
	if m.emergencyStopActive() {
		m.audit(action, &device, domain.AuditDecisionDenied, domain.ResultError,
			"verification aborted by the emergency stop; the device was not marked managed")
		return failVerify("connection", "", ErrEmergencyStopEngaged, false)
	}
	if err := ctx.Err(); err != nil {
		m.audit(action, &device, domain.AuditDecisionFailed, domain.ResultError,
			"verification was cancelled before the managed state was saved")
		return failVerify("connection", "", err, false)
	}
	device.Adoption = domain.AdoptionManaged
	device.Reachability = domain.ReachabilityOnline
	device.LastFailure = nil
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
	if auditErr := m.audit(action, &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"read-only verification succeeded against the pinned host key"); auditErr != nil {
		return VerifyResult{Device: m.present(device), Online: true, Message: "read-only verification succeeded"}, auditErr
	}
	return VerifyResult{Device: m.present(device), Online: true, Message: "read-only verification succeeded"}, nil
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
	failure := newFailure("fingerprint", "host_key_mismatch",
		"The device presented a different host key; the connection was aborted and the binding was kept.", *device, true)
	device.LastFailure = failure
	device.Reachability = domain.ReachabilityOnline
	_ = m.save(*device)
	m.audit(action, device, domain.AuditDecisionBlocked, domain.ResultError,
		"host key mismatch: the connection was aborted and the binding was kept")
	return VerifyResult{Device: m.present(*device), HostKeyMismatch: &diff, Failure: failure},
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
	defer zeroBytes(secret)
	identity, err := adbclient.ParseIdentity(device.ID, secret)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoCredential, err)
	}
	return identity, nil
}

func (m *Manager) signer(ctx context.Context, device domain.OnboardDevice) (ssh.Signer, error) {
	if !deviceKeyRef(device.ID, device.KeyRef) || device.PublicKey == "" {
		return nil, ErrNoCredential
	}
	secret, err := m.keyring.Get(ctx, device.KeyRef)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(secret)
	signer, err := sshkey.ParsePrivate(secret)
	if err != nil {
		return nil, err
	}
	if sshkey.PublicKeyLine(signer.PublicKey()) != device.PublicKey {
		return nil, ErrNoCredential
	}
	return signer, nil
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
	if deviceProtocol(device) == domain.ProtocolSSH {
		if !deviceKeyRef(device.ID, device.KeyRef) {
			return ErrCredentialDeleteFailed
		}
		r, err := m.rotationState(ctx, device)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrCredentialDeleteFailed, err)
		}
		if r != nil {
			other := r.To
			if device.KeyRef == r.To {
				other = r.From
			}
			for _, ref := range []string{other, rotationRef(device.ID)} {
				if err = m.keyring.Delete(ctx, ref); err != nil && !errors.Is(err, keyring.ErrSecretNotFound) {
					return fmt.Errorf("%w: %w", ErrCredentialDeleteFailed, err)
				}
			}
		}
	}
	if err := m.keyring.Delete(ctx, device.KeyRef); err != nil && !errors.Is(err, keyring.ErrSecretNotFound) {
		return fmt.Errorf("%w: %w", ErrCredentialDeleteFailed, err)
	}
	return nil
}

const approvalCleanupPendingNote = "local authorization is revoked, but open approvals could not be canceled because the ledger write failed; local access stays refused and approval cleanup stays pending"

// retryRevokedApprovalCleanupLocked cancels any remaining open approvals or
// pending proposals bound to a revoked device. The caller holds m.mu.
func (m *Manager) retryRevokedApprovalCleanupLocked(device *domain.OnboardDevice, now time.Time) error {
	if device == nil || device.Adoption != domain.AdoptionRevoked {
		return nil
	}
	if _, _, err := m.store.CancelDeviceApprovalsAndProposals(device.ID, now); err != nil {
		device.CleanupNote = approvalCleanupPendingNote
		_ = m.save(*device)
		return err
	}
	return nil
}

// Revoke removes the local authorization of a device immediately and then
// tries to remove exactly the device key from the remote account.
//
// The order matters: the device is marked revoked and every pending or unused
// approval is voided before any network work, so a failure during cleanup can
// never leave local access open.
func (m *Manager) Revoke(ctx context.Context, id string) (result RevokeResult, resultErr error) {
	m.mu.Lock()
	device, err := m.load(id)
	if err != nil {
		m.mu.Unlock()
		return RevokeResult{}, err
	}
	// Local revocation takes priority. Clean up the separate root entry even
	// if remote cleanup or approval cancellation fails. All paths below
	// release m.mu and drain registered installs before this deferred call.
	defer func() {
		if device.Adoption != domain.AdoptionRevoked {
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if err := m.clearRootLocked(device); err != nil {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if device.Adoption == domain.AdoptionRevoked {
		pending := device.RemoteCleanupPending
		if err := m.retryRevokedApprovalCleanupLocked(&device, m.clock()); err != nil {
			m.mu.Unlock()
			return RevokeResult{Device: device, RemoteCleanupPending: pending, Detail: device.CleanupNote}, err
		}
		pending = device.RemoteCleanupPending
		m.mu.Unlock()
		return RevokeResult{Device: device, RemoteCleanupPending: pending, Detail: "already revoked"}, nil
	}

	device.Adoption = domain.AdoptionRevoked
	device.RemoteCleanupPending = true
	device.CleanupNote = "remote cleanup has not been confirmed yet"
	now := m.clock()
	device.UpdatedAt = now
	// Persist the durable local denial first in its own transaction. A
	// downstream approval-cleanup fault can then never roll the device back
	// to managed, so every subsequent call stays refused.
	if err := m.store.SaveDevice(device); err != nil {
		m.mu.Unlock()
		if current, loadErr := m.store.Device(id); loadErr == nil {
			device = current
		}
		return RevokeResult{Device: device}, err
	}
	// The revoked state is saved while still holding the manager lock, so the
	// barrier and every in-flight install registered under the same lock are
	// ordered unambiguously: either an install was already registered and is
	// cancelled and awaited below, or it will load the revoked device and
	// refuse to start.
	leases := m.beginRevokeInstalls(device.ID)
	voided, _, cancelErr := m.store.CancelDeviceApprovalsAndProposals(device.ID, now)
	if cancelErr != nil {
		device.CleanupNote = approvalCleanupPendingNote
		saveErr := m.save(device)
		m.mu.Unlock()
		defer m.endRevokeInstalls(device.ID)
		waitInstallLeases(leases)
		auditErr := m.audit("device_revoke", &device, domain.AuditDecisionBlocked, domain.ResultError,
			"local authorization revoked, but open approvals could not be canceled; local access stays refused and approval cleanup stays pending")
		resultErr := combineAuditErr(cancelErr, auditErr)
		if saveErr != nil {
			resultErr = fmt.Errorf("%w (saving the cleanup note also failed: %v)", resultErr, saveErr)
		}
		return RevokeResult{Device: device, RemoteCleanupPending: true, Detail: device.CleanupNote}, resultErr
	}
	m.mu.Unlock()
	defer m.endRevokeInstalls(device.ID)

	var auditErr error
	trackAudit := func(err error) {
		if err != nil && auditErr == nil {
			auditErr = err
		}
	}
	trackAudit(m.audit("device_revoke", &device, domain.AuditDecisionBlocked, domain.ResultOK,
		"local authorization removed first; every unused approval was voided"))

	// Cancel every in-flight key installation for this device and wait until
	// its remote write settled before reading or cleaning up the account file.
	waitInstallLeases(leases)

	m.mu.Lock()
	defer m.mu.Unlock()
	if latest, loadErr := m.load(id); loadErr == nil {
		device = latest
	} else {
		return RevokeResult{Device: device}, loadErr
	}

	if isADBProtocol(deviceProtocol(device)) {
		if err := m.deleteCredential(ctx, device); err != nil {
			device.CleanupNote = "the local ADB credential could not be deleted from the secure keyring; " + androidCleanupNote
			if saveErr := m.save(device); saveErr != nil {
				return RevokeResult{Device: device, RemoteCleanupPending: true, VoidedApprovals: voided}, combineAuditErr(saveErr, auditErr)
			}
			trackAudit(m.audit("device_revoke_cleanup", &device, domain.AuditDecisionFailed, domain.ResultError,
				"the local ADB credential could not be deleted; the cleanup stays pending"))
			return RevokeResult{
				Device:               device,
				RemoteCleanupPending: true,
				Detail:               device.CleanupNote,
				VoidedApprovals:      voided,
			}, combineAuditErr(err, auditErr)
		}
		device.RemoteCleanupPending = true
		device.CleanupNote = androidCleanupNote
		device.CleanupVerification = domain.CleanupVerificationNone
		if err := m.save(device); err != nil {
			return RevokeResult{Device: device}, combineAuditErr(err, auditErr)
		}
		trackAudit(m.audit("device_revoke_cleanup", &device, domain.AuditDecisionBlocked, domain.ResultOK,
			"remote cleanup pending: Android does not allow a client to delete its own ADB authorization remotely; the operator must revoke the host in Developer Options"))
		return RevokeResult{
			Device:               device,
			RemoteCleanupPending: true,
			Detail:               androidCleanupNote,
			VoidedApprovals:      voided,
		}, combineAuditErr(nil, auditErr)
	}

	detail, cleaned := m.tryRemoteCleanup(ctx, device)
	if cleaned {
		if err := m.deleteCredential(ctx, device); err != nil {
			// The remote key is gone, but the private key is still in the
			// keyring. The device stays pending so the deletion can be
			// retried, and nothing claims a deletion that did not happen.
			device.CleanupNote = "the remote key was removed, but the local credential could not be deleted from the secure keyring"
			if saveErr := m.save(device); saveErr != nil {
				return RevokeResult{Device: device, RemoteCleanupPending: true, VoidedApprovals: voided}, combineAuditErr(saveErr, auditErr)
			}
			trackAudit(m.audit("device_revoke_cleanup", &device, domain.AuditDecisionFailed, domain.ResultError,
				"the remote key was removed, but the local credential could not be deleted; the cleanup stays pending"))
			return RevokeResult{
				Device:               device,
				RemoteCleanupPending: true,
				Detail:               device.CleanupNote,
				VoidedApprovals:      voided,
			}, combineAuditErr(err, auditErr)
		}
		device.RemoteCleanupPending = false
		device.CleanupNote = ""
		device.CleanupVerification = domain.CleanupVerificationRemote
		if err := m.save(device); err != nil {
			return RevokeResult{Device: device}, combineAuditErr(err, auditErr)
		}
		trackAudit(m.audit("device_revoke_cleanup", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
			"the device key was removed from the remote account, the removal was read back and the local credential was deleted"))
		return RevokeResult{
			Device:              device,
			Cleaned:             true,
			VoidedApprovals:     voided,
			Detail:              "remote key removed",
			CleanupVerification: domain.CleanupVerificationRemote,
		}, combineAuditErr(nil, auditErr)
	}

	device.CleanupNote = detail
	if err := m.save(device); err != nil {
		return RevokeResult{Device: device}, combineAuditErr(err, auditErr)
	}
	trackAudit(m.audit("device_revoke_cleanup", &device, domain.AuditDecisionBlocked, domain.ResultOK,
		"remote cleanup pending: the device key may still be installed remotely"))
	return RevokeResult{
		Device:               device,
		RemoteCleanupPending: true,
		Detail:               detail,
		VoidedApprovals:      voided,
	}, combineAuditErr(nil, auditErr)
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
	if err := m.retryRevokedApprovalCleanupLocked(&device, m.clock()); err != nil {
		return RevokeResult{Device: device, RemoteCleanupPending: device.RemoteCleanupPending, Detail: device.CleanupNote}, err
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
	if err := m.retryRevokedApprovalCleanupLocked(&device, m.clock()); err != nil {
		return RevokeResult{Device: device, RemoteCleanupPending: device.RemoteCleanupPending, Detail: device.CleanupNote}, err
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
	r, err := m.rotationState(ctx, device)
	if err != nil {
		return "cannot verify the pending rotation state", false
	}
	if r != nil {
		if m.removeRotatingKeys(ctx, device, r) {
			return "", true
		}
		return "rotation interrupted; confirm removal of both device keys", false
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

	read, writeCAS := keyFileOperations(conn, device)

	content, err := read(dialCtx)
	present := true
	if err != nil {
		if errors.Is(err, sshclient.ErrAuthorizedKeysNotFound) {
			if device.Username == "root" && conn.IsDropbear() {
				return "Dropbear accepted the device key but the expected key file is absent; confirm its location manually", false
			}
			// The account file does not exist, so the device key cannot be
			// installed there either.
			return "", true
		}
		present = false
		if errors.Is(err, sshclient.ErrOutputTooLarge) {
			return "the remote account file is too large and its read was truncated; refusing to edit it", false
		}
		return "the remote account file could not be read", false
	}
	oldSHA := ""
	if present {
		oldSHA = sshclient.AuthorizedKeysSHA256(content)
	}
	updated, removed, err := sshkey.RemoveLine(content, public)
	if err != nil {
		return "the remote account file could not be processed", false
	}
	if removed == 0 {
		if device.Username == "root" && conn.IsDropbear() {
			return "Dropbear accepted the device key but the expected key entry was not found; check the router", false
		}
		return "", true
	}
	if err := writeCAS(dialCtx, present, oldSHA, updated); err != nil {
		if errors.Is(err, sshclient.ErrAuthorizedKeysChanged) {
			return "the remote account file changed concurrently while removing the device key; the cleanup stays pending", false
		}
		return "the remote account file could not be rewritten", false
	}
	// The removal only counts once the account file, read back from the
	// device, no longer carries the device key and matches the exact expected
	// content with every unrelated line preserved.
	verify, err := read(dialCtx)
	if err != nil {
		if errors.Is(err, sshclient.ErrAuthorizedKeysNotFound) {
			return "the rewritten account file disappeared during verification", false
		}
		if errors.Is(err, sshclient.ErrOutputTooLarge) {
			return "the rewritten account file read was truncated; refusing to confirm the cleanup", false
		}
		return "the rewritten account file could not be read back", false
	}
	if sshkey.HasLine(verify, public) {
		return "the device key is still present in the remote account after the rewrite", false
	}
	if !bytes.Equal(verify, updated) {
		return "the rewritten account file did not match the expected content after the rewrite", false
	}
	return "", true
}
