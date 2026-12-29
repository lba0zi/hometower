package onboarding

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/store"
)

// M1 errors for pause/resume, metadata and explicit removal.
var (
	ErrDevicePaused = errors.New("onboarding: access to this device is paused")
	ErrNotRemovable = errors.New("onboarding: the device cannot be removed in its current state")
	ErrLeadNotFound = errors.New("onboarding: discovery lead not found")
)

// deriveCredentialStatus reports whether the per-device key can be used. It
// never returns or logs key material.
func (m *Manager) deriveCredentialStatus(device domain.OnboardDevice) domain.CredentialStatus {
	if device.KeyRef == "" {
		if device.Adoption == domain.AdoptionRevoked {
			return domain.CredentialRevoked
		}
		return domain.CredentialNone
	}
	status := m.keyring.Status()
	if !status.Available {
		return domain.CredentialKeyringUnavailable
	}
	if status.Locked {
		return domain.CredentialKeyringLocked
	}
	if _, err := m.keyring.Get(context.Background(), device.KeyRef); err != nil {
		if errors.Is(err, keyring.ErrSecretNotFound) {
			if device.Adoption == domain.AdoptionRevoked {
				return domain.CredentialRevoked
			}
			return domain.CredentialMissing
		}
		return domain.CredentialKeyringUnavailable
	}
	if device.Adoption == domain.AdoptionRevoked {
		return domain.CredentialRevoked
	}
	return domain.CredentialStored
}

// Builds through 87d6b3a used ssh_key_rejected for both handshakes.
// The installer ran in credentials, while actual public-key authentication
// ran in connection. Correct the view without rewriting historical records.
func displayedFailure(device domain.OnboardDevice) *domain.OperationFailure {
	f := device.LastFailure
	if f != nil && f.Code == "ssh_key_rejected" && f.Stage == "credentials" && deviceProtocol(device) == domain.ProtocolSSH {
		return passwordLoginFailure(device)
	}
	return f
}

func passwordLoginFailure(device domain.OnboardDevice) *domain.OperationFailure {
	return newFailure("credentials", "ssh_password_rejected", "SSH password login failed before any public key was written.", device, true)
}

func (m *Manager) present(device domain.OnboardDevice) domain.OnboardDevice {
	device.LastFailure = displayedFailure(device)
	device.CredentialStatus = m.deriveCredentialStatus(device)
	return device
}

// DeviceDetail is the operator view of one device: derived state, onboarding
// wizard, per-client grants and recent redacted operation history.
type DeviceDetail struct {
	Device             domain.OnboardDevice    `json:"device"`
	Wizard             Wizard                  `json:"wizard"`
	Grants             []domain.AgentGrant     `json:"grants"`
	Events             []domain.AuditEvent     `json:"events"`
	AuthorizationState string                  `json:"authorizationState"`
	CredentialStatus   domain.CredentialStatus `json:"credentialStatus"`
}

// hasCurrentAccess keeps the operator status aligned with the read gate
// without dropping expired rules from the editable history.
func (m *Manager) hasCurrentAccess(grant domain.AgentGrant) bool {
	if grant.Revoked {
		return false
	}
	p, _ := m.store.DevicePolicy(grant.DeviceID)
	now := m.clock()
	for _, a := range grant.Actions {
		if a == domain.ActionServiceHealth && len(p.AllowedServices) == 0 {
			continue
		}
		if allowed, _, _ := grant.ReadSummary(a, p, now); allowed {
			return true
		}
	}
	return false
}

// DeviceDetail returns the integrated view of one device.
func (m *Manager) DeviceDetail(id string) (DeviceDetail, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, err := m.load(id)
	if err != nil {
		return DeviceDetail{}, err
	}
	device = m.present(device)
	wizard, err := m.wizardForDeviceLocked(device)
	if err != nil {
		return DeviceDetail{}, err
	}
	grants, err := m.store.Grants()
	if err != nil {
		return DeviceDetail{}, err
	}
	deviceGrants := make([]domain.AgentGrant, 0, 2)
	authorized := false
	for _, grant := range grants {
		if grant.DeviceID != device.ID {
			continue
		}
		deviceGrants = append(deviceGrants, grant)
		if m.hasCurrentAccess(grant) {
			authorized = true
		}
	}
	allEvents, err := m.store.AuditEvents(500)
	if err != nil {
		return DeviceDetail{}, err
	}
	events := make([]domain.AuditEvent, 0, 24)
	for index := len(allEvents) - 1; index >= 0 && len(events) < 40; index-- {
		if allEvents[index].DeviceCode == device.Code {
			events = append(events, allEvents[index])
		}
	}
	authState := "none"
	if authorized {
		authState = "authorized"
	}
	return DeviceDetail{
		Device:             device,
		Wizard:             wizard,
		Grants:             deviceGrants,
		Events:             events,
		AuthorizationState: authState,
		CredentialStatus:   device.CredentialStatus,
	}, nil
}

// failureNextStep returns a platform specific executable next step for a
// failed onboarding or connection step.
func failureNextStep(code string, device domain.OnboardDevice) string {
	if device.SSHProfile == domain.SSHProfileOpenWrt {
		switch code {
		case "ssh_password_rejected":
			return "Check this router's root SSH password and whether SSH permits root password login. You can also add the full restricted public key in SSH Keys."
		case "ssh_unreachable", "connection_timeout":
			return "Check LAN SSH access and the configured Dropbear port in System > Administration."
		case "ssh_key_rejected", "account_permission_insufficient", "probe_command_failed", "router_key_unconfirmed":
			return "Check the router firmware, the root account and the complete restricted public key in LuCI SSH Keys. Keep password login disabled if it is key-only."
		}
	}
	family := deviceOSFamily(device)
	switch code {
	case "ssh_password_rejected":
		return "Check the SSH account and its password. If password login is disabled, install the restricted public key manually."
	case "ssh_password_unavailable":
		return "Use the manual public key option. Do not disable additional authentication requirements."
	case "keyring_locked":
		return "Unlock your system keyring or credential manager, then retry."
	case "keyring_unavailable":
		return "Make a secure system keyring available (no plaintext fallback exists), then retry."
	case "emergency_stop":
		return "Release the emergency stop in the local console, then retry."
	case "device_paused":
		return "Resume access for this device in the local console, then retry."
	case "credential_missing":
		return "Probe and confirm the host key again to generate a new device key, then install its public key."
	case "host_key_mismatch":
		return "Compare the presented fingerprint with the device in person. If it really changed, probe again and confirm the new key explicitly; the old binding is kept until then."
	case "ssh_key_rejected":
		switch family {
		case domain.OSFamilyWindows:
			return "Confirm the restricted local account is not in Administrators and that C:\\Users\\<account>\\.ssh\\authorized_keys contains the device key with an owner/SYSTEM-only ACL (icacls)."
		case domain.OSFamilyMacOS:
			return "Confirm the restricted local macOS account is allowed to log in over SSH and that ~/.ssh is 0700 and ~/.ssh/authorized_keys is 0600 with the HomeTower key line."
		case domain.OSFamilyAndroid:
			return "On the Android device open Developer Options -> Wireless Debugging and pair or trust this host again."
		default:
			return "Confirm the restricted account is not root, that the username is correct, and that ~/.ssh is 0700 and ~/.ssh/authorized_keys is 0600 with the HomeTower key line."
		}
	case "account_permission_insufficient":
		switch family {
		case domain.OSFamilyWindows:
			return "Use a dedicated non-administrator local account and check that PowerShell and the OpenSSH server are enabled and permitted by policy."
		case domain.OSFamilyMacOS:
			return "Check that the restricted macOS account has a usable login shell and is allowed to run the fixed read-only probe command."
		case domain.OSFamilyAndroid:
			return "Re-authorize USB debugging on the device and confirm the restricted ADB shell can run the read-only probe."
		default:
			return "Give the restricted account a working login shell (nologin or a restricted shell refuses the read-only probe) and ensure it is not locked."
		}
	case "probe_command_failed":
		return "Sign in interactively once as the restricted account and confirm it has a working shell and the required read-only tools."
	case "ssh_unreachable":
		switch family {
		case domain.OSFamilyWindows:
			if deviceProtocol(device) == domain.ProtocolSSH {
				return "On Windows install the OpenSSH Server optional feature, start sshd and allow inbound TCP port 22 on the private firewall profile; confirm the address and port."
			}
			return "Confirm the device is on the same local network and that the wireless debugging port shown on the device is still current."
		case domain.OSFamilyMacOS:
			if deviceProtocol(device) == domain.ProtocolSSH {
				return "On macOS open System Settings -> General -> Sharing and turn Remote Login on; confirm the address and port."
			}
			return "Confirm the device is on the same local network and that the wireless debugging port shown on the device is still current."
		case domain.OSFamilyAndroid:
			return "Enable Developer Options -> Wireless Debugging on the device and enter the current wireless debugging port shown on its screen."
		default:
			return "Confirm the address and port, then start or install the SSH server on the device (for example systemctl status ssh)."
		}
	case "connection_timeout":
		return "Confirm the device is powered on and on the same local network, check the address and port, and retry."
	default:
		return "Check the device state in the local console, fix the reported problem, then retry this step."
	}
}

func outcomeForFailure(code string) domain.OperationOutcome {
	switch code {
	case "connection_timeout":
		return domain.OutcomeTimeout
	case "host_key_mismatch":
		return domain.OutcomeConflict
	case "ssh_unreachable":
		return domain.OutcomeDisconnected
	case "emergency_stop", "device_paused", "ssh_key_rejected", "ssh_password_rejected", "ssh_password_unavailable", "account_permission_insufficient":
		return domain.OutcomeDenied
	default:
		return domain.OutcomeFailed
	}
}

func newFailure(stage, code, message string, device domain.OnboardDevice, retryable bool) *domain.OperationFailure {
	return &domain.OperationFailure{
		Code:      code,
		Stage:     stage,
		Message:   message,
		NextStep:  failureNextStep(code, device),
		Outcome:   outcomeForFailure(code),
		Retryable: retryable,
	}
}

// classifyConnectFailure maps a transport error to the stable failure
// vocabulary without copying raw remote output or credentials into a message.
func classifyConnectFailure(stage string, device domain.OnboardDevice, err error, commandPhase bool) *domain.OperationFailure {
	switch {
	case errors.Is(err, sshclient.ErrPasswordRejected):
		return passwordLoginFailure(device)
	case errors.Is(err, sshclient.ErrPasswordUnavailable):
		return newFailure(stage, "ssh_password_unavailable", "This SSH server did not offer a supported password login. No key was written.", device, false)
	case errors.Is(err, errRouterKeyUnconfirmed):
		return newFailure(stage, "router_key_unconfirmed", "Could not confirm the restricted key in the OpenWrt SSH key list.", device, true)
	case errors.Is(err, ErrDevicePaused):
		return newFailure(stage, "device_paused", "Access to this device is paused; no connection was attempted.", device, true)
	case errors.Is(err, ErrEmergencyStopEngaged):
		return newFailure(stage, "emergency_stop", "The emergency stop is engaged; the operation was refused.", device, true)
	case errors.Is(err, keyring.ErrKeyringLocked):
		return newFailure(stage, "keyring_locked", "The system keyring is locked, so the device key cannot be used.", device, true)
	case errors.Is(err, keyring.ErrKeyringUnavailable):
		return newFailure(stage, "keyring_unavailable", "No secure system keyring is available for the device key.", device, true)
	case errors.Is(err, ErrNoCredential), errors.Is(err, keyring.ErrSecretNotFound):
		return newFailure(stage, "credential_missing", "The stored device key is missing from the secure keyring; the binding was kept.", device, true)
	case errors.Is(err, ErrHostKeyMismatch):
		return newFailure(stage, "host_key_mismatch", "The device presented a different host key; the connection was aborted and the binding was kept.", device, true)
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "unable to authenticate") ||
		strings.Contains(text, "public key rejected") ||
		strings.Contains(text, "no supported methods"):
		if stage == "credentials" && !commandPhase && deviceProtocol(device) == domain.ProtocolSSH {
			return passwordLoginFailure(device)
		}
		return newFailure(stage, "ssh_key_rejected", "The device rejected the stored SSH key for this account.", device, true)
	case strings.Contains(text, "host key mismatch") || strings.Contains(text, "different host key") ||
		strings.Contains(text, "certificate mismatch"):
		return newFailure(stage, "host_key_mismatch", "The device presented a different host key; the connection was aborted and the binding was kept.", device, true)
	case commandPhase && (strings.Contains(text, "permission") || strings.Contains(text, "denied") ||
		strings.Contains(text, "not accessible") || strings.Contains(text, "unsupported command") ||
		strings.Contains(text, "command failed") || strings.Contains(text, "probe failed")):
		return newFailure(stage, "account_permission_insufficient", "The restricted account could not run the fixed read-only probe.", device, true)
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(text, "timeout") || strings.Contains(text, "deadline exceeded"):
		return newFailure(stage, "connection_timeout", "The connection timed out before the device answered.", device, true)
	case strings.Contains(text, "dial") || strings.Contains(text, "connection refused") ||
		strings.Contains(text, "no route") || strings.Contains(text, "network is unreachable") ||
		strings.Contains(text, "connection reset") || strings.Contains(text, "eof") ||
		strings.Contains(text, "connect failed"):
		return newFailure(stage, "ssh_unreachable", "The device port did not answer; the address or port may be wrong or the service may be stopped.", device, true)
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return newFailure(stage, "ssh_unreachable", "The device port did not answer; the address or port may be wrong or the service may be stopped.", device, true)
	}
	if commandPhase {
		return newFailure(stage, "probe_command_failed", "The read-only probe command failed on the device.", device, true)
	}
	return newFailure(stage, "ssh_unreachable", "The device could not be reached.", device, true)
}

// setFailure records the last failure on a device and keeps the binding and
// credential untouched.
func (m *Manager) setFailure(device *domain.OnboardDevice, failure *domain.OperationFailure) {
	device.LastFailure = failure
	_ = m.save(*device)
}

func (m *Manager) clearFailure(device *domain.OnboardDevice) {
	device.LastFailure = nil
}

// wizardForDeviceLocked fills the wizard with explicit five-step state that
// can be resumed after an interruption and with the latest failure guidance.
func (m *Manager) wizardForDeviceLocked(device domain.OnboardDevice) (Wizard, error) {
	var wizard Wizard
	var err error
	if strings.TrimSpace(device.PublicKey) != "" {
		wizard, err = wizardFor(device)
		if err != nil {
			return Wizard{}, err
		}
	} else {
		protocol := deviceProtocol(device)
		wizard = Wizard{
			DeviceID:           device.ID,
			Code:               device.Code,
			Alias:              device.Alias,
			Address:            device.Address,
			Port:               device.Port,
			Username:           device.Username,
			OSFamily:           string(deviceOSFamily(device)),
			Protocol:           string(protocol),
			HostKeyAlgorithm:   device.HostKeyAlgorithm,
			HostKeyFingerprint: device.HostKeyFingerprint,
			VerifySteps: []string{
				"Probe the host key and compare the fingerprint with the device over a trusted channel before confirming it.",
				"After confirmation, install the restricted public key in the dedicated account.",
				"Run the read-only connection verification.",
				"Authorize each MCP client separately in the local console before any agent call.",
			},
		}
	}
	credentialStatus := m.deriveCredentialStatus(device)
	authorized := false
	if grants, grantErr := m.store.Grants(); grantErr == nil {
		for _, grant := range grants {
			if grant.DeviceID == device.ID && m.hasCurrentAccess(grant) {
				authorized = true
				break
			}
		}
	}
	sshReachable := device.Reachability == domain.ReachabilityOnline ||
		(device.Reachability == domain.ReachabilityUnknown && device.ObservedFingerprint != "")
	fingerprintVerified := device.Bound()
	connectionVerified := device.Adoption == domain.AdoptionManaged
	if device.Adoption == domain.AdoptionRevoked || device.Adoption == domain.AdoptionUnsupported {
		sshReachable = device.Reachability == domain.ReachabilityOnline
	}

	steps := make([]domain.WizardStep, 0, 5)
	step := func(key, status, detail string) {
		steps = append(steps, domain.WizardStep{Key: key, Status: status, Detail: detail})
	}
	switch {
	case sshReachable:
		step(domain.StepSSHReachable, "done", "The endpoint answered the host key probe.")
	case device.Reachability == domain.ReachabilityOffline:
		step(domain.StepSSHReachable, "blocked", "The endpoint did not answer the last probe.")
	default:
		step(domain.StepSSHReachable, "current", "Probe the address and port to check reachability.")
	}
	switch {
	case device.ObservedFingerprint != "" && device.Bound() && device.ObservedFingerprint != device.HostKeyFingerprint:
		step(domain.StepFingerprintVerified, "blocked", "The presented host key differs from the confirmed binding.")
	case fingerprintVerified:
		step(domain.StepFingerprintVerified, "done", "The host key fingerprint was confirmed out of band.")
	case device.ObservedFingerprint != "":
		step(domain.StepFingerprintVerified, "current", "Compare the observed fingerprint and confirm it explicitly.")
	default:
		step(domain.StepFingerprintVerified, "pending", "No host key has been observed yet.")
	}
	switch {
	case device.Protocol == domain.ProtocolADBTLS && connectionVerified:
		step(domain.StepAccountKey, "done", "The device accepted the isolated ADB key.")
	case device.Protocol == domain.ProtocolADBTLS && fingerprintVerified && credentialStatus == domain.CredentialStored:
		step(domain.StepAccountKey, "current", "Use the temporary pairing port and code on Android, then verify the connection.")
	case connectionVerified:
		step(domain.StepAccountKey, "done", "The restricted account key is installed and verified.")
	case fingerprintVerified && credentialStatus == domain.CredentialStored:
		step(domain.StepAccountKey, "current", "A device key was generated; install its restricted public key in the dedicated account.")
	case fingerprintVerified && credentialStatus == domain.CredentialMissing:
		step(domain.StepAccountKey, "blocked", "The device key is missing from the secure keyring.")
	case fingerprintVerified:
		step(domain.StepAccountKey, "current", "Confirm the account and generate the restricted key.")
	default:
		step(domain.StepAccountKey, "pending", "Confirm the host key first to generate the device key.")
	}
	switch {
	case connectionVerified:
		step(domain.StepConnectionVerified, "done", "The pinned read-only connection verification succeeded.")
	case device.LastFailure != nil && (device.LastFailure.Stage == "credentials" || device.LastFailure.Stage == "connection" || device.LastFailure.Stage == "verification"):
		step(domain.StepConnectionVerified, "blocked", device.LastFailure.Message)
	case fingerprintVerified:
		step(domain.StepConnectionVerified, "current", "Verify the read-only connection against the pinned host key.")
	default:
		step(domain.StepConnectionVerified, "pending", "Available after the host key is confirmed.")
	}
	switch {
	case authorized:
		step(domain.StepAuthorization, "done", "At least one MCP client is authorized for this device.")
	case connectionVerified:
		step(domain.StepAuthorization, "current", "Grant explicit per-client permissions in the console; no agent can see the device without a grant.")
	default:
		step(domain.StepAuthorization, "pending", "Authorize MCP clients only after the connection is verified.")
	}

	current := domain.StepAuthorization
	for _, item := range steps {
		if item.Status != "done" {
			current = item.Key
			break
		}
	}
	if device.Username == "root" && deviceProtocol(device) == domain.ProtocolSSH {
		wizard.RootPasswordState, err = m.store.RootPasswordState(device.ID)
		if err != nil {
			return Wizard{}, err
		}
	}
	wizard.SSHProfile = device.SSHProfile
	wizard.Steps = steps
	wizard.CurrentStep = current
	wizard.Failure = displayedFailure(device)
	wizard.SSHReachable = sshReachable
	wizard.FingerprintVerified = fingerprintVerified
	wizard.ConnectionVerified = connectionVerified
	wizard.CredentialStatus = credentialStatus
	wizard.AuthorizationState = "none"
	if authorized {
		wizard.AuthorizationState = "authorized"
	}
	wizard.EntryModes = []string{"manual", "agent"}
	wizard.ResumeAvailable = device.Adoption == domain.AdoptionPendingVerify ||
		device.Adoption == domain.AdoptionPairable
	wizard.Paused = device.Paused
	return wizard, nil
}

// UpdateMetadata changes the operator alias or display group without touching
// identity, binding or grants.
func (m *Manager) UpdateMetadata(id, alias, group string) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, err := m.load(id)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	if device.Adoption == domain.AdoptionRevoked {
		return device, fmt.Errorf("%w: a revoked device cannot be renamed", ErrInvalidState)
	}
	alias = strings.TrimSpace(alias)
	group = strings.TrimSpace(group)
	if alias == "" {
		return device, fmt.Errorf("%w: an alias is required", ErrInvalidInput)
	}
	if len([]rune(alias)) > 120 || len([]rune(group)) > 80 {
		return device, fmt.Errorf("%w: the alias or group is too long", ErrInvalidInput)
	}
	device.Alias = alias
	device.Group = group
	if err := m.save(device); err != nil {
		return device, err
	}
	if auditErr := m.audit("device_metadata", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"operator updated the device alias or group"); auditErr != nil {
		return device, auditErr
	}
	return m.present(device), nil
}

// PauseAccess pauses access to a device without revoking its binding or key.
// Every open approval for the device is canceled immediately.
func (m *Manager) PauseAccess(id, reason string) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, err := m.load(id)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	if device.Adoption == domain.AdoptionRevoked || device.Adoption == domain.AdoptionUnsupported {
		return device, fmt.Errorf("%w: a %s device cannot be paused", ErrInvalidState, device.Adoption)
	}
	if device.Paused {
		return m.present(device), nil
	}
	now := m.clock()
	device.Paused = true
	device.PausedAt = now
	if err := m.save(device); err != nil {
		return device, err
	}
	if device.Protocol == domain.ProtocolADBTLS {
		// Drop any open pairing exchange, including a blocked network read.
		m.opsMu.Lock()
		for lease := range m.installs[device.ID] {
			lease.cancel()
		}
		m.opsMu.Unlock()
	}
	voided, _ := m.store.CancelOpenApprovals(device.ID, "", now)
	note := "operator paused access to the device; the binding and credential were kept"
	if strings.TrimSpace(reason) != "" {
		note = fmt.Sprintf("operator paused access to the device (%s); %d approval(s) were voided; the binding and credential were kept", sanitizeShortReason(reason), voided)
	}
	if auditErr := m.audit("device_pause", &device, domain.AuditDecisionBlocked, domain.ResultOK, note); auditErr != nil {
		return device, auditErr
	}
	return m.present(device), nil
}

// ResumeAccess re-enables a paused device. It never restores voided approvals.
func (m *Manager) ResumeAccess(id string) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, err := m.load(id)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	if device.Adoption == domain.AdoptionRevoked || device.Adoption == domain.AdoptionUnsupported {
		return device, fmt.Errorf("%w: a %s device cannot be resumed", ErrInvalidState, device.Adoption)
	}
	if !device.Paused {
		return m.present(device), nil
	}
	device.Paused = false
	device.PausedAt = time.Time{}
	if err := m.save(device); err != nil {
		return device, err
	}
	if auditErr := m.audit("device_resume", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"operator resumed access to the device; previously voided approvals stay void"); auditErr != nil {
		return device, auditErr
	}
	return m.present(device), nil
}

func sanitizeShortReason(reason string) string {
	trimmed := strings.TrimSpace(reason)
	if len([]rune(trimmed)) > 120 {
		trimmed = string([]rune(trimmed)[:120])
	}
	return trimmed
}

// RemoveDevice deletes a retired device entry from the local ledger. An
// active device must be revoked first; a revoked device must have no pending
// remote cleanup.
func (m *Manager) RemoveDevice(id string) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, err := m.load(id)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	removable := false
	switch device.Adoption {
	case domain.AdoptionRevoked:
		if device.RemoteCleanupPending {
			return device, fmt.Errorf("%w: remote cleanup is still pending", ErrNotRemovable)
		}
		removable = true
	case domain.AdoptionUnsupported, domain.AdoptionPendingVerify:
		if device.KeyRef != "" || device.PublicKey != "" || device.Bound() {
			return device, fmt.Errorf("%w: revoke the device before removing it", ErrNotRemovable)
		}
		removable = true
	}
	if !removable {
		return device, fmt.Errorf("%w: revoke the device before removing it", ErrNotRemovable)
	}
	now := m.clock()
	_, _, _ = m.store.CancelDeviceApprovalsAndProposals(device.ID, now)
	if err := m.clearRootLocked(device); err != nil {
		return device, err
	}
	if err := m.store.DeleteDevice(device.ID); err != nil {
		return device, err
	}
	if auditErr := m.audit("device_remove", &device, domain.AuditDecisionBlocked, domain.ResultOK,
		"operator removed the device entry from the local ledger; no credential remains"); auditErr != nil {
		return device, auditErr
	}
	return device, nil
}

// LeadCorrection is an operator correction of a discovery lead. Nil fields
// keep the previous value; an empty string clears alias, group or override.
type LeadCorrection struct {
	Alias *string
	Group *string
	Kind  *string
	OS    *string
}

// CorrectLead records operator corrections for a discovery lead. Refreshing or
// rescanning never overwrites them.
func (m *Manager) CorrectLead(id string, correction LeadCorrection) (domain.DiscoveryLead, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lead, err := m.store.Lead(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.DiscoveryLead{}, fmt.Errorf("%w: lead %s", ErrLeadNotFound, id)
		}
		return domain.DiscoveryLead{}, err
	}
	if correction.Alias != nil {
		alias := strings.TrimSpace(*correction.Alias)
		if len([]rune(alias)) > 120 {
			return lead, fmt.Errorf("%w: alias is too long", ErrInvalidInput)
		}
		lead.Alias = alias
	}
	if correction.Group != nil {
		group := strings.TrimSpace(*correction.Group)
		if len([]rune(group)) > 80 {
			return lead, fmt.Errorf("%w: group is too long", ErrInvalidInput)
		}
		lead.Group = group
	}
	if correction.Kind != nil {
		kind := strings.ToLower(strings.TrimSpace(*correction.Kind))
		switch kind {
		case "", "computer", "server", "phone", "tv", "network", "unknown":
			lead.KindOverride = kind
		default:
			return lead, fmt.Errorf("%w: unknown device type %q", ErrInvalidInput, kind)
		}
	}
	if correction.OS != nil {
		osValue := strings.ToLower(strings.TrimSpace(*correction.OS))
		switch osValue {
		case "", "linux", "macos", "windows", "android":
			lead.OSOverride = domain.OSFamily(osValue)
		default:
			return lead, fmt.Errorf("%w: unknown os family %q", ErrInvalidInput, osValue)
		}
	}
	if lead.LastDiscoveredAt.IsZero() {
		lead.LastDiscoveredAt = lead.DiscoveredAt
	}
	if err := m.store.SaveLead(lead); err != nil {
		return lead, err
	}
	if auditErr := m.audit("lead_correct", nil, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		fmt.Sprintf("operator corrected discovery lead %s; user alias, group and type override are preserved across scans", lead.ID)); auditErr != nil {
		return lead, auditErr
	}
	return lead, nil
}
