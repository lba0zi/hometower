package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/store"
)

// M2 file and client control errors.
var (
	ErrClientPaused     = errors.New("control: the client credential is paused")
	ErrFileUnsupported  = errors.New("control: registered file reads need a Linux SSH device")
	ErrFileNotAllowed   = errors.New("control: the file reference is not registered for this device")
	ErrFileDevicePaused = errors.New("control: access to the device is paused")
	ErrFileTooLarge     = errors.New("control: the registered file exceeds the small text file limit")
	ErrFileInvalidText  = errors.New("control: the registered file is not ordinary UTF-8 text")
	ErrFileSymlink      = errors.New("control: the registered path is a symlink or not a regular file")
	ErrFileNotFound     = errors.New("control: the registered file is missing or unreadable on the device")
	ErrAuditUnavailable = errors.New("control: the audit sink is not writable")
	ErrEmergencyStopped = errors.New("control: the emergency stop is engaged")
)

func validFileRef(ref string) bool {
	trimmed := strings.TrimSpace(ref)
	if trimmed != ref || len(trimmed) < 8 || len(trimmed) > 64 || !strings.HasPrefix(trimmed, "file-") {
		return false
	}
	for _, r := range trimmed[len("file-"):] {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func deviceProtocolOf(device domain.OnboardDevice) domain.DeviceProtocol {
	if device.Protocol == "" {
		return domain.ProtocolSSH
	}
	return device.Protocol
}

func deviceFamilyOf(device domain.OnboardDevice) domain.OSFamily {
	if device.OSFamily == "" {
		return domain.OSFamilyLinux
	}
	return device.OSFamily
}

func healthCapable(device domain.OnboardDevice) bool {
	return device.OSFamily == domain.OSFamilyLinux && deviceProtocolOf(device) == domain.ProtocolSSH
}

func fileCapable(device domain.OnboardDevice) bool {
	return deviceFamilyOf(device) == domain.OSFamilyLinux && deviceProtocolOf(device) == domain.ProtocolSSH
}

func newFileRef(newID func() string) (string, error) {
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, 6)
		if _, err := rand.Read(buf); err == nil {
			return "file-" + hex.EncodeToString(buf), nil
		}
		if id := strings.TrimSpace(newID()); id != "" {
			clean := strings.ToLower(strings.Trim(id, "-"))
			if len(clean) >= 6 {
				return "file-" + clean[:min(len(clean), 16)], nil
			}
		}
	}
	return "", errors.New("control: no opaque file reference could be generated")
}

func (m *Manager) cleanFileLabel(label, path string) (string, error) {
	trimmed := strings.TrimSpace(label)
	if trimmed == "" {
		trimmed = "read-only file"
	}
	if len([]rune(trimmed)) > 80 {
		return "", fmt.Errorf("%w: the file label is too long", ErrInvalidInput)
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return "", fmt.Errorf("%w: the file label must not contain a path or control character", ErrInvalidInput)
		}
	}
	return trimmed, nil
}

// RegisterFile records one read-only ordinary text file for a Linux SSH
// device. The stable reference is opaque and contains no path.
func (m *Manager) RegisterFile(deviceID, path, label string, optIn ...bool) (domain.RegisteredFile, ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, err := m.store.Device(deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return domain.RegisteredFile{}, ActionResult{}, fmt.Errorf("%w: %s", ErrDeviceNotFound, deviceID)
	}
	if err != nil {
		return domain.RegisteredFile{}, ActionResult{}, err
	}
	if device.Adoption == domain.AdoptionRevoked || device.Adoption == domain.AdoptionUnsupported {
		return domain.RegisteredFile{}, ActionResult{}, fmt.Errorf("%w: a %s device cannot register files", ErrInvalidInput, device.Adoption)
	}
	if !fileCapable(device) {
		return domain.RegisteredFile{}, ActionResult{}, ErrFileUnsupported
	}
	validatedPath, err := sshclient.ValidateRegisteredPath(strings.TrimSpace(path))
	if err != nil {
		return domain.RegisteredFile{}, ActionResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanLabel, err := m.cleanFileLabel(label, validatedPath)
	if err != nil {
		return domain.RegisteredFile{}, ActionResult{}, err
	}
	if len(optIn) > 0 && optIn[0] && (!device.Adoption.Executable() || device.Paused || !pilotFile(domain.RegisteredFile{AllowChange: true, Path: validatedPath})) {
		return domain.RegisteredFile{}, ActionResult{}, ErrFileNotAllowed
	}
	if existing, err := m.store.RegisteredFileByPath(deviceID, validatedPath); err == nil {
		return existing, m.actionResult(0, 0, nil), nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return domain.RegisteredFile{}, ActionResult{}, err
	}
	ref, err := newFileRef(m.newID)
	if err != nil {
		return domain.RegisteredFile{}, ActionResult{}, err
	}
	for {
		if _, err := m.store.RegisteredFile(deviceID, ref); errors.Is(err, store.ErrNotFound) {
			break
		}
		ref, err = newFileRef(m.newID)
		if err != nil {
			return domain.RegisteredFile{}, ActionResult{}, err
		}
	}
	now := m.clock()
	file := domain.RegisteredFile{
		AllowChange: len(optIn) > 0 && optIn[0], Ref: ref, DeviceID: deviceID, Label: cleanLabel, Path: validatedPath,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := m.store.SaveRegisteredFile(file); err != nil {
		return domain.RegisteredFile{}, ActionResult{}, err
	}
	auditErr := m.recordAction("file_register", device.Code, "", domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"operator registered a read-only small text file reference for a Linux SSH device; the path is not recorded")
	result := m.actionResult(0, 0, auditErr)
	return file, result, nil
}

// RegisteredFiles returns the operator management list of files for a device.
func (m *Manager) RegisteredFiles(deviceID string) ([]domain.RegisteredFile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.RegisteredFiles(deviceID)
}

// AllRegisteredFiles returns every registered file for console management.
func (m *Manager) AllRegisteredFiles() ([]domain.RegisteredFile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.AllRegisteredFiles()
}

// DeleteRegisteredFile removes a registered file reference.
func (m *Manager) DeleteRegisteredFile(deviceID, ref string) (ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, err := m.store.Device(deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return ActionResult{}, fmt.Errorf("%w: %s", ErrDeviceNotFound, deviceID)
	}
	if err != nil {
		return ActionResult{}, err
	}
	if !validFileRef(ref) {
		return ActionResult{}, ErrFileNotAllowed
	}
	if err := m.store.DeleteRegisteredFile(deviceID, ref); errors.Is(err, store.ErrNotFound) {
		return ActionResult{}, ErrFileNotAllowed
	} else if err != nil {
		return ActionResult{}, err
	}
	auditErr := m.recordAction("file_unregister", device.Code, "", domain.AuditDecisionBlocked, domain.ResultOK,
		"operator removed a registered read-only file reference; no path or content is recorded")
	return m.actionResult(0, 0, auditErr), nil
}

// ReadRegisteredFileAsOperator reads one registered file for the local
// operator without an agent grant. It still requires a managed, unpaused
// Linux SSH device, a pinned host key, audit writability and a released stop.
func (m *Manager) ReadRegisteredFileAsOperator(ctx context.Context, deviceID, ref string, download bool) (domain.RegisteredFile, sshclient.FileSnapshot, error) {
	m.mu.Lock()
	if m.stop {
		m.mu.Unlock()
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, ErrEmergencyStopped
	}
	if !m.store.AuditWritable() {
		m.mu.Unlock()
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, ErrAuditUnavailable
	}
	device, err := m.store.Device(deviceID)
	if errors.Is(err, store.ErrNotFound) {
		m.mu.Unlock()
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, fmt.Errorf("%w: %s", ErrDeviceNotFound, deviceID)
	}
	if err != nil {
		m.mu.Unlock()
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, err
	}
	if device.Paused {
		m.mu.Unlock()
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, ErrFileDevicePaused
	}
	if !device.Adoption.Executable() {
		m.mu.Unlock()
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, fmt.Errorf("%w: the device is not managed", ErrInvalidInput)
	}
	if !fileCapable(device) {
		m.mu.Unlock()
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, ErrFileUnsupported
	}
	if !validFileRef(ref) {
		m.mu.Unlock()
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, ErrFileNotAllowed
	}
	file, err := m.store.RegisteredFile(deviceID, ref)
	if errors.Is(err, store.ErrNotFound) {
		m.mu.Unlock()
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, ErrFileNotAllowed
	}
	if err != nil {
		m.mu.Unlock()
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, err
	}
	action := domain.ActionFileRead
	if download {
		action = domain.ActionFileDownload
	}
	next := m.startLocked(ctx, &plan{device: device, action: action, file: file})
	m.mu.Unlock()
	defer m.finish(next)

	started := time.Now()
	note := "the fixed read-only file helper ran over the pinned connection; no content or path is recorded"
	eventAction := string(action)
	decision := domain.AuditDecisionAutoAllowed
	resultCode := domain.ResultOK
	fail := func(resultErr error) (domain.RegisteredFile, sshclient.FileSnapshot, error) {
		eventDecision := decision
		eventCode := resultCode
		if eventDecision == domain.AuditDecisionAutoAllowed {
			eventDecision = domain.AuditDecisionFailed
			eventCode = domain.ResultError
		}
		_ = m.record(domain.AuditEvent{
			Time: m.clock(), ClientCode: "operator", DeviceCode: device.Code,
			Action: eventAction, Decision: eventDecision, ResultCode: eventCode,
			PolicyVersion: m.policyVersion(), DurationMS: time.Since(started).Milliseconds(), Note: note,
		})
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, resultErr
	}
	signer, err := m.signer(next.ctx, device)
	if err != nil {
		decision, resultCode = domain.AuditDecisionBlocked, domain.ResultDeniedKeyring
		return fail(err)
	}
	target := executor.Target{
		Address: device.Address, Port: device.Port, Username: device.Username,
		OSFamily: device.OSFamily, Protocol: deviceProtocolOf(device),
		Expected: sshclient.HostKey{Algorithm: device.HostKeyAlgorithm, Fingerprint: device.HostKeyFingerprint},
		Signer:   signer,
	}
	hooks := executor.Hooks{OnConn: func(conn io.Closer) { m.attach(next.running, conn) }}
	snapshot, err := m.exec.ReadRegisteredFile(next.ctx, target, file.Path, domain.MaxRegisteredFileBytes, hooks)
	if err != nil {
		wrapped := err
		switch {
		case errors.Is(err, executor.ErrInterrupted) || m.EmergencyStopActive():
			decision, resultCode = domain.AuditDecisionInterrupted, domain.ResultStatusUnknown
		case errors.Is(err, sshclient.ErrFileTooLarge):
			decision, resultCode = domain.AuditDecisionFailed, domain.ResultFileTooLarge
			wrapped = ErrFileTooLarge
		case errors.Is(err, sshclient.ErrFileInvalidText):
			decision, resultCode = domain.AuditDecisionFailed, domain.ResultFileInvalidContent
			wrapped = ErrFileInvalidText
		case errors.Is(err, sshclient.ErrFileSymlink), errors.Is(err, sshclient.ErrFileNotRegular):
			decision, resultCode = domain.AuditDecisionBlocked, domain.ResultDeniedSymlink
			wrapped = ErrFileSymlink
		case errors.Is(err, sshclient.ErrFileNotFound), errors.Is(err, sshclient.ErrFileUnreadable):
			decision, resultCode = domain.AuditDecisionFailed, domain.ResultFileNotFound
			wrapped = ErrFileNotFound
		case errors.Is(err, executor.ErrFileUnsupported):
			decision, resultCode = domain.AuditDecisionBlocked, domain.ResultDeniedFileUnsupported
			wrapped = ErrFileUnsupported
		}
		return fail(wrapped)
	}
	if auditErr := m.record(domain.AuditEvent{
		Time: m.clock(), ClientCode: "operator", DeviceCode: device.Code,
		Action: eventAction, Decision: decision, ResultCode: resultCode,
		PolicyVersion: m.policyVersion(), DurationMS: time.Since(started).Milliseconds(), Note: note,
	}); auditErr != nil {
		return domain.RegisteredFile{}, sshclient.FileSnapshot{}, auditErr
	}
	return file, snapshot, nil
}

func clientState(client domain.Client) string {
	switch {
	case client.Revoked:
		return "revoked"
	case client.Paused:
		return "paused"
	default:
		return "active"
	}
}

// selfChecksLocked builds the shared connection self-check list.
func (m *Manager) selfChecksLocked(client domain.Client) []map[string]any {
	add := func(name string, ok bool, detail string) map[string]any {
		return map[string]any{"name": name, "ok": ok, "detail": detail}
	}
	status := m.keyring.Status()
	keyringOK := status.Available && !status.Locked
	keyringDetail := "secure system keyring available"
	if !status.Available {
		keyringDetail = "no secure system keyring is available"
	} else if status.Locked {
		keyringDetail = "the system keyring is locked"
	}
	checks := []map[string]any{
		add("client_identity", !client.Revoked && !client.Paused, "credential resolves to "+client.Code+" ("+clientState(client)+")"),
		add("loopback_console", true, "the loopback console answered this authenticated request"),
		add("audit_writable", m.store.AuditWritable(), "audit records can be written"),
		add("emergency_stop_released", !m.stop, "the emergency stop is not engaged"),
		add("policy_version", true, "policy "+m.policyVersion()+" is in force"),
		add("secure_keyring", keyringOK, keyringDetail),
	}
	if status.Locked {
		checks[5]["reason"] = "locked"
	}
	if !m.store.AuditWritable() {
		checks[2]["detail"] = "the audit sink is not writable"
	}
	if m.stop {
		checks[3]["detail"] = "the emergency stop is engaged"
	}
	return checks
}

// previewLocked computes the shared visible devices, allowed actions and
// registered file preview for one client identity. It never includes paths.
func (m *Manager) previewLocked(client domain.Client) (map[string]any, error) {
	grants, err := m.store.Grants()
	if err != nil {
		return nil, err
	}
	devices := make([]map[string]any, 0, len(grants))
	nextStep := ""
	if client.Revoked {
		nextStep = "This client credential was revoked; ask the operator to create a new client."
	} else if client.Paused {
		nextStep = "This client is paused; ask the operator to resume it in the local console."
	}
	if nextStep != "" {
		return map[string]any{
			"clientCode":    client.Code,
			"clientState":   clientState(client),
			"policyVersion": m.policyVersion(),
			"devices":       devices,
			"nextStep":      nextStep,
		}, nil
	}
	for _, grant := range grants {
		if grant.ClientID != client.ID || grant.Revoked || len(grant.Actions) == 0 {
			continue
		}
		device, err := m.store.Device(grant.DeviceID)
		if err != nil || !device.Adoption.Executable() {
			continue
		}
		devicePolicy, err := m.devicePolicyLocked(device.ID)
		if err != nil {
			return nil, err
		}
		now := m.clock()
		grant = m.effectiveGrant(device, grant, devicePolicy, now)
		if len(grant.Actions) == 0 {
			continue
		}
		actions := make([]string, 0, len(grant.Actions))
		operations := make([]map[string]any, 0, len(grant.Actions))
		hasFileAction := false
		for _, action := range grant.Actions {
			if !action.Grantable() {
				continue
			}
			actions = append(actions, string(action))
			if action == domain.ActionFileRead || action == domain.ActionFileDownload || action == domain.ActionConfigUpdate {
				hasFileAction = true
			}
			_, ask, mixed := grant.ReadSummary(action, devicePolicy, now)
			op := map[string]any{
				"action":           string(action),
				"approvalRequired": ask,
				"available":        true,
			}
			if mixed {
				op["approvalVaries"] = true
			}
			if device.Paused {
				op["available"] = false
				op["reason"] = "device_paused"
				op["nextStep"] = "Ask the operator to resume access for this device in the local console."
			} else if action == domain.ActionCommandRun {
				cmds, err := m.readCommands(device)
				ids := []string{}
				if err == nil && serviceAllowed(device) {
					for _, cmd := range cmds {
						ids = append(ids, cmd.ID)
					}
				}
				op["commands"] = ids
				op["available"] = len(ids) > 0
			} else if action == domain.ActionSystemHealth && !healthCapable(device) {
				op["available"] = false
				op["reason"] = "health_unsupported"
				op["nextStep"] = "Use a managed Linux SSH device."
			} else if action == domain.ActionFileRead || action == domain.ActionFileDownload || action == domain.ActionConfigUpdate {
				if !fileCapable(device) {
					op["available"] = false
					op["reason"] = "file_unsupported"
					op["nextStep"] = "Registered file reads are only available for Linux SSH devices."
				} else {
					files, err := m.store.RegisteredFiles(device.ID)
					if action == domain.ActionConfigUpdate {
						files = slices.DeleteFunc(files, func(f domain.RegisteredFile) bool { return !pilotFile(f) })
					}
					if err != nil || len(files) == 0 {
						op["available"] = false
						op["reason"] = "no_registered_files"
						op["nextStep"] = "Ask the operator to register a small read-only text file for this device."
					}
				}
			}
			operations = append(operations, op)
		}
		files := make([]map[string]any, 0, 2)
		if hasFileAction && fileCapable(device) {
			if registered, err := m.store.RegisteredFiles(device.ID); err == nil {
				for _, file := range registered {
					if !grant.Allows(domain.ActionFileRead) && !grant.Allows(domain.ActionFileDownload) && !pilotFile(file) {
						continue
					}
					files = append(files, map[string]any{
						"fileRef": file.Ref, "canPropose": grant.Allows(domain.ActionConfigUpdate) && pilotFile(file),
						"label": audit.SanitizeText(file.Label),
					})
				}
			}
		}
		entry := map[string]any{
			"deviceId":     device.ID,
			"code":         device.Code,
			"alias":        safeAgentAlias(device.Alias, device.Code),
			"label":        safeAgentAlias(device.Alias, device.Code),
			"platform":     safePlatform(device.Platform),
			"adoption":     device.Adoption,
			"reachability": m.agentReachabilityLocked(device),
			"paused":       device.Paused,
			"actions":      actionsOrEmpty(grant.Actions),
			"operations":   operations,
			"files":        files,
		}
		devices = append(devices, entry)
	}
	if len(devices) == 0 {
		nextStep = "Ask the operator to grant at least one action for a managed device in the local console."
	}
	return map[string]any{
		"clientCode":    client.Code,
		"clientState":   clientState(client),
		"policyVersion": m.policyVersion(),
		"devices":       devices,
		"nextStep":      nextStep,
	}, nil
}

// PreviewClient returns the same visible-device and operation preview used by
// the agent channel, for the local console.
func (m *Manager) PreviewClient(clientID string) (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	client, err := m.store.Client(clientID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s", ErrClientNotFound, clientID)
	}
	if err != nil {
		return nil, err
	}
	preview, err := m.previewLocked(client)
	if err != nil {
		return nil, err
	}
	checks := m.selfChecksLocked(client)
	preview["checks"] = checks
	preview["mode"] = "local"
	return preview, nil
}

// SelfCheckClient runs the console connection self-check for one client.
func (m *Manager) SelfCheckClient(clientID string) (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	client, err := m.store.Client(clientID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s", ErrClientNotFound, clientID)
	}
	if err != nil {
		return nil, err
	}
	checks := m.selfChecksLocked(client)
	ok := true
	for _, check := range checks {
		if value, _ := check["ok"].(bool); !value {
			ok = false
		}
	}
	preview, err := m.previewLocked(client)
	if err != nil {
		return nil, err
	}
	visible := 0
	if devices, ok := preview["devices"].([]map[string]any); ok {
		visible = len(devices)
	}
	nextStep := ""
	if !ok {
		nextStep = "Fix the failed checks in the local console and retry the self-check."
	} else if visible == 0 {
		nextStep = "The connection is healthy; ask the operator to grant at least one action for a managed device."
	}
	last, err := m.store.LastAgentCheck(client)
	if err != nil {
		return nil, err
	}
	result := map[string]any{
		"ok":             ok,
		"clientCode":     client.Code,
		"clientState":    clientState(client),
		"policyVersion":  m.policyVersion(),
		"visibleDevices": visible,
		"checks":         checks,
		"nextStep":       nextStep,
	}
	if !last.IsZero() {
		result["lastVerifiedAt"] = last
	}
	return result, nil
}

// connectionCheckLocked is used by the MCP connection_check tool. The gate
// has already authenticated the client and checked stop/audit before calling.
func (m *Manager) connectionCheckLocked(client domain.Client) (map[string]any, error) {
	preview, err := m.previewLocked(client)
	if err != nil {
		return nil, err
	}
	preview["mode"] = "local"
	preview["checks"] = m.selfChecksLocked(client)
	return preview, nil
}

// PauseClient pauses one client credential without deleting its identity or
// grants. Pending approvals and proposals of that client are voided.
func (m *Manager) PauseClient(id string) (domain.Client, ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	client, err := m.store.Client(id)
	if errors.Is(err, store.ErrNotFound) {
		return domain.Client{}, ActionResult{}, fmt.Errorf("%w: %s", ErrClientNotFound, id)
	}
	if err != nil {
		return domain.Client{}, ActionResult{}, err
	}
	if client.Revoked {
		return client, ActionResult{}, fmt.Errorf("%w: %s", ErrClientRevoked, id)
	}
	if client.Paused {
		return client, m.actionResult(0, 0, nil), nil
	}
	now := m.clock()
	client.Paused = true
	client.PausedAt = now
	if err := m.store.SaveClient(client); err != nil {
		return client, ActionResult{}, err
	}
	m.dropLeadRefsForClientLocked(client.ID)
	m.pruneInbox(now)
	version, err := m.store.BumpPolicyVersion()
	if err != nil {
		return client, ActionResult{}, err
	}
	voided, err := m.store.CancelOpenApprovals("", client.ID, now)
	if err != nil {
		return client, ActionResult{}, err
	}
	canceled, err := m.store.CancelPendingProposals(client.ID, now)
	if err != nil {
		return client, ActionResult{}, err
	}
	_ = m.auditCanceledProposals(canceled, now, "the requesting client credential was paused")
	auditErr := m.recordAction("client_pause", "", client.Code, domain.AuditDecisionBlocked, domain.ResultOK,
		fmt.Sprintf("the client credential was paused under policy %s; %d approval(s) were voided and %d onboarding proposal(s) were canceled; grants were kept", version, voided, len(canceled)))
	result := m.actionResult(voided, 0, auditErr)
	result.PolicyVersion = version
	result.CanceledProposals = len(canceled)
	return client, result, nil
}

// ResumeClient resumes a paused client credential. Grants remain as they were
// and previously voided approvals stay void.
func (m *Manager) ResumeClient(id string) (domain.Client, ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	client, err := m.store.Client(id)
	if errors.Is(err, store.ErrNotFound) {
		return domain.Client{}, ActionResult{}, fmt.Errorf("%w: %s", ErrClientNotFound, id)
	}
	if err != nil {
		return domain.Client{}, ActionResult{}, err
	}
	if client.Revoked {
		return client, ActionResult{}, fmt.Errorf("%w: %s", ErrClientRevoked, id)
	}
	if !client.Paused {
		return client, m.actionResult(0, 0, nil), nil
	}
	client.Paused = false
	client.PausedAt = time.Time{}
	if err := m.store.SaveClient(client); err != nil {
		return client, ActionResult{}, err
	}
	version, err := m.store.BumpPolicyVersion()
	if err != nil {
		return client, ActionResult{}, err
	}
	auditErr := m.recordAction("client_resume", "", client.Code, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		fmt.Sprintf("the client credential was resumed under policy %s; previously voided approvals stay void", version))
	result := m.actionResult(0, 0, auditErr)
	result.PolicyVersion = version
	return client, result, nil
}

// --- result decoration and failure guidance --------------------------------

func outcomeForCall(res domain.CallResult) domain.OperationOutcome {
	if res.Outcome != "" {
		return res.Outcome
	}
	if res.OK && res.ResultCode == domain.ResultOK {
		return domain.OutcomeOK
	}
	switch res.ResultCode {
	case domain.ResultApprovalPending:
		return domain.OutcomePendingApproval
	case domain.ResultStatusUnknown:
		return domain.OutcomeStatusUnknown
	case domain.ResultDeniedApprovalExpired:
		return domain.OutcomeExpired
	case domain.ResultDeniedHostKeyMismatch, domain.ResultDeniedPolicyChanged,
		domain.ResultDeniedApprovalReplay, domain.ResultDeniedSymlink:
		return domain.OutcomeConflict
	case domain.ResultDeniedApprovalDenied, domain.ResultDeniedNotAuthorized,
		domain.ResultDeniedGrantRevoked, domain.ResultDeniedDeviceUnknown,
		domain.ResultDeniedDeviceNotManaged, domain.ResultDeniedDeviceOffline,
		domain.ResultDeniedUnknownClient, domain.ResultDeniedClientRevoked,
		domain.ResultDeniedClientPaused, domain.ResultDeniedDevicePaused,
		domain.ResultDeniedServiceNotAllowed, domain.ResultDeniedMountNotAllowed,
		domain.ResultDeniedKeyring, domain.ResultDeniedScope,
		domain.ResultDeniedEmergencyStop, domain.ResultBlockedEmergencyStop,
		domain.ResultDeniedInvalidArgument, domain.ResultDeniedFileNotAllowed,
		domain.ResultDeniedFileUnsupported, domain.ResultInvalidArgs,
		domain.ResultUnknownTool:
		return domain.OutcomeDenied
	case domain.ResultError:
		if strings.Contains(strings.ToLower(res.Message), "timeout") {
			return domain.OutcomeTimeout
		}
		return domain.OutcomeFailed
	default:
		return domain.OutcomeFailed
	}
}

func stageForAction(action domain.Action) string {
	switch action {
	case domain.ActionConnectionCheck:
		return "self_check"
	case domain.ActionFileRead, domain.ActionFileDownload:
		return "file"
	default:
		return "device"
	}
}

func nextStepForResult(action domain.Action, res domain.CallResult) string {
	if res.ResultCode == domain.ResultDeniedNotAuthorized {
		switch {
		case action.FileProposal() || action == domain.ActionDirectory:
			return "Ask the owner to select an authorized directory for this operation in the local console. No path may be supplied by the Agent."
		case action.Grantable() && action != domain.ActionDevicesList:
			return "For visible devices use request_access with device_id, operation and purpose. Pass requestId as request_id to access_status. Do not resubmit a denied request automatically."
		}
	}
	if action.OperationProposal() || action.FileProposal() || action == domain.ActionConfigUpdate {
		switch res.ResultCode {
		case domain.ResultStatusUnknown, domain.ResultError, domain.ResultAuditUnavailable, domain.ResultApprovalPending:
			status := "change_status"
			if action.OperationProposal() {
				status = "approval_status"
			}
			return "If given requestId, pass it as request_id to " + status + ". Otherwise ask the owner to check local audit and device state. Do not retry automatically."
		}
	}
	if action == domain.ActionTaskCreate || action == domain.ActionTaskCancel {
		if res.Outcome == domain.OutcomeStatusUnknown || res.ResultCode == domain.ResultStatusUnknown ||
			res.ResultCode == domain.ResultError || res.ResultCode == domain.ResultAuditUnavailable {
			if action == domain.ActionTaskCancel {
				return "Check task_status with the original task_id. Do not retry automatically."
			}
			return "Check the task center and local audit log. Do not retry automatically."
		}
	}
	if action == domain.ActionCommandRun {
		switch res.ResultCode {
		case domain.ResultApprovalPending:
			return "Wait for approval. Then call once with the same command_id, device_id and the explicit approval_request_id."
		case domain.ResultStatusUnknown, domain.ResultError, domain.ResultAuditUnavailable:
			return "Check the audit log and remote state. Do not retry automatically."
		}
	}
	code := res.ResultCode
	switch code {
	case domain.ResultDeniedNotAuthorized, domain.ResultDeniedGrantRevoked,
		domain.ResultDeniedDeviceUnknown, domain.ResultDeniedDeviceNotManaged:
		return "Ask the operator to grant this action for a managed device in the local console."
	case domain.ResultDeniedDevicePaused:
		return "Ask the operator to resume access for this device in the local console."
	case domain.ResultDeniedClientRevoked:
		return "Ask the operator to create a new client credential."
	case domain.ResultDeniedClientPaused:
		return "Ask the operator to resume this client in the local console."
	case domain.ResultDeniedServiceNotAllowed, domain.ResultDeniedMountNotAllowed:
		return "Use a value from the device's preset inspection whitelist, or ask the operator to update it."
	case domain.ResultDeniedChangeNotAllowed:
		return "Check the opt-in, pending changes and file version with the local owner before opening a new proposal."
	case domain.ResultChangeNotFound:
		return "Use the request_id from a proposal made by this credential."
	case domain.ResultDeniedFileNotAllowed:
		return "Use a file_ref returned by connection_check or device_profile for this device; arbitrary paths are refused."
	case domain.ResultDeniedHealthUnsupported:
		return "System health requires a managed Linux SSH device."
	case domain.ResultDeniedFileUnsupported:
		return "Registered file reads are only available for managed Linux SSH devices."
	case domain.ResultDeniedSymlink:
		return "Ask the operator to register a regular file that is not a symlink or a path through a symlink."
	case domain.ResultFileTooLarge:
		return "The file is above the small text file limit; ask the operator to register a smaller file."
	case domain.ResultFileInvalidContent:
		return "Ask the operator to register a plain UTF-8 text file without control characters."
	case domain.ResultFileNotFound:
		return "The registered file is missing or unreadable on the device; ask the operator to check it and retry."
	case domain.ResultApprovalPending:
		return "Wait for the operator to approve the one-time request in the local console, then retry with the approval_request_id if needed."
	case domain.ResultDeniedApprovalDenied:
		return "The operator denied the request; open a new request only if it is still needed."
	case domain.ResultDeniedApprovalReplay:
		return "This one-time approval was already used; request a new approval."
	case domain.ResultDeniedApprovalExpired:
		return "The approval expired; open a new request."
	case domain.ResultDeniedPolicyChanged:
		return "The policy changed; review the current permissions and open a new request."
	case domain.ResultDeniedHostKeyMismatch:
		return "Ask the operator to verify the device host key out of band before retrying."
	case domain.ResultDeniedKeyring:
		return "Ask the operator to unlock the system keyring on the controller."
	case domain.ResultAuditUnavailable:
		return "The local audit sink is not writable; restore it before retrying."
	case domain.ResultBlockedEmergencyStop, domain.ResultDeniedEmergencyStop:
		return "Wait for the operator to release the emergency stop, then retry."
	case domain.ResultInvalidArgs:
		return "Check the tool schema and arguments; only documented fields are accepted."
	case domain.ResultNotFound:
		if action == domain.ActionFileRead || action == domain.ActionFileDownload || action == domain.ActionConfigUpdate {
			return "The file reference is not registered for this device; ask the operator to register it."
		}
		if action == domain.ActionDiskUsage {
			return "No whitelisted volume matched; ask the operator to check the mount whitelist."
		}
		return "No matching request exists; check the device and references, then retry."
	case domain.ResultDeniedUnknownClient:
		return "Check that the client token file holds the current HomeTower client token."
	default:
		return "Check the device state and the local console, then retry."
	}
}

func retryableResult(code domain.ResultCode) bool {
	switch code {
	case domain.ResultDeniedApprovalReplay, domain.ResultDeniedPolicyChanged,
		domain.ResultDeniedClientRevoked, domain.ResultDeniedUnknownClient,
		domain.ResultDeniedApprovalDenied, domain.ResultInvalidArgs,
		domain.ResultUnknownTool, domain.ResultDeniedNotAuthorized,
		domain.ResultDeniedGrantRevoked, domain.ResultDeniedFileNotAllowed,
		domain.ResultDeniedHealthUnsupported, domain.ResultDeniedFileUnsupported, domain.ResultDeniedSymlink:
		return false
	default:
		return true
	}
}

func decorateCallResult(action domain.Action, res domain.CallResult) domain.CallResult {
	if res.ResultCode == "" {
		res.ResultCode = domain.ResultError
	}
	res.Outcome = outcomeForCall(res)
	if res.OK && res.ResultCode == domain.ResultOK {
		res.Failure = nil
		return res
	}
	taskMutation := action == domain.ActionTaskCreate || action == domain.ActionTaskCancel
	proposal := action.OperationProposal() || action.FileProposal() || action == domain.ActionConfigUpdate
	if (taskMutation || proposal || action == domain.ActionCommandRun) && res.Failure != nil {
		failure := *res.Failure
		failure.Retryable = false
		failure.NextStep = nextStepForResult(action, res)
		res.Failure = &failure
	}
	if res.Failure == nil && (res.Message != "" || taskMutation || proposal || action == domain.ActionCommandRun) {
		res.Failure = &domain.OperationFailure{
			Code:      string(res.ResultCode),
			Stage:     stageForAction(action),
			Message:   audit.SanitizeText(res.Message),
			NextStep:  nextStepForResult(action, res),
			Outcome:   res.Outcome,
			Retryable: !taskMutation && !proposal && action != domain.ActionCommandRun && retryableResult(res.ResultCode),
		}
	}
	return res
}
