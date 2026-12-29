// Package onboarding is the real takeover state machine of HomeTower.
//
// It ties the SQLite ledger, the system keyring, the SSH transport and the
// optional discovery provider together, and it is the only place where a
// device may change state.
//
// The rules it enforces:
//
//   - A host key is never trusted silently. A probe only records what the
//     remote presented; the binding is created by an explicit confirmation
//     that must repeat the observed fingerprint.
//   - A presented host key that differs from the binding aborts the
//     connection and never overwrites the binding.
//   - Revocation removes the local authorization first, then tries to remove
//     exactly the device key from the remote account. When that cannot be
//     confirmed the device stays remote cleanup pending, and local access
//     stays refused.
//   - No private key ever leaves the keyring: the ledger and the API only
//     ever see a credential reference and the public key.
package onboarding

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshkey"
	"github.com/lba0zi/hometower/internal/store"
)

// PolicyVersion identifies the local takeover policy that created a record.
const PolicyVersion = "m1-local-1"

// DefaultTimeout bounds one network operation.
const DefaultTimeout = 15 * time.Second

// Errors returned by this package.
var (
	ErrDeviceNotFound      = errors.New("onboarding: device not found")
	ErrInvalidInput        = errors.New("onboarding: invalid input")
	ErrInvalidState        = errors.New("onboarding: the device is not in a state that allows this action")
	ErrNotBound            = errors.New("onboarding: no host key is bound to this device")
	ErrNotObserved         = errors.New("onboarding: no host key was observed for this device, probe it first")
	ErrObservationMismatch = errors.New("onboarding: the confirmed host key is not the one that was observed")
	ErrHostKeyMismatch     = errors.New("onboarding: the remote presented a different host key, the connection was aborted")
	ErrNoCredential        = errors.New("onboarding: no credential is stored for this device")
	ErrCleanupNotPending   = errors.New("onboarding: this device has no pending remote cleanup")
	// ErrCredentialDeleteFailed means the private key could not be removed
	// from the secure keyring, so the device stays remote cleanup pending and
	// no record ever claims the credential was deleted.
	ErrCredentialDeleteFailed = errors.New("onboarding: the local credential could not be deleted from the secure keyring")
	// ErrEmergencyStopEngaged means the control emergency stop refused an
	// in-flight takeover or onboarding operation.
	ErrEmergencyStopEngaged = errors.New("onboarding: the emergency stop is engaged")
	// ErrUnsafeAuthorizedKeys means the remote account file is in a state
	// that cannot be edited safely without an operator first fixing it.
	ErrUnsafeAuthorizedKeys = errors.New("onboarding: the remote authorized_keys file is not safe to edit")
)

// deviceOSFamily returns the family of a device, defaulting to linux for a
// record written before the family existed.
func deviceOSFamily(device domain.OnboardDevice) domain.OSFamily {
	if device.OSFamily == "" {
		return domain.OSFamilyLinux
	}
	return device.OSFamily
}

// deviceProtocol returns the protocol of a device, defaulting to ssh.
func deviceProtocol(device domain.OnboardDevice) domain.DeviceProtocol {
	if device.Protocol == "" {
		return domain.ProtocolSSH
	}
	return device.Protocol
}

// HostKeyDiff is the structured difference an operator has to act on after a
// refused connection.
type HostKeyDiff struct {
	ExpectedAlgorithm    string `json:"expectedAlgorithm"`
	ExpectedFingerprint  string `json:"expectedFingerprint"`
	PresentedAlgorithm   string `json:"presentedAlgorithm"`
	PresentedFingerprint string `json:"presentedFingerprint"`
}

// HostKeyMismatchError reports a refused connection.
type HostKeyMismatchError struct {
	Diff HostKeyDiff
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("%s: expected %s %s, presented %s %s",
		ErrHostKeyMismatch.Error(), e.Diff.ExpectedAlgorithm, e.Diff.ExpectedFingerprint,
		e.Diff.PresentedAlgorithm, e.Diff.PresentedFingerprint)
}

// Unwrap lets errors.Is match ErrHostKeyMismatch.
func (e *HostKeyMismatchError) Unwrap() error { return ErrHostKeyMismatch }

// Config configures a Manager.
type Config struct {
	// SSHDirectory enables explicit local-only profile selection. Empty in demo and tests.
	SSHDirectory string
	Store        *store.Store
	Keyring      keyring.Store
	Discovery    *discovery.Service
	Timeout      time.Duration
	Now          func() time.Time
	NewID        func() string
}

// Manager is the takeover state machine. It is safe for concurrent use.
type Manager struct {
	sshDirectory string
	mu           sync.Mutex
	store        *store.Store
	keyring      keyring.Store
	discovery    *discovery.Service
	watch        discoveryWatch
	timeout      time.Duration
	now          func() time.Time
	newID        func() string

	// stopMu guards the optional emergency-stop check and cancellation
	// coordinator wired by the local console. The active callback itself must
	// be lock free (for example an atomic read).
	stopMu       sync.RWMutex
	stopActiveFn func() bool
	registerOpFn func(context.Context) (context.Context, func(), error)

	// opsMu guards the in-flight install leases and the per-device revoke
	// barrier so a revoke can cancel a running install and wait until its
	// remote write settled before touching the account file itself.
	opsMu    sync.Mutex
	installs map[string]map[*installLease]struct{}
	revoking map[string]bool
}

// installLease is one in-flight InstallKeyWithPassword operation.
type installLease struct {
	manager  *Manager
	deviceID string
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	once     sync.Once
}

// SetStopCoordinator wires the control emergency-stop check and cancellation
// registration into this manager. The active function must be safe to call
// without taking a lock that another manager holds while touching the ledger.
func (m *Manager) SetStopCoordinator(active func() bool, register func(context.Context) (context.Context, func(), error)) {
	m.stopMu.Lock()
	defer m.stopMu.Unlock()
	m.stopActiveFn = active
	m.registerOpFn = register
}

func (m *Manager) emergencyStopActive() bool {
	m.stopMu.RLock()
	active := m.stopActiveFn
	m.stopMu.RUnlock()
	if active == nil && m.store != nil {
		active, _ = m.store.EmergencyStopCoordinator()
	}
	return active != nil && active()
}

func (m *Manager) registerOperation(ctx context.Context) (context.Context, func(), error) {
	if m.emergencyStopActive() {
		return nil, nil, ErrEmergencyStopEngaged
	}
	m.stopMu.RLock()
	register := m.registerOpFn
	m.stopMu.RUnlock()
	if register == nil && m.store != nil {
		_, register = m.store.EmergencyStopCoordinator()
	}
	if register == nil {
		return ctx, func() {}, nil
	}
	opCtx, done, err := register(ctx)
	if err != nil {
		return nil, nil, err
	}
	if m.emergencyStopActive() {
		done()
		return nil, nil, ErrEmergencyStopEngaged
	}
	return opCtx, done, nil
}

func (m *Manager) newInstallLease(deviceID string, parent context.Context) (*installLease, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	m.opsMu.Lock()
	defer m.opsMu.Unlock()
	if m.revoking[deviceID] {
		cancel()
		return nil, fmt.Errorf("%w: the device is being revoked", ErrInvalidState)
	}
	if len(m.installs[deviceID]) > 0 {
		cancel()
		return nil, fmt.Errorf("%w: another install or device mutation is already in flight for this device", ErrInvalidState)
	}
	lease := &installLease{
		manager: m, deviceID: deviceID, ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	if m.installs == nil {
		m.installs = map[string]map[*installLease]struct{}{}
	}
	m.installs[deviceID] = map[*installLease]struct{}{lease: {}}
	return lease, nil
}

func (l *installLease) finish() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		l.cancel()
		l.manager.opsMu.Lock()
		if group := l.manager.installs[l.deviceID]; group != nil {
			delete(group, l)
			if len(group) == 0 {
				delete(l.manager.installs, l.deviceID)
			}
		}
		l.manager.opsMu.Unlock()
		close(l.done)
	})
}

// beginRevokeInstalls blocks new installs for the device, cancels every
// in-flight install and returns the leases the caller must wait for before
// reading or cleaning up the remote account file.
func (m *Manager) beginRevokeInstalls(deviceID string) []*installLease {
	m.opsMu.Lock()
	if m.revoking == nil {
		m.revoking = map[string]bool{}
	}
	m.revoking[deviceID] = true
	leases := make([]*installLease, 0, len(m.installs[deviceID]))
	for lease := range m.installs[deviceID] {
		leases = append(leases, lease)
	}
	m.opsMu.Unlock()
	for _, lease := range leases {
		lease.cancel()
	}
	return leases
}

func waitInstallLeases(leases []*installLease) {
	for _, lease := range leases {
		<-lease.done
	}
}

func (m *Manager) endRevokeInstalls(deviceID string) {
	m.opsMu.Lock()
	defer m.opsMu.Unlock()
	delete(m.revoking, deviceID)
}

// New builds a manager.
func New(cfg Config) (*Manager, error) {
	if cfg.Store == nil {
		return nil, errors.New("onboarding: a ledger is required")
	}
	if cfg.Keyring == nil {
		return nil, errors.New("onboarding: a keyring is required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	newID := cfg.NewID
	if newID == nil {
		newID = randomID
	}
	manager := &Manager{
		sshDirectory: cfg.SSHDirectory,
		store:        cfg.Store,
		keyring:      cfg.Keyring,
		discovery:    cfg.Discovery,
		timeout:      timeout,
		now:          now,
		newID:        newID,
		installs:     map[string]map[*installLease]struct{}{},
		revoking:     map[string]bool{},
	}
	if err := manager.loadWatch(); err != nil {
		return nil, fmt.Errorf("onboarding: restore discovery settings: %w", err)
	}
	// Best-effort startup retry: any open approvals left for a device that is
	// already durably revoked are canceled again. A failure leaves the device
	// revoked and its cleanup note pending for the next retry.
	if devices, err := cfg.Store.Devices(); err == nil {
		startedAt := manager.clock()
		for _, device := range devices {
			if device.Adoption == domain.AdoptionRevoked {
				_, _, _ = cfg.Store.CancelDeviceApprovalsAndProposals(device.ID, startedAt)
				_ = manager.clearRootLocked(device)
			}
		}
	}
	return manager, nil
}

func randomID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func (m *Manager) clock() time.Time { return m.now().UTC() }

// KeyringStatus reports what the credential store can currently do.
func (m *Manager) KeyringStatus() keyring.Status { return m.keyring.Status() }

// requireKeyring blocks every real takeover operation when no secure storage
// is usable. HomeTower never falls back to a plaintext file.
func (m *Manager) requireKeyring() error {
	status := m.keyring.Status()
	switch {
	case !status.Available:
		return keyring.ErrKeyringUnavailable
	case status.Locked:
		return keyring.ErrKeyringLocked
	default:
		return nil
	}
}

func (m *Manager) load(id string) (domain.OnboardDevice, error) {
	device, err := m.store.Device(id)
	if errors.Is(err, store.ErrNotFound) {
		return domain.OnboardDevice{}, fmt.Errorf("%w: %s", ErrDeviceNotFound, id)
	}
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	return device, nil
}

func (m *Manager) save(device domain.OnboardDevice) error {
	device.UpdatedAt = m.clock()
	return m.store.SaveDevice(device)
}

func (m *Manager) auditEvent(action string, device *domain.OnboardDevice, decision domain.AuditDecision, result domain.ResultCode, note string) domain.AuditEvent {
	code := ""
	if device != nil {
		code = device.Code
	}
	return domain.AuditEvent{
		ID:            "aud-" + m.newID(),
		Time:          m.clock(),
		ClientCode:    "operator",
		DeviceCode:    code,
		Action:        action,
		Decision:      decision,
		ResultCode:    result,
		PolicyVersion: PolicyVersion,
		Note:          note,
	}
}

func (m *Manager) audit(action string, device *domain.OnboardDevice, decision domain.AuditDecision, result domain.ResultCode, note string) error {
	return m.store.AppendAudit(m.auditEvent(action, device, decision, result, note))
}

// combineAuditErr keeps an operation error primary while still surfacing an
// audit append failure when both happened.
func combineAuditErr(base, auditErr error) error {
	if base != nil {
		if auditErr != nil {
			return fmt.Errorf("%w (the audit record could not be written: %v)", base, auditErr)
		}
		return base
	}
	return auditErr
}

// Devices returns every device in the ledger with derived presentation state.
func (m *Manager) Devices() ([]domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	devices, err := m.store.Devices()
	if err != nil {
		return nil, err
	}
	for index := range devices {
		devices[index] = m.present(devices[index])
	}
	return devices, nil
}

// Device returns one device.
func (m *Manager) Device(id string) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, err := m.load(id)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	return m.present(device), nil
}

// AuditEvents returns the redacted audit trail.
func (m *Manager) AuditEvents(limit int) ([]domain.AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.AuditEvents(limit)
}

// AddRequest describes a manually registered device.
type AddRequest struct {
	Alias      string
	Group      string
	Address    string
	Port       int
	Username   string
	SSHProfile string
	Source     string
	// OSFamily is the operating system family of the device. An empty value
	// means linux, which is what every device registered before the family
	// existed was.
	OSFamily string
	// Protocol is the transport used to reach the device. An empty value
	// means ssh.
	Protocol string
}

// supportedOSFamilies and supportedProtocols are the combinations this
// milestone can actually take over. A known but unsupported value is refused
// with ErrInvalidInput rather than silently downgraded, so an operator never
// ends up with a device HomeTower cannot inspect.
var (
	supportedOSFamilies = map[domain.OSFamily]bool{
		domain.OSFamilyLinux:   true,
		domain.OSFamilyMacOS:   true,
		domain.OSFamilyWindows: true,
		domain.OSFamilyAndroid: true,
	}
	supportedProtocols = map[domain.DeviceProtocol]bool{
		domain.ProtocolSSH:    true,
		domain.ProtocolADBTLS: true,
		domain.ProtocolADBTCP: true,
	}
)

// resolvePlatform normalizes and validates the platform of a new device.
func resolvePlatform(osFamily, protocol string) (domain.OSFamily, domain.DeviceProtocol, error) {
	family, transport, err := domain.NormalizeDeviceTarget(osFamily, protocol)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !supportedOSFamilies[family] {
		return "", "", fmt.Errorf("%w: the os family %q is not supported yet", ErrInvalidInput, family)
	}
	if !supportedProtocols[transport] {
		return "", "", fmt.Errorf("%w: the protocol %q is not supported yet", ErrInvalidInput, transport)
	}
	return family, transport, nil
}

// isADBProtocol reports whether a transport is one of the ADB protocols.
func isADBProtocol(protocol domain.DeviceProtocol) bool {
	return protocol == domain.ProtocolADBTLS || protocol == domain.ProtocolADBTCP
}

// AddDevice registers a device manually. It starts in pending_verify: nothing
// is probed, connected to or trusted yet.
func (m *Manager) AddDevice(req AddRequest) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.addLocked(req)
}

func (m *Manager) addLocked(req AddRequest) (domain.OnboardDevice, error) {
	device, err := m.buildDevice(req)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	if err := m.save(device); err != nil {
		return domain.OnboardDevice{}, err
	}
	if err := m.audit("device_add", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK, "operator registered a device; host key not verified yet"); err != nil {
		return device, fmt.Errorf("onboarding: the device was added but the audit record could not be written: %w", err)
	}
	return device, nil
}

// buildDevice validates an add request and constructs the new pending_verify
// device record without persisting it.
func (m *Manager) buildDevice(req AddRequest) (domain.OnboardDevice, error) {
	alias := strings.TrimSpace(req.Alias)
	address := strings.TrimSpace(req.Address)
	if alias == "" || address == "" {
		return domain.OnboardDevice{}, fmt.Errorf("%w: alias and address are required", ErrInvalidInput)
	}
	family, transport, err := resolvePlatform(req.OSFamily, req.Protocol)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	username := strings.TrimSpace(req.Username)
	if !domain.ValidSSHProfile(req.SSHProfile, family, transport, username) {
		return domain.OnboardDevice{}, fmt.Errorf("%w: OpenWrt Dropbear requires Linux, SSH and the root account", ErrInvalidInput)
	}
	port := req.Port
	if isADBProtocol(transport) {
		// ADB has no SSH account: the username is optional and defaults to
		// the conventional "adb" placeholder.
		if username == "" {
			username = "adb"
		}
		if port == 0 {
			if transport == domain.ProtocolADBTCP {
				port = 5555
			} else {
				return domain.OnboardDevice{}, fmt.Errorf("%w: adb-tls requires an explicit wireless debugging port", ErrInvalidInput)
			}
		}
	} else {
		if username == "" {
			return domain.OnboardDevice{}, fmt.Errorf("%w: alias, address and username are required", ErrInvalidInput)
		}
		if port == 0 {
			port = 22
		}
	}
	if port < 1 || port > 65535 {
		return domain.OnboardDevice{}, fmt.Errorf("%w: port out of range", ErrInvalidInput)
	}
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = "manual"
	}

	now := m.clock()
	id := "dev-" + m.newID()
	return domain.OnboardDevice{
		ID:           id,
		Code:         "node-" + id[len(id)-6:],
		Alias:        alias,
		Group:        strings.TrimSpace(req.Group),
		Address:      address,
		Port:         port,
		Username:     username,
		SSHProfile:   req.SSHProfile,
		OSFamily:     family,
		Protocol:     transport,
		Adoption:     domain.AdoptionPendingVerify,
		Reachability: domain.ReachabilityUnknown,
		Source:       source,
		CreatedAt:    now,
		UpdatedAt:    now,
	}, nil
}

// UpdateAddress changes the address or port of a device.
//
// A changed endpoint invalidates the binding: the device falls back to
// pending_verify and its host key must be confirmed again. An implicit trust
// carried over from the old address is never reused.
func (m *Manager) UpdateAddress(id, address string, port int) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.load(id)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	if device.Adoption == domain.AdoptionRevoked {
		return device, fmt.Errorf("%w: a revoked device cannot be reconfigured", ErrInvalidState)
	}
	lease, err := m.newInstallLease(id, context.Background())
	if err != nil {
		return device, err
	}
	defer lease.finish()
	address = strings.TrimSpace(address)
	if address == "" {
		return device, fmt.Errorf("%w: an address is required", ErrInvalidInput)
	}
	if port == 0 {
		switch deviceProtocol(device) {
		case domain.ProtocolADBTCP:
			port = 5555
		case domain.ProtocolADBTLS:
			return device, fmt.Errorf("%w: adb-tls requires an explicit wireless debugging port", ErrInvalidInput)
		default:
			port = 22
		}
	}
	if port < 1 || port > 65535 {
		return device, fmt.Errorf("%w: port out of range", ErrInvalidInput)
	}
	if device.Address == address && device.Port == port {
		return device, nil
	}

	if m.rotationPending(device) {
		return device, ErrInvalidState
	}
	if err := m.clearRootLocked(device); err != nil {
		return device, err
	}
	device.Address = address
	device.Port = port
	device.HostKeyAlgorithm = ""
	device.HostKeyFingerprint = ""
	device.HostKeyConfirmedAt = time.Time{}
	device.ObservedAlgorithm = ""
	device.ObservedFingerprint = ""
	device.ObservedAt = time.Time{}
	device.Reachability = domain.ReachabilityUnknown
	device.LastFailure = nil
	if device.Adoption != domain.AdoptionUnsupported {
		device.Adoption = domain.AdoptionPendingVerify
	}
	// An approval was granted for the old endpoint. Dropping the binding
	// therefore also voids every pending and every not yet consumed approval
	// of this device, in the same SQLite transaction as the endpoint change.
	now := m.clock()
	device.UpdatedAt = now
	voided, err := m.store.SaveDeviceAndCancelApprovals(device, now)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	if auditErr := m.audit("device_address_change", &device, domain.AuditDecisionBlocked, domain.ResultOK,
		fmt.Sprintf("the endpoint changed, so the host key binding was dropped, %d approval(s) were voided and the host key must be confirmed again", voided)); auditErr != nil {
		return device, fmt.Errorf("onboarding: the address changed but the audit record could not be written: %w", auditErr)
	}
	return device, nil
}

// MarkUnsupported records that a device cannot be taken over, with a reason.
func (m *Manager) MarkUnsupported(id, reason string) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.load(id)
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	if device.Adoption == domain.AdoptionRevoked {
		return device, fmt.Errorf("%w: a revoked device cannot be marked unsupported", ErrInvalidState)
	}
	lease, err := m.newInstallLease(id, context.Background())
	if err != nil {
		return device, err
	}
	defer lease.finish()
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return device, fmt.Errorf("%w: a reason is required", ErrInvalidInput)
	}
	if m.rotationPending(device) {
		return device, ErrInvalidState
	}
	if err := m.clearRootLocked(device); err != nil {
		return device, err
	}
	device.Adoption = domain.AdoptionUnsupported
	device.UnsupportedReason = reason
	device.Reachability = domain.ReachabilityUnknown
	if err := m.save(device); err != nil {
		return domain.OnboardDevice{}, err
	}
	if auditErr := m.audit("device_unsupported", &device, domain.AuditDecisionBlocked, domain.ResultOK,
		"operator marked the device as unsupported"); auditErr != nil {
		return device, fmt.Errorf("onboarding: the device was marked unsupported but the audit record could not be written: %w", auditErr)
	}
	return device, nil
}

// Wizard is the takeover guide and resumable step state shown to the
// operator. It never contains private key material.
type Wizard struct {
	RootPasswordState  string   `json:"rootPasswordState,omitempty"`
	SSHProfile         string   `json:"sshProfile,omitempty"`
	DeviceID           string   `json:"deviceId"`
	Code               string   `json:"code"`
	Alias              string   `json:"alias"`
	Address            string   `json:"address"`
	Port               int      `json:"port"`
	Username           string   `json:"username"`
	OSFamily           string   `json:"osFamily"`
	Protocol           string   `json:"protocol"`
	HostKeyAlgorithm   string   `json:"hostKeyAlgorithm"`
	HostKeyFingerprint string   `json:"hostKeyFingerprint"`
	KeyComment         string   `json:"keyComment"`
	AuthorizedKeyLine  string   `json:"authorizedKeyLine"`
	InstallCommand     string   `json:"installCommand"`
	SetupHint          string   `json:"setupHint,omitempty"`
	VerifySteps        []string `json:"verifySteps"`
	RemovalCommand     string   `json:"removalCommand"`
	RemovalMarkerHint  string   `json:"removalMarkerHint"`
	// Five explicitly separated onboarding steps: SSH reachability, verified
	// fingerprint, account and key, connection verification, authorization.
	Steps               []domain.WizardStep      `json:"steps"`
	CurrentStep         string                   `json:"currentStep"`
	Failure             *domain.OperationFailure `json:"failure,omitempty"`
	SSHReachable        bool                     `json:"sshReachable"`
	FingerprintVerified bool                     `json:"fingerprintVerified"`
	ConnectionVerified  bool                     `json:"connectionVerified"`
	CredentialStatus    domain.CredentialStatus  `json:"credentialStatus"`
	AuthorizationState  string                   `json:"authorizationState"`
	EntryModes          []string                 `json:"entryModes"`
	ResumeAvailable     bool                     `json:"resumeAvailable"`
	Paused              bool                     `json:"paused"`
}

// macOSSetupHint is the one platform specific step of the guide: on macOS the
// SSH server is off by default, so Remote Login has to be switched on before
// the key can be used at all.
const macOSSetupHint = "On macOS, switch Remote Login on first: System Settings -> General -> Sharing -> Remote Login. " +
	"The restricted account below is the macOS user the Remote Login service accepts."

// Wizard returns the resumable takeover state of a device. It works before
// and after the host key is confirmed so an interrupted onboarding can resume
// at the current step.
func (m *Manager) Wizard(id string) (Wizard, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.load(id)
	if err != nil {
		return Wizard{}, err
	}
	return m.wizardForDeviceLocked(device)
}

// windowsSetupHint is the platform specific step of the Windows guide.
//
// The trap it warns about is real: Windows OpenSSH does not read the
// authorized_keys of the profile of an Administrators-group account, it reads
// C:\ProgramData\ssh\administrators_authorized_keys instead, and that file
// may only be written by SYSTEM and Administrators. A key installed in the
// profile of such an account is silently ignored.
const windowsSetupHint = "On Windows, install the OpenSSH Server feature first (Settings -> Apps -> Optional features -> OpenSSH Server, then Start-Service sshd). " +
	"Use a dedicated local account that is NOT a member of the Administrators group: Windows OpenSSH redirects every Administrators-group user to C:\\ProgramData\\ssh\\administrators_authorized_keys, which only SYSTEM and Administrators may write, so a key installed in the profile of such an account is ignored. " +
	"The commands below install the key in the profile of the account HomeTower connects with."

// windowsInstallTemplate is the single copyable command that installs the
// device key on a Windows OpenSSH target. %s is the public key line, already
// rendered as a PowerShell single quoted string.
//
// The line is appended as UTF-8 without a BOM, and the ACL of both the
// directory and the file is reduced to the current user and SYSTEM with
// inheritance removed, which is what Windows OpenSSH requires.
const windowsInstallTemplate = "powershell -NoProfile -NonInteractive -Command \"" +
	"$d=Join-Path $env:USERPROFILE '.ssh'; " +
	"$null=New-Item -ItemType Directory -Force -Path $d; " +
	"$p=Join-Path $d 'authorized_keys'; " +
	"$line=%s; " +
	"if (-not ((Test-Path -LiteralPath $p) -and ([System.IO.File]::ReadAllText($p)).Contains($line))) { [System.IO.File]::AppendAllText($p, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false))) }; " +
	"$me=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name; " +
	"$g1=$me + ':(F)'; $g2='SYSTEM:(F)'; " +
	"$null=icacls $d /inheritance:r /grant:r $g1 /grant:r $g2; " +
	"$null=icacls $p /inheritance:r /grant:r $g1 /grant:r $g2\""

// windowsRemovalTemplate is the single copyable command that removes exactly
// the device key from a Windows OpenSSH target. %s is the public key line,
// already rendered as a PowerShell single quoted string.
//
// Every other line is written to a temporary file in the same directory, and
// only that file is moved over the account file, so the account is never
// truncated in place.
const windowsRemovalTemplate = "powershell -NoProfile -NonInteractive -Command \"" +
	"$p=Join-Path $env:USERPROFILE '.ssh\\authorized_keys'; " +
	"$d=Split-Path -Parent $p; " +
	"$line=%s; " +
	"$tmp=Join-Path $d ('.hometower-ak.' + [Guid]::NewGuid().ToString('N')); " +
	"$kept=New-Object System.Collections.Generic.List[string]; " +
	"if (Test-Path -LiteralPath $p) { foreach ($l in [System.IO.File]::ReadAllLines($p)) { if ($l.Trim() -ne $line.Trim()) { $kept.Add($l) } } }; " +
	"[System.IO.File]::WriteAllText($tmp, (($kept -join [Environment]::NewLine) + [Environment]::NewLine), (New-Object System.Text.UTF8Encoding($false))); " +
	"Move-Item -LiteralPath $tmp -Destination $p -Force\""

// psSingleQuoted renders a value as a PowerShell single quoted string, where
// a literal quote is written as two quotes.
//
// A control character is refused instead of escaped: a key line that carries
// one can never come from a key HomeTower generated, so the guide is not
// rendered from it at all.
func psSingleQuoted(value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("%w: the public key line is empty", ErrInvalidState)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: the public key line holds a control character", ErrInvalidState)
		}
	}
	return "'" + strings.ReplaceAll(value, "'", "''") + "'", nil
}

func wizardFor(device domain.OnboardDevice) (Wizard, error) {
	if deviceOSFamily(device) == domain.OSFamilyAndroid || isADBProtocol(deviceProtocol(device)) {
		return androidWizardFor(device)
	}
	public, _, _, _, err := sshkeyParse(device.PublicKey)
	line := device.PublicKey
	if err == nil {
		line = sshkey.AuthorizedKeyLine(public, device.KeyComment)
	}
	install := "install -d -m 700 ~/.ssh && printf '%s\n' '" + line + "' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
	// The removal writes a 0600 temporary file next to the account file and
	// renames it over the target, so the account is never truncated in place.
	// "grep -v" exits 1 when it removed every line, which is not an error
	// here: only a real grep failure (exit code 2, for example a missing file)
	// stops the replace.
	removal := "umask 077 && tmp=$(mktemp ~/.ssh/.hometower-ak.XXXXXX) && " +
		"{ grep -v -F -x '" + line + "' ~/.ssh/authorized_keys || [ $? -eq 1 ]; } > \"$tmp\" && " +
		"chmod 600 \"$tmp\" && mv \"$tmp\" ~/.ssh/authorized_keys"
	setupHint := ""
	switch deviceOSFamily(device) {
	case domain.OSFamilyMacOS:
		setupHint = macOSSetupHint
	case domain.OSFamilyWindows:
		quoted, err := psSingleQuoted(line)
		if err != nil {
			return Wizard{}, err
		}
		setupHint = windowsSetupHint
		install = fmt.Sprintf(windowsInstallTemplate, quoted)
		removal = fmt.Sprintf(windowsRemovalTemplate, quoted)
	}
	if device.SSHProfile == domain.SSHProfileOpenWrt {
		// LuCI manages this file. Never offer shell snippets intended for
		// OpenSSH or ask the operator to overwrite the whole key list.
		install, removal = "", ""
		setupHint = "Use LuCI → System → Administration → SSH Keys. Add the complete restricted line to /etc/dropbear/authorized_keys. To remove it, delete only that line."
	}
	return Wizard{
		SSHProfile:         device.SSHProfile,
		DeviceID:           device.ID,
		Code:               device.Code,
		Alias:              device.Alias,
		Address:            device.Address,
		Port:               device.Port,
		Username:           device.Username,
		OSFamily:           string(deviceOSFamily(device)),
		Protocol:           string(deviceProtocol(device)),
		HostKeyAlgorithm:   device.HostKeyAlgorithm,
		HostKeyFingerprint: device.HostKeyFingerprint,
		KeyComment:         device.KeyComment,
		AuthorizedKeyLine:  line,
		InstallCommand:     install,
		SetupHint:          setupHint,
		VerifySteps: []string{
			"Compare the host key fingerprint shown here with the fingerprint the device itself reports, over a channel you trust.",
			"Install the public key line in the restricted account of the device.",
			"Run the read-only verification in the console. Only a verified device becomes managed.",
		},
		RemovalCommand:    removal,
		RemovalMarkerHint: "the line to remove is the one whose comment is " + device.KeyComment,
	}, nil
}

// androidWizardFor renders the Android takeover guide. It never carries
// private key material; the authorized key line is the AOSP public key.
func androidWizardFor(device domain.OnboardDevice) (Wizard, error) {
	line := strings.TrimSpace(device.PublicKey)
	if line == "" || strings.ContainsAny(line, "\r\n\x00\t") {
		return Wizard{}, fmt.Errorf("%w: the AOSP ADB public key line is not usable", ErrInvalidState)
	}
	protocol := deviceProtocol(device)
	setupHint := "Android 11+ only: enable Developer Options -> Wireless Debugging, keep this device on the same local network, and pair/trust this host (Pair device with pairing code, then confirm this host on the Wireless Debugging paired devices screen). " +
		"To revoke HomeTower later, open Developer Options -> Wireless Debugging -> Paired devices and forget this host, or use Developer Options -> Revoke USB debugging authorizations."
	install := "Pair this host in Android 11+ Developer Options -> Wireless Debugging -> Pair device with pairing code, then trust the host key shown above."
	removal := "Developer Options -> Wireless Debugging -> Paired devices -> forget this host (or Developer Options -> Revoke USB debugging authorizations)."
	markerHint := "HomeTower never edits a file on the Android device; Android does not allow a client to remove its own ADB authorization remotely, so the operator revokes it in Developer Options and confirms the cleanup."
	steps := []string{
		"On Android 11+, open Developer Options -> Wireless Debugging and enter the IP address and port shown there when registering the device.",
		"Compare the TLS certificate fingerprint shown here with the device you intend to manage.",
		"Pair and trust this host from the device's Wireless Debugging screen.",
		"Run the read-only verification in the console. Only a verified device becomes managed.",
		"To remove HomeTower later, forget this host in Developer Options -> Wireless Debugging -> Paired devices and confirm the cleanup in the console.",
	}
	if protocol == domain.ProtocolADBTCP {
		setupHint = "Warning: adb-tcp (:5555) is an unencrypted plaintext LAN channel. " +
			"Use it only on a trusted local network such as an Android TV or a projector. " +
			"On the device enable Developer Options -> USB debugging (or Network debugging / ADB over network on Android TV and projectors), then accept the on-screen \"Allow USB debugging\" RSA prompt when HomeTower connects. " +
			"To revoke HomeTower later, open Developer Options -> Revoke USB debugging authorizations and remove this host from the device."
		install = "Confirm the on-screen \"Allow USB debugging\" RSA prompt on the Android device when HomeTower connects (select \"Always allow from this computer\" if shown)."
		removal = "Developer Options -> Revoke USB debugging authorizations (and forget this host under paired devices if the device offers it)."
		markerHint = "HomeTower never edits a file on the Android device; Android does not allow a client to remove its own ADB authorization remotely, so the operator revokes it in Developer Options and confirms the cleanup."
		steps = []string{
			"Remember that adb-tcp (:5555) is an unencrypted plaintext LAN channel; use it only on a trusted local network such as an Android TV or a projector.",
			"Enable Developer Options -> USB debugging (or Network debugging / ADB over network) on the device.",
			"Compare the plaintext endpoint marker shown here with the device you intend to manage.",
			"Run the read-only verification in the console and accept the on-screen \"Allow USB debugging\" RSA prompt on the device. Only a verified device becomes managed.",
			"To remove HomeTower later, use Developer Options -> Revoke USB debugging authorizations and confirm the cleanup in the console.",
		}
	}
	return Wizard{
		DeviceID:           device.ID,
		Code:               device.Code,
		Alias:              device.Alias,
		Address:            device.Address,
		Port:               device.Port,
		Username:           device.Username,
		OSFamily:           string(domain.OSFamilyAndroid),
		Protocol:           string(protocol),
		HostKeyAlgorithm:   device.HostKeyAlgorithm,
		HostKeyFingerprint: device.HostKeyFingerprint,
		KeyComment:         device.KeyComment,
		AuthorizedKeyLine:  line,
		InstallCommand:     install,
		SetupHint:          setupHint,
		VerifySteps:        steps,
		RemovalCommand:     removal,
		RemovalMarkerHint:  markerHint,
	}, nil
}
