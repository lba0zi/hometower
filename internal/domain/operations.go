package domain

import "time"

// CredentialStatus is the operator visible state of the device credential.
//
// The private key itself is never returned or persisted in the ledger; the
// status only distinguishes a stored secret from a missing, locked or revoked
// credential so the console can give an actionable warning.
type CredentialStatus string

const (
	CredentialNone               CredentialStatus = "none"
	CredentialStored             CredentialStatus = "stored"
	CredentialMissing            CredentialStatus = "missing"
	CredentialRevoked            CredentialStatus = "revoked"
	CredentialKeyringLocked      CredentialStatus = "keyring_locked"
	CredentialKeyringUnavailable CredentialStatus = "keyring_unavailable"
)

// OperationOutcome is the shared, future compatible outcome vocabulary for
// onboarding, read-only operations and the later configuration change pilot.
//
// The first group is emitted by M1; the remaining values are reserved so M2
// and M3 results can share one vocabulary without changing earlier fields.
type OperationOutcome string

const (
	OutcomeOK               OperationOutcome = "ok"
	OutcomePendingApproval  OperationOutcome = "pending_approval"
	OutcomeDenied           OperationOutcome = "denied"
	OutcomeFailed           OperationOutcome = "failed"
	OutcomeCanceled         OperationOutcome = "canceled"
	OutcomeExpired          OperationOutcome = "expired"
	OutcomeConflict         OperationOutcome = "conflict"
	OutcomeTimeout          OperationOutcome = "timeout"
	OutcomeDisconnected     OperationOutcome = "disconnected"
	OutcomeStatusUnknown    OperationOutcome = "status_unknown"
	OutcomeInvalidContent   OperationOutcome = "invalid_content"
	OutcomeStaleVersion     OperationOutcome = "stale_version"
	OutcomeRecoveryRequired OperationOutcome = "recovery_required"
)

// Valid reports whether o is a known outcome value.
func (o OperationOutcome) Valid() bool {
	switch o {
	case OutcomeOK, OutcomePendingApproval, OutcomeDenied, OutcomeFailed,
		OutcomeCanceled, OutcomeExpired, OutcomeConflict, OutcomeTimeout,
		OutcomeDisconnected, OutcomeStatusUnknown, OutcomeInvalidContent,
		OutcomeStaleVersion, OutcomeRecoveryRequired:
		return true
	default:
		return false
	}
}

// OperationFailure gives a failed onboarding or operation step a stable code,
// a clear message and one executable next step. It never contains secrets,
// raw commands, raw output or arbitrary remote text.
type OperationFailure struct {
	Code      string           `json:"code"`
	Stage     string           `json:"stage"`
	Message   string           `json:"message"`
	NextStep  string           `json:"nextStep"`
	Outcome   OperationOutcome `json:"outcome"`
	Retryable bool             `json:"retryable"`
}

// WizardStep is one step of the device onboarding wizard. Status is one of
// pending, current, done or blocked, and a step is only done when the backend
// can prove it from the ledger or keyring.
type WizardStep struct {
	Key    string `json:"key"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Onboarding step keys shared by the backend and the console.
const (
	StepSSHReachable        = "ssh_reachable"
	StepFingerprintVerified = "fingerprint_verified"
	StepAccountKey          = "account_key"
	StepConnectionVerified  = "connection_verified"
	StepAuthorization       = "authorization"
)

// AuthorizationScope names what an operator may later grant to an agent for
// one device. M1 only persists the existing read-only Actions; the extra
// scopes are defined now so later migrations and UI do not need to rename
// policy values. Unknown values are always refused.
type AuthorizationScope string

const (
	ScopeViewStatus   AuthorizationScope = "view_status"
	ScopeReadFile     AuthorizationScope = "read_file"
	ScopeDownloadFile AuthorizationScope = "download_file"
	ScopeSubmitChange AuthorizationScope = "submit_change"
	ScopeApplyChange  AuthorizationScope = "apply_change"
)

// AuthorizationScopes lists the operator grantable scopes in stable order.
func AuthorizationScopes() []AuthorizationScope {
	return []AuthorizationScope{ScopeViewStatus, ScopeReadFile, ScopeDownloadFile, ScopeSubmitChange, ScopeApplyChange}
}

// Known reports whether s is one of the defined authorization scopes.
func (s AuthorizationScope) Known() bool {
	switch s {
	case ScopeViewStatus, ScopeReadFile, ScopeDownloadFile, ScopeSubmitChange, ScopeApplyChange:
		return true
	default:
		return false
	}
}

// OperationRecord is the shape a future M2/M3 operation log can project
// without exposing file content, commands or credentials. M1 audit records
// remain the source of device operation history.
type OperationRecord struct {
	ID         string           `json:"id"`
	DeviceCode string           `json:"deviceCode"`
	ClientCode string           `json:"clientCode,omitempty"`
	Action     string           `json:"action"`
	Outcome    OperationOutcome `json:"outcome"`
	RequestID  string           `json:"requestId,omitempty"`
	ApprovalID string           `json:"approvalId,omitempty"`
	Summary    string           `json:"summary,omitempty"`
	StartedAt  time.Time        `json:"startedAt"`
	FinishedAt time.Time        `json:"finishedAt,omitempty"`
	NextStep   string           `json:"nextStep,omitempty"`
}

const (
	ActionServiceControl   Action = "service_control"
	ActionProcessTerminate Action = "process_terminate"
)

func (a Action) OperationProposal() bool {
	return a == ActionServiceControl || a == ActionProcessTerminate
}
