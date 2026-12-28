package domain

import (
	"errors"
	"time"
)

// Decision is the operator decision recorded on an approval.
type Decision string

const (
	DecisionPending  Decision = "pending"
	DecisionApproved Decision = "approved"
	DecisionDenied   Decision = "denied"
	// DecisionCanceled marks an approval that was voided before it could be
	// used: a revoked grant or an engaged emergency stop cancels every
	// pending and every not yet consumed approved record.
	DecisionCanceled Decision = "canceled"
)

// Approval errors.
var (
	ErrApprovalNotPending = errors.New("approval is not pending")
	ErrApprovalExpired    = errors.New("approval expired")
	ErrApprovalConsumed   = errors.New("approval was already used")
	ErrApprovalMismatch   = errors.New("approval does not match the request")
	ErrApprovalCanceled   = errors.New("approval was canceled")
)

// Approval is a one-time authorization for exactly one call.
//
// An approval is bound to the request ID, the client, the device, the action,
// the normalized arguments and the policy version that created it. It expires
// and, when SingleUse is true, it may be consumed at most once.
type Approval struct {
	CommandPreview string    `json:"commandPreview,omitempty"`
	CommandTarget  string    `json:"commandTarget,omitempty"`
	RequestID      string    `json:"requestId"`
	Client         ClientID  `json:"client"`
	DeviceID       string    `json:"deviceId"`
	DeviceCode     string    `json:"deviceCode,omitempty"`
	Action         Action    `json:"action"`
	NormalizedArgs string    `json:"normalizedArgs,omitempty"`
	PolicyVersion  string    `json:"policyVersion"`
	CreatedAt      time.Time `json:"createdAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
	SingleUse      bool      `json:"singleUse"`
	Decision       Decision  `json:"decision"`
	DecidedAt      time.Time `json:"decidedAt,omitempty"`
	ConsumedAt     time.Time `json:"consumedAt,omitempty"`
	CanceledAt     time.Time `json:"canceledAt,omitempty"`
}

// Expired reports whether the approval is past its expiry at now.
func (a Approval) Expired(now time.Time) bool {
	return !a.ExpiresAt.IsZero() && now.After(a.ExpiresAt)
}

// Consumed reports whether a single-use approval was already used.
func (a Approval) Consumed() bool { return !a.ConsumedAt.IsZero() }

// Canceled reports whether the approval was voided before it was used.
func (a Approval) Canceled() bool { return a.Decision == DecisionCanceled }

// Usable reports whether the approval may authorize a call at now.
//
// A canceled, consumed, expired or not yet approved record is never usable.
func (a Approval) Usable(now time.Time) bool {
	return a.Decision == DecisionApproved && !a.Canceled() && !a.Consumed() && !a.Expired(now)
}

// Matches reports whether the approval is bound to exactly this request.
func (a Approval) Matches(client ClientID, deviceID string, action Action, normalizedArgs string) bool {
	return a.Client == client && a.DeviceID == deviceID && a.Action == action && a.NormalizedArgs == normalizedArgs
}

// Approve records an operator approval.
func (a *Approval) Approve(now time.Time) error {
	if a.Canceled() {
		return ErrApprovalCanceled
	}
	if a.Decision != DecisionPending {
		return ErrApprovalNotPending
	}
	if a.Expired(now) {
		return ErrApprovalExpired
	}
	a.Decision = DecisionApproved
	a.DecidedAt = now
	return nil
}

// Deny records an operator denial.
func (a *Approval) Deny(now time.Time) error {
	if a.Canceled() {
		return ErrApprovalCanceled
	}
	if a.Decision != DecisionPending {
		return ErrApprovalNotPending
	}
	a.Decision = DecisionDenied
	a.DecidedAt = now
	return nil
}

// Cancel voids the approval. A pending request, or an approved record that was
// never consumed, can be canceled; a denied, already canceled or already
// consumed record cannot. A canceled approval can never be approved, denied,
// consumed or reused.
func (a *Approval) Cancel(now time.Time) error {
	if a.Canceled() {
		return ErrApprovalCanceled
	}
	if a.Consumed() {
		return ErrApprovalConsumed
	}
	if a.Decision != DecisionPending && a.Decision != DecisionApproved {
		return ErrApprovalNotPending
	}
	a.Decision = DecisionCanceled
	a.DecidedAt = now
	a.CanceledAt = now
	return nil
}

// Consume marks a usable approval as used. Replaying a consumed approval
// returns ErrApprovalConsumed.
func (a *Approval) Consume(now time.Time) error {
	if a.Consumed() {
		return ErrApprovalConsumed
	}
	if a.Canceled() {
		return ErrApprovalCanceled
	}
	if a.Decision != DecisionApproved {
		return ErrApprovalNotPending
	}
	if a.Expired(now) {
		return ErrApprovalExpired
	}
	a.ConsumedAt = now
	return nil
}

// Clone returns a copy of the approval.
func (a Approval) Clone() Approval { return a }
