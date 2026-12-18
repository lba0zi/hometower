package domain

import (
	"strings"
	"time"
)

// ProposalStatus is the lifecycle state of an agent onboarding proposal.
type ProposalStatus string

const (
	ProposalPending  ProposalStatus = "pending"
	ProposalApproved ProposalStatus = "approved"
	ProposalRejected ProposalStatus = "rejected"
	ProposalExpired  ProposalStatus = "expired"
	ProposalCanceled ProposalStatus = "canceled"
)

// Valid reports whether s is a known proposal status.
func (s ProposalStatus) Valid() bool {
	switch s {
	case ProposalPending, ProposalApproved, ProposalRejected, ProposalExpired, ProposalCanceled:
		return true
	default:
		return false
	}
}

// ProposalTTL is how long a pending onboarding proposal stays valid.
const ProposalTTL = 15 * time.Minute

// OnboardingProposal is a pending proposal submitted by an MCP client and
// confirmed or rejected on the local console. It is never a registration, an
// authorization or a connection by itself.
type OnboardingProposal struct {
	ID                string         `json:"id"`
	ClientID          string         `json:"clientId"`
	ClientName        string         `json:"clientName"`
	LeadID            string         `json:"leadId"`
	LeadRef           string         `json:"leadRef"`
	DeviceName        string         `json:"deviceName"`
	Vendor            string         `json:"vendor"`
	DeviceKind        string         `json:"deviceKind"`
	OSHint            OSFamily       `json:"osHint"`
	ProtocolHint      DeviceProtocol `json:"protocolHint"`
	Port              int            `json:"port"`
	SuggestedAlias    string         `json:"suggestedAlias"`
	SuggestedUsername string         `json:"suggestedUsername"`
	Note              string         `json:"note"`
	Status            ProposalStatus `json:"status"`
	DeviceID          string         `json:"deviceId"`
	CreatedAt         time.Time      `json:"createdAt"`
	ExpiresAt         time.Time      `json:"expiresAt"`
	DecidedAt         time.Time      `json:"decidedAt,omitempty"`
}

// Expired reports whether the proposal is past its expiry at now.
func (p OnboardingProposal) Expired(now time.Time) bool {
	return !p.ExpiresAt.IsZero() && now.After(p.ExpiresAt)
}

// Clone returns a copy of the proposal.
func (p OnboardingProposal) Clone() OnboardingProposal { return p }

// IsPrivilegedUsername reports whether a username names a built-in privileged
// account. HomeTower refuses these so a copied key never lands in an
// administrator or system account.
func IsPrivilegedUsername(username string) bool {
	switch strings.ToLower(strings.TrimSpace(username)) {
	case "root", "administrator", "admin", "system":
		return true
	default:
		return false
	}
}
