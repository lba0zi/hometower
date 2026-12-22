package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
	"unicode/utf8"
)

// MaxRegisteredFileBytes is the small-file limit of the read-only and config
// change pilot. Larger files are refused at registration and at read/write
// time.
const MaxRegisteredFileBytes = 32 * 1024

// RegisteredFile is one owner-registered ordinary text file of a Linux SSH
// device. Ref is a stable opaque handle that contains no path; AllowChange is
// an explicit owner opt-in that is off by default and is required for any M3
// configuration change. The local console management API sees Path for
// operator management, while the agent boundary only ever receives Ref, Label
// and metadata.
type RegisteredFile struct {
	Ref         string    `json:"fileRef"`
	DeviceID    string    `json:"deviceId,omitempty"`
	Label       string    `json:"label"`
	Path        string    `json:"path,omitempty"`
	AllowChange bool      `json:"allowChange"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// Clone returns a copy of the registered file.
func (f RegisteredFile) Clone() RegisteredFile { return f }

// ContentSHA256 returns the lowercase hex SHA-256 of file content.
func ContentSHA256(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// ValidateConfigContent enforces the small ordinary UTF-8 text rules for a
// proposed configuration change. It never accepts binary data, NUL bytes,
// unexpected control characters or content above the small file cap.
func ValidateConfigContent(content string) error {
	if len(content) > MaxRegisteredFileBytes {
		return errors.New("content exceeds the 32 KiB small text file limit")
	}
	if !utf8.ValidString(content) {
		return errors.New("content must be valid UTF-8 text")
	}
	for _, r := range content {
		if r == utf8.RuneError || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0 || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f {
			return errors.New("content contains a forbidden control character")
		}
	}
	return nil
}

// Change kind and status constants for M3.
const (
	ChangeKindUpdate  = "update"
	ChangeKindRestore = "restore"

	RequesterKindClient   = "client"
	RequesterKindOperator = "operator"

	ChangeStatusPendingApproval = "pending_approval"
	ChangeStatusApproved        = "approved"
	ChangeStatusDenied          = "denied"
	ChangeStatusCanceled        = "canceled"
	ChangeStatusExpired         = "expired"
	ChangeStatusApplying        = "applying"
	ChangeStatusApplied         = "applied"
	ChangeStatusConflict        = "conflict"
	ChangeStatusFailed          = "failed"
	ChangeStatusStatusUnknown   = "status_unknown"
)

// ChangeRequest is one owner-confirmed configuration change binding. The old
// and new file bodies are kept in owner-only local blobs, never in this
// ledger row, and the audit trail records only identifiers and result codes.
type ChangeRequest struct {
	RequestID        string    `json:"requestId"`
	Kind             string    `json:"kind"`
	RequesterKind    string    `json:"requesterKind"`
	ClientID         string    `json:"clientId,omitempty"`
	ClientCode       string    `json:"clientCode,omitempty"`
	DeviceID         string    `json:"deviceId"`
	DeviceCode       string    `json:"deviceCode,omitempty"`
	FileRef          string    `json:"fileRef"`
	FileLabel        string    `json:"fileLabel,omitempty"`
	BaseSHA256       string    `json:"baseSha256"`
	BaseSize         int64     `json:"baseSizeBytes"`
	NewSHA256        string    `json:"newSha256"`
	NewSize          int64     `json:"newSizeBytes"`
	PolicyVersion    string    `json:"policyVersion"`
	RestoreOf        string    `json:"restoreOf,omitempty"`
	Status           string    `json:"status"`
	ResultCode       string    `json:"resultCode,omitempty"`
	Outcome          string    `json:"outcome,omitempty"`
	Message          string    `json:"message,omitempty"`
	FileWritten      bool      `json:"fileWritten"`
	ReadBackVerified bool      `json:"readBackVerified"`
	ServiceEffect    string    `json:"serviceEffect,omitempty"`
	Binding          string    `json:"-"`
	ExpiresAt        time.Time `json:"expiresAt"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
	AppliedAt        time.Time `json:"appliedAt,omitempty"`
}
