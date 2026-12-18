package server

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/onboarding"
)

func TestLocalStatusMapsApprovalStatesToConflict(t *testing.T) {
	for _, err := range []error{
		domain.ErrApprovalNotPending,
		domain.ErrApprovalExpired,
		domain.ErrApprovalCanceled,
		domain.ErrApprovalConsumed,
		fmt.Errorf("wrapped: %w", domain.ErrApprovalNotPending),
	} {
		status, code := localStatus(err)
		if status != http.StatusConflict || code != "approval_conflict" {
			t.Fatalf("%v must map to 409 approval_conflict, got %d %s", err, status, code)
		}
	}
}

func TestLocalStatusMapsACredentialDeleteFailure(t *testing.T) {
	status, code := localStatus(onboarding.ErrCredentialDeleteFailed)
	if status != http.StatusConflict || code != "credential_delete_failed" {
		t.Fatalf("a credential delete failure must map to 409, got %d %s", status, code)
	}

	// A locked keyring stays a service problem, even when it is the reason
	// the credential could not be deleted.
	locked := fmt.Errorf("%w: %w", onboarding.ErrCredentialDeleteFailed, keyring.ErrKeyringLocked)
	status, code = localStatus(locked)
	if status != http.StatusServiceUnavailable || code != "keyring_locked" {
		t.Fatalf("a locked keyring must map to 503, got %d %s", status, code)
	}
}

func TestLocalStatusMapsTheGateNotFoundErrorsTo404(t *testing.T) {
	for _, err := range []error{
		control.ErrClientNotFound,
		control.ErrDeviceNotFound,
		control.ErrGrantNotFound,
		control.ErrApprovalNotFound,
		fmt.Errorf("wrapped: %w", control.ErrGrantNotFound),
	} {
		status, code := localStatus(err)
		if status != http.StatusNotFound || code != "not_found" {
			t.Fatalf("%v must map to 404 not_found, got %d %s", err, status, code)
		}
	}
}

func TestLocalStatusMapsTheGateInvalidInputTo400(t *testing.T) {
	status, code := localStatus(fmt.Errorf("wrapped: %w", control.ErrInvalidInput))
	if status != http.StatusBadRequest || code != "invalid_input" {
		t.Fatalf("an invalid input must map to 400 invalid_input, got %d %s", status, code)
	}
}

func TestLocalStatusMapsTheGateStateErrorsTo409(t *testing.T) {
	for _, err := range []error{
		control.ErrEmergencyStopState,
		control.ErrEmergencyStopEngaged,
		control.ErrNotAnAgentApproval,
		control.ErrNoCredential,
		control.ErrClientRevoked,
		control.ErrPolicyChanged,
		fmt.Errorf("wrapped: %w", control.ErrNotAnAgentApproval),
	} {
		status, code := localStatus(err)
		if status != http.StatusConflict || code != "conflict" {
			t.Fatalf("%v must map to 409 conflict, got %d %s", err, status, code)
		}
	}
}
