package control

import (
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestTaskFailureGuidance(t *testing.T) {
	for action, hint := range map[domain.Action]string{
		domain.ActionTaskCreate: "task center",
		domain.ActionTaskCancel: "task_status",
	} {
		for _, res := range []domain.CallResult{
			{ResultCode: domain.ResultStatusUnknown},
			{ResultCode: domain.ResultAuditUnavailable, Message: "audit write failed"},
			{ResultCode: domain.ResultError, Message: "timeout"},
			{ResultCode: domain.ResultError, Outcome: domain.OutcomeStatusUnknown, Failure: &domain.OperationFailure{Retryable: true, NextStep: "retry"}},
		} {
			got := decorateCallResult(action, res)
			if got.Failure == nil || got.Failure.Retryable || !strings.Contains(got.Failure.NextStep, hint) {
				t.Fatalf("%s: %+v %+v", action, got, got.Failure)
			}
		}
	}
	read := decorateCallResult(domain.ActionTaskStatus, domain.CallResult{ResultCode: domain.ResultError, Message: "timeout"})
	if read.Failure == nil || !read.Failure.Retryable {
		t.Fatalf("status read: %+v", read)
	}
}

func TestClientRecoveryGuidance(t *testing.T) {
	for action, hint := range map[domain.Action]string{
		domain.ActionSystemHealth: "request_access", domain.ActionDirectory: "directory",
		domain.ActionFileUpload: "directory", domain.ActionCommandRun: "request_access",
	} {
		msg := nextStepForResult(action, domain.CallResult{ResultCode: domain.ResultDeniedNotAuthorized})
		if !strings.Contains(msg, hint) {
			t.Fatalf("%s: %s", action, msg)
		}
	}
	for action, hint := range map[domain.Action]string{
		domain.ActionServiceControl: "approval_status", domain.ActionFileUpload: "change_status",
		domain.ActionConfigUpdate: "change_status", domain.ActionProcessTerminate: "approval_status",
	} {
		for _, failure := range []*domain.OperationFailure{nil, {Retryable: true, NextStep: "retry"}} {
			out := decorateCallResult(action, domain.CallResult{ResultCode: domain.ResultStatusUnknown, Failure: failure})
			if out.Failure == nil || out.Failure.Retryable || !strings.Contains(out.Failure.NextStep, hint) {
				t.Fatalf("%s: %+v", action, out.Failure)
			}
		}
	}
}
