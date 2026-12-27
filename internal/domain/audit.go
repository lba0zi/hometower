package domain

import "time"

// AuditDecision is the coarse decision written to an audit record.
type AuditDecision string

const (
	AuditDecisionAutoAllowed     AuditDecision = "auto_allowed"
	AuditDecisionApprovalPending AuditDecision = "approval_pending"
	AuditDecisionApproved        AuditDecision = "approved"
	AuditDecisionDenied          AuditDecision = "denied"
	AuditDecisionBlocked         AuditDecision = "blocked"
	AuditDecisionFailed          AuditDecision = "failed"
	// AuditDecisionInterrupted marks a call that was cut off by the emergency
	// stop while it was running, so nobody can tell whether the remote side
	// finished. It is always paired with ResultStatusUnknown.
	AuditDecisionInterrupted AuditDecision = "interrupted"
)

// ResultCode is the machine readable outcome of a call.
type ResultCode string

const (
	ResultOK                     ResultCode = "ok"
	ResultApprovalPending        ResultCode = "approval_pending"
	ResultInvalidArgs            ResultCode = "invalid_args"
	ResultUnknownTool            ResultCode = "unknown_tool"
	ResultBlockedEmergencyStop   ResultCode = "blocked_emergency_stop"
	ResultDeniedUnknownClient    ResultCode = "denied_unknown_client"
	ResultDeniedNotAuthorized    ResultCode = "denied_not_authorized"
	ResultDeniedGrantRevoked     ResultCode = "denied_grant_revoked"
	ResultDeniedDeviceUnknown    ResultCode = "denied_device_unknown"
	ResultDeniedDeviceNotManaged ResultCode = "denied_device_not_managed"
	ResultDeniedDeviceOffline    ResultCode = "denied_device_offline"
	ResultDeniedApprovalDenied   ResultCode = "denied_approval_denied"
	ResultDeniedApprovalReplay   ResultCode = "denied_approval_replayed"
	ResultDeniedApprovalExpired  ResultCode = "denied_approval_expired"
	ResultNotFound               ResultCode = "not_found"
	ResultError                  ResultCode = "error"
	// ResultDeniedClientRevoked means the calling credential was revoked.
	ResultDeniedClientRevoked ResultCode = "denied_client_revoked"
	// ResultDeniedServiceNotAllowed means the requested service identifier is
	// not on the preset whitelist of the device. No approval is opened and no
	// connection is made.
	ResultDeniedServiceNotAllowed ResultCode = "denied_service_not_allowed"
	// ResultDeniedMountNotAllowed means the requested mount point is not on
	// the preset whitelist of the device.
	ResultDeniedMountNotAllowed ResultCode = "denied_mount_not_allowed"
	// ResultDeniedPolicyChanged means the approval was created under a policy
	// version that is no longer in force.
	ResultDeniedPolicyChanged ResultCode = "denied_policy_changed"
	// ResultAuditUnavailable means the audit record could not be written, so
	// the call was refused before anything ran on the managed device.
	ResultAuditUnavailable ResultCode = "audit_unavailable"
	// ResultStatusUnknown means the call was interrupted by the emergency stop
	// and the remote outcome cannot be confirmed.
	ResultStatusUnknown ResultCode = "status_unknown"
	// ResultDeniedKeyring means no usable secure keyring, so no credential can
	// be read for the managed device.
	ResultDeniedKeyring ResultCode = "denied_keyring"
	// ResultDeniedHostKeyMismatch means the remote presented a different host
	// key than the confirmed binding; the connection was aborted.
	ResultDeniedHostKeyMismatch ResultCode = "denied_host_key_mismatch"
	// ResultDeniedScope means the client did not opt into an onboarding
	// co-pilot capability.
	ResultDeniedScope ResultCode = "denied_scope"
	// ResultDeniedEmergencyStop means the emergency stop refused a co-pilot
	// onboarding call.
	ResultDeniedEmergencyStop ResultCode = "denied_emergency_stop"
	// ResultDeniedInvalidArgument means an onboarding argument was refused,
	// for example a privileged username.
	ResultDeniedInvalidArgument ResultCode = "denied_invalid_argument"
	// ResultDeniedDevicePaused means the device access was paused by the
	// operator; the binding stays intact but no call may run.
	ResultDeniedDevicePaused ResultCode = "denied_device_paused"
	// ResultDeniedClientPaused means the calling client was paused by the
	// operator; its credential is retained but refused until resumed.
	ResultDeniedClientPaused ResultCode = "denied_client_paused"
	// ResultDeniedFileNotAllowed means the file reference is not a locally
	// registered opaque reference for this device, or looks like a path.
	ResultDeniedFileNotAllowed    ResultCode = "denied_file_not_allowed"
	ResultDeniedHealthUnsupported ResultCode = "denied_health_unsupported"

	// ResultDeniedFileUnsupported means registered file reads are not
	// supported for the device platform or transport.
	ResultDeniedFileUnsupported ResultCode = "denied_file_unsupported"
	// ResultFileTooLarge means the remote file exceeds the small file cap.
	ResultFileTooLarge ResultCode = "file_too_large"
	// ResultFileInvalidContent means the remote content is not ordinary
	// UTF-8 text or contains forbidden control bytes.
	ResultFileInvalidContent ResultCode = "file_invalid_content"
	// ResultFileNotFound means the registered file is absent or unreadable.
	ResultFileNotFound ResultCode = "file_not_found"
	// ResultDeniedSymlink means the remote path resolves through a symlink or
	// is not a regular file; the read was refused.
	ResultDeniedSymlink ResultCode = "denied_symlink"
	// M3 configuration change results.
	ResultDeniedChangeNotAllowed  ResultCode = "denied_change_not_allowed"
	ResultChangeConflict          ResultCode = "change_conflict"
	ResultChangeInvalidContent    ResultCode = "change_invalid_content"
	ResultWriteBackupFailed       ResultCode = "write_backup_failed"
	ResultWriteFailed             ResultCode = "write_failed"
	ResultWriteVerificationFailed ResultCode = "write_verification_failed"
	ResultChangeNotFound          ResultCode = "change_not_found"
)

// AuditEvent is a redacted record of one call.
//
// The struct has no field for a raw command, raw output, credential, personal
// path or network address: those cannot be recorded even by mistake. Free
// text lives only in Note and is sanitized by internal/audit before storage.
type AuditEvent struct {
	ID            string        `json:"id"`
	Time          time.Time     `json:"time"`
	ClientCode    string        `json:"clientCode"`
	DeviceCode    string        `json:"deviceCode"`
	Action        string        `json:"action"`
	Decision      AuditDecision `json:"decision"`
	ResultCode    ResultCode    `json:"resultCode"`
	RequestID     string        `json:"requestId,omitempty"`
	PolicyVersion string        `json:"policyVersion"`
	DurationMS    int64         `json:"durationMs"`
	Note          string        `json:"note,omitempty"`
}
