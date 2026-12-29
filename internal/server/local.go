package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/lba0zi/hometower/internal/buildinfo"
	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/onboarding"
)

// wireControlCoordination connects the onboarding manager to the control
// emergency-stop check and cancellation coordinator. It is safe to call on
// every local request that starts a takeover mutation.
func (s *Server) wireControlCoordination() {
	if s.cfg.Control == nil || s.cfg.Onboarding == nil {
		return
	}
	controlManager := s.cfg.Control
	s.cfg.Onboarding.SetStopCoordinator(controlManager.EmergencyStopActive, controlManager.RegisterOperation)
}

func (s *Server) localRoutes() {
	s.mux.HandleFunc("GET /api/local/devices", s.localDevices)
	s.mux.HandleFunc("POST /api/local/devices", s.localAddDevice)
	s.mux.HandleFunc("POST /api/local/devices/import", s.localImportSSH)
	s.mux.HandleFunc("POST /api/local/device-groups", s.localMoveGroup)
	s.mux.HandleFunc("GET /api/local/devices/{id}/resources", func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Control == nil {
			http.NotFound(w, r)
			return
		}
		history, err := s.cfg.Control.ResourceHistory(r.PathValue("id"), r.URL.Query().Get("range"))
		if err != nil {
			s.writeLocalError(w, err, nil)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, history)
	})
	s.mux.HandleFunc("GET /api/local/devices/{id}", s.localDeviceDetail)
	s.mux.HandleFunc("PATCH /api/local/devices/{id}", s.localDeviceMetadata)
	s.mux.HandleFunc("POST /api/local/devices/{id}/metadata", s.localDeviceMetadata)
	s.mux.HandleFunc("DELETE /api/local/devices/{id}", s.localRemoveDevice)
	s.mux.HandleFunc("POST /api/local/devices/{id}/pause", s.localPauseDevice)
	s.mux.HandleFunc("POST /api/local/devices/{id}/resume", s.localResumeDevice)
	s.mux.HandleFunc("POST /api/local/devices/{id}/retest", s.localReconnect)
	s.mux.HandleFunc("POST /api/local/devices/{id}/address", s.localUpdateAddress)
	s.mux.HandleFunc("POST /api/local/devices/{id}/unsupported", s.localUnsupported)
	s.mux.HandleFunc("POST /api/local/devices/{id}/probe", s.localProbe)
	s.mux.HandleFunc("POST /api/local/devices/{id}/confirm", s.localConfirm)
	s.mux.HandleFunc("GET /api/local/devices/{id}/wizard", s.localWizard)
	s.mux.HandleFunc("POST /api/local/devices/{id}/verify", s.localVerify)
	s.mux.HandleFunc("POST /api/local/devices/{id}/reconnect", s.localReconnect)
	s.mux.HandleFunc("POST /api/local/devices/{id}/revoke", s.localRevoke)
	s.mux.HandleFunc("POST /api/local/devices/{id}/cleanup/retry", s.localCleanupRetry)
	s.mux.HandleFunc("POST /api/local/devices/{id}/cleanup/confirm", s.localCleanupConfirm)
	s.mux.HandleFunc("POST /api/local/devices/{id}/maintain-ssh", s.stepUp(s.localMaintainSSH))
	s.mux.HandleFunc("POST /api/local/devices/{id}/rotate-key", s.stepUp(s.localRotateKey))
	s.mux.HandleFunc("POST /api/local/devices/{id}/install-key", s.stepUp(s.localInstallKey))
	s.mux.HandleFunc("POST /api/local/devices/{id}/android-pair", s.stepUp(s.localAndroidPair))
	s.mux.HandleFunc("POST /api/local/devices/{id}/ssh-profiles", s.localSSHProfiles)
	s.mux.HandleFunc("POST /api/local/devices/{id}/platform", s.localPlatform)
	s.mux.HandleFunc("POST /api/local/devices/{id}/forget-root-password", s.localForgetRootPassword)

	s.mux.HandleFunc("GET /api/local/changes", s.localChanges)
	s.mux.HandleFunc("POST /api/local/changes", s.localChanges)
	s.mux.HandleFunc("POST /api/local/changes/{id}/{decision}", s.localChanges)
	s.mux.HandleFunc("GET /api/local/files", s.localAllFiles)
	s.mux.HandleFunc("GET /api/local/devices/{id}/files", s.localDeviceFiles)
	s.mux.HandleFunc("POST /api/local/devices/{id}/files", s.stepUp(s.localRegisterFile))
	s.mux.HandleFunc("DELETE /api/local/devices/{id}/files/{ref}", s.stepUp(s.localDeleteFile))
	s.mux.HandleFunc("POST /api/local/devices/{id}/files/{ref}/delete", s.stepUp(s.localDeleteFile))
	s.mux.HandleFunc("GET /api/local/devices/{id}/files/{ref}/read", s.localReadFile)
	s.mux.HandleFunc("GET /api/local/devices/{id}/files/{ref}/download", s.localDownloadFile)

	s.mux.HandleFunc("GET /api/local/proposals", s.localProposals)
	s.mux.HandleFunc("POST /api/local/proposals/{id}/approve", s.stepUp(s.localProposalApprove))
	s.mux.HandleFunc("POST /api/local/proposals/{id}/reject", s.localProposalReject)

	s.mux.HandleFunc("GET /api/local/leads", s.localLeads)
	s.mux.HandleFunc("POST /api/local/leads/scan", s.localScan)
	s.mux.HandleFunc("PATCH /api/local/leads/{id}", s.localLeadCorrect)
	s.mux.HandleFunc("POST /api/local/leads/{id}/correct", s.localLeadCorrect)
	s.mux.HandleFunc("POST /api/local/leads/{id}/merge", s.localMergeLeads)
	s.mux.HandleFunc("POST /api/local/leads/{id}/restore", s.localLeadRestore)
	s.mux.HandleFunc("POST /api/local/leads/{id}/ignore", s.localLeadIgnore)
	s.mux.HandleFunc("POST /api/local/leads/{id}/unsupported", s.localLeadUnsupported)
	s.mux.HandleFunc("POST /api/local/leads/{id}/adopt", s.localLeadAdopt)

	s.mux.HandleFunc("GET /api/local/discovery", s.localDiscoveryStatus)
	s.mux.HandleFunc("POST /api/local/discovery", s.localDiscoverySet)
	s.mux.HandleFunc("POST /api/local/discovery/network", s.localNetwork)
	s.mux.HandleFunc("POST /api/local/discovery/scan", s.localScan)

	s.mux.HandleFunc("GET /api/local/audit", s.localAudit)
	s.mux.HandleFunc("GET /api/local/approvals", s.localApprovals)
	s.mux.HandleFunc("POST /api/local/approvals", s.localApprovalCreate)
	s.mux.HandleFunc("POST /api/local/approvals/{id}/approve", s.stepUp(s.localApprove))
	s.mux.HandleFunc("POST /api/local/approvals/{id}/deny", s.localDeny)
}

// localStatus maps a takeover error to an HTTP status and a stable code.
func localStatus(err error) (int, string) {
	switch {
	case errors.Is(err, onboarding.ErrDeviceNotFound), errors.Is(err, onboarding.ErrProposalNotFound), errors.Is(err, onboarding.ErrLeadNotFound):
		return http.StatusNotFound, "not_found"
	case errors.Is(err, onboarding.ErrInvalidInput):
		return http.StatusBadRequest, "invalid_input"
	case errors.Is(err, keyring.ErrKeyringUnavailable):
		return http.StatusServiceUnavailable, "keyring_unavailable"
	case errors.Is(err, keyring.ErrKeyringLocked):
		return http.StatusServiceUnavailable, "keyring_locked"
	case errors.Is(err, onboarding.ErrCredentialDeleteFailed):
		return http.StatusConflict, "credential_delete_failed"
	case errors.Is(err, domain.ErrApprovalNotPending),
		errors.Is(err, domain.ErrApprovalExpired),
		errors.Is(err, domain.ErrApprovalCanceled),
		errors.Is(err, domain.ErrApprovalConsumed):
		return http.StatusConflict, "approval_conflict"
	case errors.Is(err, control.ErrClientNotFound),
		errors.Is(err, control.ErrDeviceNotFound),
		errors.Is(err, control.ErrGrantNotFound),
		errors.Is(err, control.ErrApprovalNotFound):
		return http.StatusNotFound, "not_found"
	case errors.Is(err, control.ErrInvalidInput):
		return http.StatusBadRequest, "invalid_input"
	case errors.Is(err, control.ErrEmergencyStopState),
		errors.Is(err, control.ErrEmergencyStopEngaged),
		errors.Is(err, control.ErrNotAnAgentApproval),
		errors.Is(err, control.ErrNoCredential),
		errors.Is(err, control.ErrClientRevoked),
		errors.Is(err, control.ErrClientPaused),
		errors.Is(err, control.ErrPolicyChanged):
		return http.StatusConflict, "conflict"
	case errors.Is(err, control.ErrFileUnsupported):
		return http.StatusBadRequest, "file_unsupported"
	case errors.Is(err, control.ErrFileNotAllowed):
		return http.StatusNotFound, "file_not_allowed"
	case errors.Is(err, control.ErrFileTooLarge):
		return http.StatusRequestEntityTooLarge, "file_too_large"
	case errors.Is(err, control.ErrFileInvalidText):
		return http.StatusUnprocessableEntity, "file_invalid_content"
	case errors.Is(err, control.ErrFileSymlink):
		return http.StatusConflict, "denied_symlink"
	case errors.Is(err, control.ErrFileNotFound):
		return http.StatusNotFound, "file_not_found"
	case errors.Is(err, control.ErrFileDevicePaused):
		return http.StatusConflict, "device_paused"
	case errors.Is(err, control.ErrAuditUnavailable):
		return http.StatusServiceUnavailable, "audit_unavailable"
	case errors.Is(err, control.ErrEmergencyStopped):
		return http.StatusConflict, "emergency_stop"
	case errors.Is(err, discovery.ErrDisabled):
		return http.StatusConflict, "discovery_disabled"
	case errors.Is(err, discovery.ErrNoProvider):
		return http.StatusConflict, "discovery_unavailable"
	case errors.Is(err, onboarding.ErrEmergencyStopEngaged):
		return http.StatusConflict, "emergency_stop"
	case errors.Is(err, onboarding.ErrDevicePaused):
		return http.StatusConflict, "device_paused"
	case errors.Is(err, onboarding.ErrNotRemovable):
		return http.StatusConflict, "not_removable"
	case errors.Is(err, onboarding.ErrInvalidState),
		errors.Is(err, onboarding.ErrProposalNotPending),
		errors.Is(err, onboarding.ErrNotBound),
		errors.Is(err, onboarding.ErrNotObserved),
		errors.Is(err, onboarding.ErrObservationMismatch),
		errors.Is(err, onboarding.ErrHostKeyMismatch),
		errors.Is(err, onboarding.ErrNoCredential),
		errors.Is(err, onboarding.ErrCleanupNotPending),
		errors.Is(err, keyring.ErrSecretNotFound):
		return http.StatusConflict, "conflict"
	default:
		var argErr *domain.ArgError
		if errors.As(err, &argErr) {
			return http.StatusBadRequest, "invalid_args"
		}
		return http.StatusInternalServerError, "error"
	}
}

func (s *Server) writeLocalError(w http.ResponseWriter, err error, extra map[string]any) {
	status, code := localStatus(err)
	payload := map[string]any{"error": err.Error(), "code": code}
	for key, value := range extra {
		payload[key] = value
	}
	writeJSON(w, status, payload)
}

// writeFailureLocalError adds the structured onboarding failure and keeps a
// classified, actionable failure at a conflict status instead of a generic
// internal error.
func (s *Server) writeFailureLocalError(w http.ResponseWriter, err error, failure *domain.OperationFailure, extra map[string]any) {
	status, code := localStatus(err)
	if failure != nil && status == http.StatusInternalServerError {
		status = http.StatusConflict
		code = failure.Code
	}
	payload := map[string]any{"error": err.Error(), "code": code}
	if failure != nil {
		payload["failure"] = failure
		switch failure.Code {
		case "ssh_password_rejected", "ssh_password_unavailable", "ssh_key_rejected":
			payload["code"] = failure.Code
			payload["error"] = failure.Message
		}
	}
	for key, value := range extra {
		payload[key] = value
	}
	writeJSON(w, status, payload)
}

func (s *Server) localHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "mode": ModeLocal})
}

func (s *Server) localSession(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":          ModeLocal,
		"csrfToken":     s.token,
		"policyVersion": onboarding.PolicyVersion,
		"loopbackOnly":  true,
	})
}

func (s *Server) localStatusPayload(w http.ResponseWriter, _ *http.Request) {
	devices, err := s.cfg.Onboarding.Devices()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	pendingCleanup := 0
	for _, device := range devices {
		if device.RemoteCleanupPending {
			pendingCleanup++
		}
	}
	emergencyStop := false
	auditWritable := true
	policyVersion := onboarding.PolicyVersion
	if s.cfg.Control != nil {
		emergencyStop = s.cfg.Control.EmergencyStopActive()
		auditWritable = s.cfg.Control.AuditWritable()
		policyVersion = s.cfg.Control.PolicyVersion()
	}
	pendingProposals := 0
	if pending, err := s.cfg.Onboarding.PendingProposals(); err == nil {
		pendingProposals = len(pending)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":              ModeLocal,
		"demoOnly":          false,
		"buildVersion":      buildinfo.Version,
		"emergencyStop":     emergencyStop,
		"auditWritable":     auditWritable,
		"policyVersion":     policyVersion,
		"keyring":           s.cfg.Onboarding.KeyringStatus(),
		"webBuilt":          s.cfg.WebBuilt,
		"deviceCount":       len(devices),
		"pendingCleanups":   pendingCleanup,
		"pendingProposals":  pendingProposals,
		"discoveryEnabled":  s.cfg.Onboarding.DiscoveryEnabled(),
		"networkProbing":    s.cfg.Onboarding.DiscoveryEnabled(),
		"sshKeysRead":       false,
		"externalModelCall": false,
	})
}

func (s *Server) localKeyring(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.cfg.Onboarding.KeyringStatus())
}

func (s *Server) localDevices(w http.ResponseWriter, _ *http.Request) {
	devices, err := s.cfg.Onboarding.Devices()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	payload := map[string]any{"devices": devices}
	if s.cfg.Control != nil && len(devices) != 0 {
		cards, err := s.cfg.Control.InspectionCards(devices)
		if err != nil {
			s.writeLocalError(w, err, nil)
			return
		}
		for i, d := range devices {
			if card, ok := cards[d.ID]; ok {
				devices[i].Reachability = card.Reachability
			}
		}
		payload["inspections"] = cards
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) localDeviceDetail(w http.ResponseWriter, r *http.Request) {
	detail, err := s.cfg.Onboarding.DeviceDetail(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	if s.cfg.Control != nil {
		view, err := s.cfg.Control.Inspection(detail.Device.ID)
		if err != nil && !errors.Is(err, control.ErrDeviceNotFound) {
			s.writeLocalError(w, err, nil)
			return
		}
		if view != nil {
			detail.Device.Reachability = view.Reachability
		}
		writeJSON(w, http.StatusOK, struct {
			onboarding.DeviceDetail
			Inspection *control.InspectionView `json:"inspection,omitempty"`
		}{detail, view})
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

type deviceMetadataRequest struct {
	Alias string `json:"alias"`
	Group string `json:"group"`
}

func (s *Server) localDeviceMetadata(w http.ResponseWriter, r *http.Request) {
	var body deviceMetadataRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	device, err := s.cfg.Onboarding.UpdateMetadata(r.PathValue("id"), body.Alias, body.Group)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": device})
}

type pauseRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) localPauseDevice(w http.ResponseWriter, r *http.Request) {
	var body pauseRequest
	if err := decodeOptionalBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	id := r.PathValue("id")
	device, err := s.cfg.Onboarding.PauseAccess(id, body.Reason)
	if err != nil {
		s.writeLocalError(w, err, map[string]any{"device": device})
		return
	}
	if s.cfg.Control != nil {
		if _, policyErr := s.cfg.Control.NoteDeviceChange(id); policyErr != nil {
			s.writeLocalError(w, policyErr, map[string]any{"device": device})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": device})
}

func (s *Server) localResumeDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	device, err := s.cfg.Onboarding.ResumeAccess(id)
	if err != nil {
		s.writeLocalError(w, err, map[string]any{"device": device})
		return
	}
	if s.cfg.Control != nil {
		if _, policyErr := s.cfg.Control.NoteDeviceChange(id); policyErr != nil {
			s.writeLocalError(w, policyErr, map[string]any{"device": device})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": device})
}

func (s *Server) localRemoveDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	device, err := s.cfg.Onboarding.RemoveDevice(id)
	if err != nil {
		s.writeLocalError(w, err, map[string]any{"device": device})
		return
	}
	if s.cfg.Control != nil {
		if _, policyErr := s.cfg.Control.NoteDeviceChange(id); policyErr != nil {
			s.writeLocalError(w, policyErr, map[string]any{"device": device})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": device, "removed": true})
}

func (s *Server) localImportSSH(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Rows []onboarding.Registration `json:"rows"`
	}
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "expected SSH registrations")
		return
	}
	if err := s.cfg.Onboarding.ImportSSH(body.Rows); err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int{"count": len(body.Rows)})
}

type addDeviceRequest struct {
	SSHProfile string `json:"sshProfile"`
	Alias      string `json:"alias"`
	Group      string `json:"group"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	Username   string `json:"username"`
	// OSFamily and Protocol are optional. An empty value means linux over
	// ssh; an unknown or unsupported combination is refused with 400.
	OSFamily string `json:"osFamily"`
	Protocol string `json:"protocol"`
}

func (s *Server) localAddDevice(w http.ResponseWriter, r *http.Request) {
	var body addDeviceRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	device, err := s.cfg.Onboarding.AddDevice(onboarding.AddRequest{
		Alias: body.Alias, Group: body.Group, Address: body.Address, Port: body.Port, Username: body.Username,
		OSFamily: body.OSFamily, Protocol: body.Protocol, SSHProfile: body.SSHProfile,
	})
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"device": device})
}

type addressRequest struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

func (s *Server) localUpdateAddress(w http.ResponseWriter, r *http.Request) {
	var body addressRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	id := r.PathValue("id")
	device, err := s.cfg.Onboarding.UpdateAddress(id, body.Address, body.Port)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	if s.cfg.Control != nil {
		if _, policyErr := s.cfg.Control.NoteDeviceChange(id); policyErr != nil {
			s.writeLocalError(w, policyErr, map[string]any{"device": device})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": device})
}

type reasonRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) localUnsupported(w http.ResponseWriter, r *http.Request) {
	var body reasonRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	device, err := s.cfg.Onboarding.MarkUnsupported(r.PathValue("id"), body.Reason)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": device})
}

func (s *Server) localProbe(w http.ResponseWriter, r *http.Request) {
	result, err := s.cfg.Onboarding.Probe(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeFailureLocalError(w, err, result.Failure, map[string]any{"probe": result})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"probe": result})
}

type confirmRequest struct {
	Algorithm   string `json:"algorithm"`
	Fingerprint string `json:"fingerprint"`
}

func (s *Server) localConfirm(w http.ResponseWriter, r *http.Request) {
	var body confirmRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	wizard, err := s.cfg.Onboarding.ConfirmHostKey(r.Context(), r.PathValue("id"), body.Algorithm, body.Fingerprint)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"wizard": wizard})
}

func (s *Server) localWizard(w http.ResponseWriter, r *http.Request) {
	wizard, err := s.cfg.Onboarding.Wizard(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"wizard": wizard})
}

func (s *Server) localVerify(w http.ResponseWriter, r *http.Request) {
	result, err := s.cfg.Onboarding.Verify(r.Context(), r.PathValue("id"))
	s.writeConnectResult(w, result, err)
}

func (s *Server) localReconnect(w http.ResponseWriter, r *http.Request) {
	result, err := s.cfg.Onboarding.Reconnect(r.Context(), r.PathValue("id"))
	s.writeConnectResult(w, result, err)
}

func (s *Server) writeConnectResult(w http.ResponseWriter, result onboarding.VerifyResult, err error) {
	if err != nil {
		extra := map[string]any{"result": result}
		if result.HostKeyMismatch != nil {
			extra["hostKeyMismatch"] = result.HostKeyMismatch
		}
		s.writeFailureLocalError(w, err, result.Failure, extra)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

func (s *Server) localRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	result, err := s.cfg.Onboarding.Revoke(r.Context(), id)
	if err != nil {
		s.writeLocalError(w, err, map[string]any{"result": result})
		return
	}
	// A revoked device must never keep an approval that was granted for it,
	// and the local policy version moves so an old approval stays void.
	if s.cfg.Control != nil {
		if _, policyErr := s.cfg.Control.NoteDeviceChange(id); policyErr != nil {
			s.writeLocalError(w, policyErr, map[string]any{"result": result})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

func (s *Server) localCleanupRetry(w http.ResponseWriter, r *http.Request) {
	result, err := s.cfg.Onboarding.ReviewCleanup(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, map[string]any{"result": result})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

type cleanupConfirmRequest struct {
	Note string `json:"note"`
}

func (s *Server) localCleanupConfirm(w http.ResponseWriter, r *http.Request) {
	var body cleanupConfirmRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	result, err := s.cfg.Onboarding.ConfirmManualCleanup(r.Context(), r.PathValue("id"), body.Note)
	if err != nil {
		s.writeLocalError(w, err, map[string]any{"result": result})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

func (s *Server) localForgetRootPassword(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Onboarding.ForgetRootPassword(r.Context(), r.PathValue("id")); err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"forgotten": true})
}

// Profile lookup is explicit, operator-only and protected by the same CSRF
// checks as the installer. Never enumerate unrelated host entries.
func (s *Server) localSSHProfiles(w http.ResponseWriter, r *http.Request) {
	if err := decodeBody(w, r, &struct{}{}); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "expected an empty object")
		return
	}
	names, err := s.cfg.Onboarding.SSHProfiles(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": names})
}

func (s *Server) localPlatform(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Expected domain.OSFamily `json:"expectedOSFamily"`
		OSFamily domain.OSFamily `json:"osFamily"`
		Pin      string          `json:"expectedFingerprint"`
	}
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "expected an SSH platform correction")
		return
	}
	s.wireControlCoordination()
	id := r.PathValue("id")
	device, err := s.cfg.Onboarding.CorrectPlatform(r.Context(), id, body.Expected, body.OSFamily, body.Pin)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	if body.Expected != device.OSFamily && s.cfg.Control != nil {
		if _, err = s.cfg.Control.NoteDeviceChange(id); err != nil {
			s.writeLocalError(w, err, nil)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": device})
}

func (s *Server) localMaintainSSH(w http.ResponseWriter, r *http.Request) {
	var body struct {
		onboarding.Maintenance
		Password string `json:"password"`
	}
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, 400, "invalid_body", "confirm the SSH account and settings")
		return
	}
	s.wireControlCoordination()
	id := r.PathValue("id")
	password := []byte(body.Password)
	body.Password = ""
	if err := s.cfg.Onboarding.MaintainSSH(r.Context(), id, body.Maintenance, password); err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	if s.cfg.Control != nil && len(password) == 0 {
		if _, err := s.cfg.Control.NoteDeviceChange(id); err != nil {
			s.writeLocalError(w, err, nil)
			return
		}
	}
	writeJSON(w, 200, map[string]bool{"verified": true})
}
func (s *Server) localRotateKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Confirm     bool   `json:"confirm"`
		Fingerprint string `json:"fingerprint"`
		Public      string `json:"publicKey"`
	}
	if err := decodeBody(w, r, &body); err != nil || !body.Confirm || body.Fingerprint == "" || body.Public == "" {
		writeError(w, http.StatusBadRequest, "invalid_body", "confirm the current SSH key and host")
		return
	}
	s.wireControlCoordination()
	id := r.PathValue("id")
	err := s.cfg.Onboarding.RotateKey(r.Context(), id, body.Fingerprint, body.Public)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	if s.cfg.Control != nil {
		if _, err = s.cfg.Control.NoteDeviceChange(id); err != nil {
			s.writeLocalError(w, err, nil)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"verified": true})
}

type installKeyRequest struct {
	Identity            string `json:"identity"`
	Passphrase          string `json:"passphrase"`
	LocalProfile        string `json:"localProfile"`
	PasswordMode        string `json:"passwordMode"`
	ExpectedFingerprint string `json:"expectedFingerprint"`
	Password            string `json:"password"`
}

// localInstallKey is the local-console-only optional SSH key
// installer. It is never exposed on the agent channel.
func (s *Server) localInstallKey(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Control != nil && s.cfg.Control.EmergencyStopActive() {
		writeError(w, http.StatusConflict, "emergency_stop", "emergency stop is engaged: no key installation may run")
		return
	}
	var body installKeyRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	if s.cfg.Control != nil && s.cfg.Control.EmergencyStopActive() {
		writeError(w, http.StatusConflict, "emergency_stop", "emergency stop is engaged: no key installation may run")
		return
	}
	s.wireControlCoordination()
	var result onboarding.VerifyResult
	var err error
	if body.Identity != "" || body.Passphrase != "" {
		if body.LocalProfile != "" || body.Password != "" || body.PasswordMode != "" {
			writeError(w, http.StatusBadRequest, "invalid_body", "choose one credential source")
			return
		}
		key, pass := []byte(body.Identity), []byte(body.Passphrase)
		body.Identity, body.Passphrase = "", ""
		result, err = s.cfg.Onboarding.InstallWithIdentity(r.Context(), r.PathValue("id"), body.ExpectedFingerprint, key, pass)
	} else if body.LocalProfile != "" {
		if body.Password != "" || body.PasswordMode != "" {
			writeError(w, http.StatusBadRequest, "invalid_body", "choose one credential source")
			return
		}
		result, err = s.cfg.Onboarding.InstallWithProfile(r.Context(), r.PathValue("id"), body.LocalProfile, body.ExpectedFingerprint)
	} else {
		password := []byte(body.Password)
		body.Password = ""
		result, err = s.cfg.Onboarding.InstallLocalKey(r.Context(), r.PathValue("id"), password, body.PasswordMode, body.ExpectedFingerprint)
		zeroPassword(password)
	}
	if err != nil {
		extra := map[string]any{"result": result}
		if result.HostKeyMismatch != nil {
			extra["hostKeyMismatch"] = result.HostKeyMismatch
		}
		s.writeFailureLocalError(w, err, result.Failure, extra)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

func zeroPassword(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func (s *Server) localProposals(w http.ResponseWriter, _ *http.Request) {
	proposals, err := s.cfg.Onboarding.Proposals()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposals": proposals})
}

type proposalDecisionRequest struct {
	Alias             string `json:"alias"`
	Username          string `json:"username"`
	SuggestedAlias    string `json:"suggestedAlias"`
	SuggestedUsername string `json:"suggestedUsername"`
	Reason            string `json:"reason"`
	Note              string `json:"note"`
}

func (s *Server) localProposalApprove(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Control != nil && s.cfg.Control.EmergencyStopActive() {
		writeError(w, http.StatusConflict, "emergency_stop", "emergency stop is engaged: no onboarding proposal may be approved")
		return
	}
	var body proposalDecisionRequest
	if err := decodeOptionalBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	if s.cfg.Control != nil && s.cfg.Control.EmergencyStopActive() {
		writeError(w, http.StatusConflict, "emergency_stop", "emergency stop is engaged: no onboarding proposal may be approved")
		return
	}
	s.wireControlCoordination()
	alias := body.Alias
	if strings.TrimSpace(alias) == "" {
		alias = body.SuggestedAlias
	}
	username := body.Username
	if strings.TrimSpace(username) == "" {
		username = body.SuggestedUsername
	}
	proposal, device, err := s.cfg.Onboarding.ApproveProposal(r.PathValue("id"), alias, username)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposal": proposal, "device": device})
}

func (s *Server) localProposalReject(w http.ResponseWriter, r *http.Request) {
	var body proposalDecisionRequest
	if err := decodeOptionalBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	proposal, err := s.cfg.Onboarding.RejectProposal(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposal": proposal})
}

func (s *Server) localLeads(w http.ResponseWriter, _ *http.Request) {
	leads, scope, changes, err := s.cfg.Onboarding.DiscoverySnapshot()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"leads": leads, "scope": scope, "changes": changes})
}

func (s *Server) localScan(w http.ResponseWriter, r *http.Request) {
	leads, err := s.cfg.Onboarding.Scan(r.Context())
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"leads": leads})
}

type leadCorrectionRequest struct {
	Alias    *string `json:"alias"`
	Group    *string `json:"group"`
	Kind     *string `json:"kind"`
	OSFamily *string `json:"osFamily"`
}

func (s *Server) localLeadCorrect(w http.ResponseWriter, r *http.Request) {
	var body leadCorrectionRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	lead, err := s.cfg.Onboarding.CorrectLead(r.PathValue("id"), onboarding.LeadCorrection{
		Alias: body.Alias, Group: body.Group, Kind: body.Kind, OS: body.OSFamily,
	})
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lead": lead})
}

func (s *Server) localMergeLeads(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Other   string `json:"other"`
		Confirm bool   `json:"confirm"`
	}
	if err := decodeBody(w, r, &body); err != nil || !body.Confirm || body.Other == "" {
		writeError(w, 400, "invalid_body", "confirm candidate merge")
		return
	}
	if err := s.cfg.Onboarding.MergeLeads(r.PathValue("id"), body.Other); err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]bool{"merged": true})
}
func (s *Server) localLeadRestore(w http.ResponseWriter, r *http.Request) {
	lead, err := s.cfg.Onboarding.RestoreLead(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lead": lead})
}

func (s *Server) localLeadIgnore(w http.ResponseWriter, r *http.Request) {
	lead, err := s.cfg.Onboarding.IgnoreLead(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lead": lead})
}

func (s *Server) localLeadUnsupported(w http.ResponseWriter, r *http.Request) {
	var body reasonRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	lead, err := s.cfg.Onboarding.MarkLeadUnsupported(r.PathValue("id"), body.Reason)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lead": lead})
}

type adoptRequest struct {
	SSHProfile string `json:"sshProfile"`
	Port       int    `json:"port"`
	Username   string `json:"username"`
	Alias      string `json:"alias"`
}

func (s *Server) localLeadAdopt(w http.ResponseWriter, r *http.Request) {
	var body adoptRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	device, err := s.cfg.Onboarding.AdoptLeadWithSSH(r.PathValue("id"), body.Username, body.Alias, body.SSHProfile, body.Port)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"device": device})
}

func (s *Server) localDiscoveryStatus(w http.ResponseWriter, _ *http.Request) {
	scanning, failed := s.cfg.Onboarding.DiscoveryActivity()
	writeJSON(w, http.StatusOK, map[string]bool{
		"enabled":  s.cfg.Onboarding.DiscoveryEnabled(),
		"scanning": scanning,
		"failed":   failed,
	})
}

type discoveryRequest struct {
	Enabled bool `json:"enabled"`
}

func (s *Server) localDiscoverySet(w http.ResponseWriter, r *http.Request) {
	var body discoveryRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	if err := s.cfg.Onboarding.SetDiscovery(body.Enabled); err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": s.cfg.Onboarding.DiscoveryEnabled()})
}

func (s *Server) localAllFiles(w http.ResponseWriter, _ *http.Request) {
	if s.cfg.Control == nil {
		writeError(w, http.StatusServiceUnavailable, "control_unavailable", "the local agent gate is not configured")
		return
	}
	files, err := s.cfg.Control.AllRegisteredFiles()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": files})
}

func (s *Server) localDeviceFiles(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Control == nil {
		writeError(w, http.StatusServiceUnavailable, "control_unavailable", "the local agent gate is not configured")
		return
	}
	files, err := s.cfg.Control.RegisteredFiles(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": files})
}

type registerFileRequest struct {
	AllowChange bool   `json:"allowChange"`
	Label       string `json:"label"`
	Path        string `json:"path"`
}

func (s *Server) localRegisterFile(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Control == nil {
		writeError(w, http.StatusServiceUnavailable, "control_unavailable", "the local agent gate is not configured")
		return
	}
	var body registerFileRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	file, result, err := s.cfg.Control.RegisterFile(r.PathValue("id"), body.Path, body.Label, body.AllowChange)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"file": file, "result": result})
}

func (s *Server) localDeleteFile(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Control == nil {
		writeError(w, http.StatusServiceUnavailable, "control_unavailable", "the local agent gate is not configured")
		return
	}
	result, err := s.cfg.Control.DeleteRegisteredFile(r.PathValue("id"), r.PathValue("ref"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": true, "result": result})
}

func (s *Server) localReadFile(w http.ResponseWriter, r *http.Request) {
	s.serveRegisteredFile(w, r, false)
}

func (s *Server) localDownloadFile(w http.ResponseWriter, r *http.Request) {
	s.serveRegisteredFile(w, r, true)
}

func (s *Server) serveRegisteredFile(w http.ResponseWriter, r *http.Request, download bool) {
	if s.cfg.Control == nil {
		writeError(w, http.StatusServiceUnavailable, "control_unavailable", "the local agent gate is not configured")
		return
	}
	file, snapshot, err := s.cfg.Control.ReadRegisteredFileAsOperator(
		r.Context(), r.PathValue("id"), r.PathValue("ref"), download)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	if download {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"hometower-registered-file.txt\"")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(snapshot.Content)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"fileRef":   file.Ref,
		"label":     file.Label,
		"sha256":    snapshot.SHA256,
		"sizeBytes": snapshot.Size,
		"encoding":  "utf-8",
		"content":   string(snapshot.Content),
		"delivery":  "inline",
	})
}

func (s *Server) localAudit(w http.ResponseWriter, _ *http.Request) {
	events, err := s.cfg.Onboarding.AuditEvents(200)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) localApprovals(w http.ResponseWriter, _ *http.Request) {
	approvals, err := s.cfg.Onboarding.Approvals()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	if s.cfg.Control != nil {
		s.cfg.Control.DescribeCommands(approvals)
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": approvals})
}

type localApprovalRequest struct {
	Client   string         `json:"client"`
	DeviceID string         `json:"deviceId"`
	Action   string         `json:"action"`
	Args     map[string]any `json:"args"`
}

func (s *Server) localApprovalCreate(w http.ResponseWriter, r *http.Request) {
	var body localApprovalRequest
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "the request body is not valid JSON")
		return
	}
	args := body.Args
	if args == nil {
		args = map[string]any{}
	}
	args["device_id"] = body.DeviceID
	approval, err := s.cfg.Onboarding.CreateApproval(
		domain.ClientID(body.Client), body.DeviceID, domain.Action(body.Action), args)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"approval": approval})
}

func (s *Server) localApprove(w http.ResponseWriter, r *http.Request) {
	s.decideLocal(w, r, true)
}

func (s *Server) localDeny(w http.ResponseWriter, r *http.Request) {
	s.decideLocal(w, r, false)
}

// decideLocal routes a decision to the M2 gate when the approval belongs to an
// agent client, and to the takeover manager otherwise.
func (s *Server) decideLocal(w http.ResponseWriter, r *http.Request, approve bool) {
	requestID := r.PathValue("id")
	if s.cfg.Control != nil && s.cfg.Control.IsAgentApproval(requestID) {
		var (
			approval domain.Approval
			err      error
		)
		if approve {
			approval, err = s.cfg.Control.Approve(requestID)
		} else {
			approval, err = s.cfg.Control.Deny(requestID)
		}
		s.writeApproval(w, approval, err)
		return
	}
	var (
		approval domain.Approval
		err      error
	)
	if approve {
		approval, err = s.cfg.Onboarding.Approve(requestID)
	} else {
		approval, err = s.cfg.Onboarding.Deny(requestID)
	}
	s.writeApproval(w, approval, err)
}

func (s *Server) writeApproval(w http.ResponseWriter, approval domain.Approval, err error) {
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approval": approval})
}

func (s *Server) localChanges(w http.ResponseWriter, r *http.Request) {
	gate := s.cfg.Control
	if gate == nil {
		writeError(w, 503, "control_unavailable", "Local mode required.")
		return
	}
	if r.Method == "GET" {
		rows, err := gate.Changes()
		if err != nil {
			writeError(w, 503, "unavailable", "Change history unavailable.")
			return
		}
		writeJSON(w, 200, map[string]any{"changes": rows})
		return
	}
	var c domain.ChangeRequest
	var err error
	if id := r.PathValue("id"); id != "" {
		var body struct{}
		if decodeBody(w, r, &body) != nil {
			writeError(w, 400, "invalid_body", "Empty object required.")
			return
		}
		if (r.PathValue("decision") != "deny") && !s.requireOwner(w, r) {
			return
		}
		c, err = gate.DecideChange(r.Context(), id, r.PathValue("decision"))
	} else {
		var body struct {
			DeviceID string  `json:"deviceId"`
			FileRef  string  `json:"fileRef"`
			Content  *string `json:"content"`
			Base     string  `json:"baseSha256"`
		}
		if decodeBody(w, r, &body) != nil || body.Content == nil {
			writeError(w, 400, "invalid_body", "Invalid change.")
			return
		}
		c, err = gate.Preview(r.Context(), body.DeviceID, body.FileRef, *body.Content, body.Base, "")
	}
	if err != nil {
		if errors.Is(err, control.ErrChangeUncertain) {
			writeJSON(w, 200, c)
			return
		}
		writeError(w, 409, "change_unavailable", "Review permissions, latest file version and change history before proceeding.")
		return
	}
	writeJSON(w, 200, c)
}

func (s *Server) localNetwork(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Network         *string `json:"network"`
		Subnet          string  `json:"subnet"`
		IntervalSeconds *int    `json:"intervalSeconds"`
	}
	if err := decodeBody(w, r, &body); err != nil || body.Network == nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "a network selection is required")
		return
	}
	if err := s.cfg.Onboarding.SetDiscoveryScope(*body.Network, body.Subnet, body.IntervalSeconds); err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": false})
}

func (s *Server) localMoveGroup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Targets []onboarding.GroupTarget `json:"targets"`
		Group   *string                  `json:"group"`
	}
	if err := decodeBody(w, r, &body); err != nil || body.Group == nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "select devices and a destination group")
		return
	}
	changed, err := s.cfg.Onboarding.MoveGroup(body.Targets, *body.Group)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"changed": changed})
}
