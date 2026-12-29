package server

import (
	"errors"
	"net/http"

	"github.com/lba0zi/hometower/internal/onboarding"
)

func (s *Server) localAndroidPair(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(ClientTokenHeader) != "" || r.Header.Get("Authorization") != "" {
		writeError(w, http.StatusForbidden, "local_only", "Android pairing requires the local owner console.")
		return
	}
	var body struct {
		Code                string `json:"code"`
		PairingPort         int    `json:"pairingPort"`
		ExpectedFingerprint string `json:"expectedFingerprint"`
		Confirm             bool   `json:"confirm"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if r.URL.RawQuery != "" || decodeBody(w, r, &body) != nil || !body.Confirm {
		writeError(w, http.StatusBadRequest, "invalid_body", "Confirm the Android pairing request.")
		return
	}
	s.wireControlCoordination()
	code := []byte(body.Code)
	body.Code = ""
	err := s.cfg.Onboarding.PairAndroid(r.Context(), r.PathValue("id"), body.ExpectedFingerprint, body.PairingPort, code)
	if err != nil {
		status, reason := localStatus(err)
		switch {
		case errors.Is(err, onboarding.ErrAndroidPair):
			status, reason = http.StatusConflict, "android_pair_failed"
		case errors.Is(err, onboarding.ErrObservationMismatch):
			reason = "host_key_mismatch"
		}
		writeError(w, status, reason, "Android pairing was not confirmed. Check paired devices on Android before retrying.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"paired": true})
}
