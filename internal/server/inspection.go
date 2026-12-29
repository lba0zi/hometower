package server

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/transfer"
)

func (s *Server) localSetInspection(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Version  string                    `json:"version"`
		Settings domain.InspectionSettings `json:"settings"`
	}
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid inspection settings")
		return
	}
	if err := s.cfg.Control.SetInspection(r.PathValue("id"), body.Version, body.Settings); err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) localRefreshInspection(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Version string `json:"version"`
	}
	if err := decodeBody(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid inspection revision")
		return
	}
	if err := s.cfg.Control.RefreshInspection(r.Context(), r.PathValue("id"), body.Version); err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	view, err := s.cfg.Control.Inspection(r.PathValue("id"))
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) localServices(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q struct {
		control.ServiceRequest
		Desktop *control.PlatformRequest `json:"desktop"`
	}
	if decodeBody(w, r, &q) != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid service request")
		return
	}
	if (q.Confirm != "" || q.Desktop != nil) && !s.requireOwner(w, r) {
		return
	}
	out, err := s.cfg.Control.OwnerService(r.Context(), r.PathValue("id"), q.ServiceRequest, q.Desktop)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) localSFTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q struct {
		transfer.Request
		Desktop *control.PlatformRequest `json:"desktop"`
	}
	// Base64 expansion plus path and envelope. Other routes keep their 64 KiB limit.
	r.Body = http.MaxBytesReader(w, r.Body, 4*((transfer.MaxFile+2)/3)+maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || !q.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid SFTP request")
		return
	}
	if (q.Confirm != "" || q.Desktop != nil) && !s.requireOwner(w, r) {
		return
	}
	result, err := s.cfg.Control.OwnerFiles(r.Context(), r.PathValue("id"), q.Request, q.Desktop)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
