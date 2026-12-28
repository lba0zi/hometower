package server

import (
	"net/http"

	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/domain"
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
	var q control.ServiceRequest
	if decodeBody(w, r, &q) != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid service request")
		return
	}
	out, err := s.cfg.Control.ManageService(r.Context(), r.PathValue("id"), q)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
