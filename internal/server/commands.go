package server

import (
	"github.com/lba0zi/hometower/internal/control"
	"net/http"
)

func (s *Server) localCommands(w http.ResponseWriter, r *http.Request) {
	var q control.CommandRequest
	if decodeBody(w, r, &q) != nil || r.Header.Get("Authorization") != "" {
		writeError(w, 400, "invalid_body", "invalid command request")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	out, err := s.cfg.Control.Commands(r.Context(), r.PathValue("id"), q)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, 200, out)
}
func (s *Server) localAlerts(w http.ResponseWriter, r *http.Request) {
	var q control.AlertRequest
	if decodeBody(w, r, &q) != nil || r.Header.Get("Authorization") != "" {
		writeError(w, 400, "invalid_body", "invalid alert request")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	out, err := s.cfg.Control.ChangeAlerts(r.PathValue("id"), q)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, 200, out)
}
