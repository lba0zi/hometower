package server

import "net/http"

func (s *Server) localAlertHistory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("Authorization") != "" {
		writeError(w, 403, "local_only", "local owner only")
		return
	}
	entries, err := s.cfg.Control.AlertHistory()
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}
