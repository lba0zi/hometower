package server

import (
	"net/http"

	"github.com/lba0zi/hometower/internal/control"
)

func (s *Server) localDirectories(w http.ResponseWriter, r *http.Request) {
	var q control.DirectoryRequest
	if r.Header.Get("Authorization") != "" || decodeBody(w, r, &q) != nil {
		writeError(w, 400, "invalid_body", "invalid directory request")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if (q.Action == "add") && !s.requireOwner(w, r) {
		return
	}
	roots, err := s.cfg.Control.Directories(r.Context(), r.PathValue("id"), q)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"directories": roots})
}
