package server

import (
	"github.com/lba0zi/hometower/internal/control"
	"net/http"
)

func (s *Server) localPlatformRead(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q control.PlatformRequest
	if decodeBody(w, r, &q) != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid read request")
		return
	}
	out, err := s.cfg.Control.PlatformRead(r.Context(), r.PathValue("id"), q)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
