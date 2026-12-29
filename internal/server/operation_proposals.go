package server

import (
	"github.com/lba0zi/hometower/internal/control"
	"net/http"
)

func (s *Server) localOperations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("Authorization") != "" || r.Header.Get(ClientTokenHeader) != "" {
		writeError(w, 403, "local_only", "local owner only")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"items": s.cfg.Control.Operations()})
		return
	}
	var q control.OperationDecision
	if decodeBody(w, r, &q) != nil {
		writeError(w, 400, "invalid_body", "invalid request")
		return
	}
	if (q.Action == "confirm") && !s.requireOwner(w, r) {
		return
	}
	item, token, err := s.cfg.Control.ReviewOperation(r.Context(), q)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"item": item, "confirm": token})
}
