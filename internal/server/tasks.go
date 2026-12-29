package server

import (
	"github.com/lba0zi/hometower/internal/control"
	"net/http"
)

func (s *Server) localTasks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("Authorization") != "" || r.Header.Get(ClientTokenHeader) != "" {
		writeError(w, 403, "local_only", "local owner only")
		return
	}
	if r.Method == http.MethodGet {
		items, err := s.cfg.Control.Tasks()
		if err != nil {
			s.writeLocalError(w, err, nil)
			return
		}
		plans, planErr := s.cfg.Control.TaskPlans()
		writeJSON(w, 200, map[string]any{"tasks": items, "plans": plans, "planError": planErr != nil})
		return
	}
	var q control.TaskRequest
	if decodeBody(w, r, &q) != nil {
		writeError(w, 400, "invalid_body", "invalid task")
		return
	}
	if (q.Action == "schedule" || q.Action == "resume" || q.Action == "download") && !s.requireOwner(w, r) {
		return
	}
	if q.Action == "download" {
		data, err := s.cfg.Control.ReadTaskSnapshot(r.Context(), q.ID, q.Revision)
		if err != nil {
			s.writeLocalError(w, err, nil)
			return
		}
		defer clear(data)
		writeJSON(w, 200, map[string]string{"content": string(data)})
		return
	}
	id, err := s.cfg.Control.UpdateTasks(q)
	if err != nil {
		s.writeLocalError(w, err, nil)
		return
	}
	writeJSON(w, 200, map[string]string{"id": id})
}
