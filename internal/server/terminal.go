package server

import (
	"encoding/json"
	"github.com/lba0zi/hometower/internal/control"
	"net/http"
	"time"
)

func (s *Server) localTerminal(w http.ResponseWriter, r *http.Request) {
	var q control.TerminalRequest
	if decodeBody(w, r, &q) != nil || r.Header.Get("Authorization") != "" {
		writeError(w, 400, "invalid_body", "invalid terminal request")
		return
	}
	id := r.PathValue("id")
	w.Header().Set("Cache-Control", "no-store")
	switch q.Action {
	case "preview":
		frame, e := s.cfg.Control.TerminalPreview(id, q.Version)
		if e != nil {
			s.writeLocalError(w, e, nil)
			return
		}
		writeJSON(w, 200, frame)
	case "open":
		if !s.requireOwner(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		rc := http.NewResponseController(w)
		enc := json.NewEncoder(w)
		send := func(frame control.TerminalFrame) error {
			_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if e := enc.Encode(frame); e != nil {
				return e
			}
			return rc.Flush()
		}
		state := s.cfg.Control.Terminal(r.Context(), id, q, send)
		_ = send(control.TerminalFrame{State: state})
	default:
		if e := s.cfg.Control.TerminalInput(id, q); e != nil {
			s.writeLocalError(w, e, nil)
			return
		}
		writeJSON(w, 200, control.TerminalFrame{State: "ok"})
	}
}
