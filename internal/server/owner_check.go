package server

import (
	"github.com/lba0zi/hometower/internal/ownercheck"
	"net/http"
)

const ownerCodeHeader = "X-HomeTower-Owner-Code"

func (s *Server) requireOwner(w http.ResponseWriter, r *http.Request) bool {
	if s.ownerCodes == "" {
		return true
	}
	code := r.Header.Get(ownerCodeHeader)
	r.Header.Del(ownerCodeHeader)
	w.Header().Set("Cache-Control", "no-store")
	if code == "" {
		writeError(w, http.StatusPreconditionRequired, "owner_code_required", "One-time owner verification required.")
		return false
	}
	if r.Header.Get(ClientTokenHeader) != "" || r.Header.Get("Authorization") != "" || !ownercheck.Consume(s.ownerCodes, code) {
		writeError(w, http.StatusForbidden, "owner_code_invalid", "One-time owner verification failed.")
		return false
	}
	return true
}
func (s *Server) stepUp(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.requireOwner(w, r) {
			next(w, r)
		}
	}
}
