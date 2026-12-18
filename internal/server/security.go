package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// DefaultAddr is the only address hometowerd binds by default.
const DefaultAddr = "127.0.0.1:8080"

// CSRFHeader is the header a mutating request must carry.
const CSRFHeader = "X-HomeTower-CSRF"

// ErrNonLoopbackAddr is returned when a non loopback bind address is asked for.
var ErrNonLoopbackAddr = errors.New("refusing to bind a non loopback address: hometowerd is a local console")

// ValidateLoopbackAddr accepts only a loopback address with a port.
//
// Hostnames other than localhost are rejected so that a name can never be
// resolved to a routable interface. An empty host, which would bind every
// interface, is rejected too.
func ValidateLoopbackAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: %w", addr, err)
	}
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("%w: %q has no host and would bind every interface", ErrNonLoopbackAddr, addr)
	}
	// An address without a port is never accepted: "127.0.0.1:" would leave
	// the port to the caller and hides which port the console answers on.
	if port == "" {
		return fmt.Errorf("invalid address %q: a port is required", addr)
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 0 || number > 65535 {
		return fmt.Errorf("invalid port in address %q", addr)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("%w: %q is not a loopback IP literal", ErrNonLoopbackAddr, host)
	}
	if !ip.IsLoopback() {
		return fmt.Errorf("%w: %q is not a loopback address", ErrNonLoopbackAddr, host)
	}
	return nil
}

// NewCSRFToken returns a random 32 byte token encoded as hex.
func NewCSRFToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// isLoopbackHost reports whether host is a loopback IP literal or localhost.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hostOf(raw string) string {
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return host
	}
	return raw
}

// securityHeaders sets conservative response headers. There is deliberately no
// CORS header: cross origin pages must not be able to read the console API.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Cross-Origin-Opener-Policy", "same-origin")
		header.Set("Cross-Origin-Resource-Policy", "same-origin")
		header.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		header.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		next.ServeHTTP(w, r)
	})
}

// loopbackGuard rejects requests that did not arrive on a loopback host, and
// cross origin requests. The Host check is what stops DNS rebinding.
func (s *Server) loopbackGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(hostOf(r.Host)) {
			writeError(w, http.StatusForbidden, "non_loopback_host", "the console only answers on a loopback host")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			// The Origin must be the very origin the request was sent to: same
			// scheme, same host and same port. A page served from another port
			// of the same machine (http://127.0.0.1:3000) is a different origin
			// and must not be able to reach the console API.
			parsed, err := url.Parse(origin)
			// A real Origin is scheme://host[:port] and nothing else, so a
			// path, a query, a fragment or user info is refused as well.
			if err != nil || parsed.Scheme != "http" || parsed.Opaque != "" ||
				parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
				!strings.EqualFold(parsed.Host, r.Host) {
				writeError(w, http.StatusForbidden, "cross_origin", "cross origin requests are refused")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// csrfGuard requires a valid token on every state changing API request.
func (s *Server) csrfGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		// The agent channel is authenticated with a client credential, never
		// with the management session token, so the CSRF token is not part of
		// it at all.
		if strings.HasPrefix(r.URL.Path, "/api/agent/") {
			next.ServeHTTP(w, r)
			return
		}
		provided := r.Header.Get(CSRFHeader)
		if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) != 1 {
			writeError(w, http.StatusForbidden, "csrf", "a valid "+CSRFHeader+" header is required")
			return
		}
		contentType := r.Header.Get("Content-Type")
		if !strings.HasPrefix(contentType, "application/json") {
			writeError(w, http.StatusUnsupportedMediaType, "content_type", "mutating requests must use application/json")
			return
		}
		next.ServeHTTP(w, r)
	})
}
