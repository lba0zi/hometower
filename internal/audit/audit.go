// Package audit records redacted audit events.
//
// The recorder is deliberately narrow: it stores only the fields of
// domain.AuditEvent, which has no slot for a raw command, raw output,
// credential, personal path or network address. Free text is sanitized before
// it is stored, and structured metadata is filtered key by key.
package audit

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// MaxNoteLen bounds the free text kept for one event.
const MaxNoteLen = 200

// DefaultLimit is the number of events kept in memory by default.
const DefaultLimit = 500

var (
	pemBlockRe    = regexp.MustCompile(`(?s)-----BEGIN[^-]*-----.*?-----END[^-]*-----`)
	sshKeyRe      = regexp.MustCompile(`\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp[0-9]+)\s+[A-Za-z0-9+/=]{16,}`)
	bearerRe      = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	secretValueRe = regexp.MustCompile(`(?i)\b(?:pass(?:word|phrase)?|secret|token|api[_-]?key|authorization|credential)\b\s*[:=]\s*\S+`)
	homePathRe    = regexp.MustCompile(`/(?:home|Users|root)/[A-Za-z0-9._-]+`)
	// The address pattern deliberately carries no word boundary: an address
	// glued to a preceding digit, as in a truncated remote label, must be
	// redacted too. Over-redaction is the safe direction here.
	ipv4Re      = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)
	ipv6Re      = regexp.MustCompile(`\b(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F]{0,4}\b`)
	longTokenRe = regexp.MustCompile(`\b[A-Za-z0-9+/=_-]{40,}\b`)
)

// forbiddenKeys are metadata keys that are dropped entirely, whatever their
// value. The list is matched case-insensitively and also matches keys that
// merely contain one of these words.
var forbiddenKeys = []string{
	"command", "cmd", "argv", "stdout", "stderr", "output", "raw",
	"private", "key", "secret", "token", "password", "passphrase",
	"credential", "authorization", "cookie", "session",
	"home", "user", "username", "host", "hostname", "address", "ip",
	"path", "fingerprint", "email",
}

// SanitizeText removes credentials, personal paths and network addresses from
// free text and truncates the result.
func SanitizeText(s string) string {
	if s == "" {
		return ""
	}
	out := pemBlockRe.ReplaceAllString(s, "[redacted-key]")
	out = sshKeyRe.ReplaceAllString(out, "[redacted-key]")
	out = bearerRe.ReplaceAllString(out, "[redacted-token]")
	out = secretValueRe.ReplaceAllString(out, "[redacted-secret]")
	out = longTokenRe.ReplaceAllString(out, "[redacted-token]")
	out = homePathRe.ReplaceAllString(out, "[redacted-home]")
	out = ipv4Re.ReplaceAllString(out, "[redacted-ip]")
	out = ipv6Re.ReplaceAllString(out, "[redacted-ip]")
	out = strings.TrimSpace(out)
	if len(out) > MaxNoteLen {
		out = out[:MaxNoteLen] + "…"
	}
	return out
}

func keyForbidden(key string) bool {
	lower := strings.ToLower(key)
	for _, word := range forbiddenKeys {
		if strings.Contains(lower, word) {
			return true
		}
	}
	return false
}

// SanitizeFields drops forbidden metadata keys and sanitizes the rest.
// Nested maps and slices are processed recursively.
func SanitizeFields(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		if keyForbidden(key) {
			continue
		}
		out[key] = sanitizeValue(value)
	}
	return out
}

func sanitizeValue(value any) any {
	switch typed := value.(type) {
	case string:
		return SanitizeText(typed)
	case map[string]any:
		return SanitizeFields(typed)
	case []any:
		items := make([]any, 0, len(typed))
		for _, item := range typed {
			items = append(items, sanitizeValue(item))
		}
		return items
	default:
		return value
	}
}

// Recorder is an in-memory, bounded, concurrency safe audit sink.
type Recorder struct {
	mu     sync.Mutex
	events []domain.AuditEvent
	limit  int
	seq    int
	now    func() time.Time
}

// New returns a recorder keeping at most limit events (0 means DefaultLimit).
func New(limit int) *Recorder {
	if limit <= 0 {
		limit = DefaultLimit
	}
	return &Recorder{limit: limit, now: time.Now}
}

// SetClock overrides the clock. It exists for tests.
func (r *Recorder) SetClock(now func() time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now != nil {
		r.now = now
	}
}

// Record sanitizes and stores an event, returning the stored copy.
func (r *Recorder) Record(ev domain.AuditEvent) domain.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()

	if ev.Time.IsZero() {
		ev.Time = r.now().UTC()
	} else {
		ev.Time = ev.Time.UTC()
	}
	if ev.ID == "" {
		r.seq++
		ev.ID = fmt.Sprintf("aud-%06d", r.seq)
	}
	ev.ClientCode = SanitizeText(ev.ClientCode)
	ev.DeviceCode = SanitizeText(ev.DeviceCode)
	ev.Action = SanitizeText(ev.Action)
	ev.RequestID = SanitizeText(ev.RequestID)
	ev.PolicyVersion = SanitizeText(ev.PolicyVersion)
	ev.Note = SanitizeText(ev.Note)
	if ev.DurationMS < 0 {
		ev.DurationMS = 0
	}

	r.events = append(r.events, ev)
	if len(r.events) > r.limit {
		r.events = append([]domain.AuditEvent(nil), r.events[len(r.events)-r.limit:]...)
	}
	return ev
}

// Events returns a copy of the stored events, oldest first.
func (r *Recorder) Events() []domain.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]domain.AuditEvent(nil), r.events...)
}

// Len returns the number of stored events.
func (r *Recorder) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

// Reset drops every stored event.
func (r *Recorder) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = nil
	r.seq = 0
}
