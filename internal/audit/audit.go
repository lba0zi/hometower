// Package audit records redacted audit events.
//
// The recorder is deliberately narrow: it stores only the fields of
// domain.AuditEvent, which has no slot for a raw command, raw output,
// credential, personal path or network address. Free text is sanitized before
// it is stored, and structured metadata is filtered key by key.
package audit

import (
	"fmt"
	"net/netip"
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
	fingerprintRe = regexp.MustCompile(`(?i)\b(?:SHA256|SHA1|MD5):[A-Za-z0-9+/=_.:-]{4,}`)
	// A personal path prefix redacts the rest of the label or path segment,
	// including words after a space and nested slash components, so a name
	// after /home, /Users, /Volumes or C:\Users, including an apostrophe or
	// a trailing /Private/Journal segment, can never survive.
	personalPathRe = regexp.MustCompile(`(?i)(?:/(?:home|Users|Volumes|root)/|[a-z]:\\users\\|\\\\[^\\\s]+\\users\\)[^\s",;)\]]*(?:\s+[^\s/",;)\]][^\s",;)\]]*)*`)
	homePathRe     = regexp.MustCompile(`/(?:home|Users|root|Volumes)/[^\s",;)\]]+`)
	otherPathRe    = regexp.MustCompile(`/(?:srv|mnt|var|etc|data|opt|boot|usr|storage|sdcard|media|tmp|proc|private)/[^\s",;)\]]*(?:\s+[^\s/",;)\]][^\s",;)\]]*)*`)
	winPathRe      = regexp.MustCompile(`(?i)(?:[a-z]:|\\\\[a-z0-9._-]+)[\\/][^\s",;)\]]+(?:\s+[^\s/",;)\]][^\s",;)\]]*)*`)
	userAtHostRe   = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\b`)
	// A numeric OUI is indistinguishable from a clock in isolation. Only
	// preserve the leading clock in an uptime line, including on a second
	// sanitization by the MCP adapter.
	uptimeClockRe = regexp.MustCompile(`^[ \t]*(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9][ \t]+up[ \t]+`)
	macRe         = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}[:-]){2,5}[0-9a-f]{2}\b`)
	// The address pattern deliberately carries no word boundary: an address
	// glued to a preceding digit, as in a truncated remote label, must be
	// redacted too. Over-redaction is the safe direction here.
	ipv4Re      = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)
	ipv6Re      = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}`)
	longTokenRe = regexp.MustCompile(`\b[A-Za-z0-9+/=_-]{40,}\b`)
)

const (
	// NeutralDiscoveryLabel is the single safe label used for a discovery
	// device name that carries any path-like fragment.
	NeutralDiscoveryLabel = "LAN device"
)

var (
	discoveryUnixPathRe     = regexp.MustCompile(`/(?:[^/\s"'()\[\]{},;]+/)+`)
	discoveryKnownRootRe    = regexp.MustCompile(`(?i)(^|[\s"'(\[=:,;{])/(?:home|Users|Volumes|root|media|data|srv|mnt|var|etc|opt|tmp|storage|sdcard|usr|proc|boot|Library|System|private)(?:/|$|[\s"')\]}:,;])`)
	discoveryRelativePathRe = regexp.MustCompile(`(^|[\s"'(\[=:,;{])(?:~|\.\.?)/`)
	discoveryWindowsPathRe  = regexp.MustCompile(`(?i)(^|[\s"'(\[=:,;{])[a-z]:[\\/]`)
	discoveryUNCPathRe      = regexp.MustCompile(`\\\\[^\\\s]+\\`)
)

// ContainsPath reports whether a free-text label carries any Unix, relative,
// Windows drive or UNC path-like fragment, including nested path components
// with spaces or apostrophes.
func ContainsPath(value string) bool {
	if value == "" {
		return false
	}
	return discoveryUnixPathRe.MatchString(value) ||
		discoveryKnownRootRe.MatchString(value) ||
		discoveryRelativePathRe.MatchString(value) ||
		discoveryWindowsPathRe.MatchString(value) ||
		discoveryUNCPathRe.MatchString(value)
}

// SanitizeDiscoveryLabel returns a neutral safe label for a discovery device
// name that contains any path-like fragment and otherwise sanitizes it as
// free text. The whole label is replaced so no partial path fragment or
// personal name survives.
func SanitizeDiscoveryLabel(value string) string {
	if ContainsPath(value) {
		return NeutralDiscoveryLabel
	}
	return SanitizeText(value)
}

// redactIPv6Candidate replaces a colon-hex candidate only when it really is a
// valid IPv6 address. This keeps ordinary clock times such as 12:15:00 while
// still catching compressed forms such as fd12::7.
func redactIPv6Candidate(candidate string) string {
	if _, err := netip.ParseAddr(candidate); err != nil {
		return candidate
	}
	return "[redacted-ip]"
}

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
	out = fingerprintRe.ReplaceAllString(out, "[redacted-fingerprint]")
	out = longTokenRe.ReplaceAllString(out, "[redacted-token]")
	out = personalPathRe.ReplaceAllString(out, "[redacted-home]")
	out = winPathRe.ReplaceAllString(out, "[redacted-path]")
	out = homePathRe.ReplaceAllString(out, "[redacted-home]")
	out = otherPathRe.ReplaceAllString(out, "[redacted-path]")
	out = userAtHostRe.ReplaceAllString(out, "[redacted-user]")
	clock := uptimeClockRe.FindString(out)
	out = clock + macRe.ReplaceAllString(out[len(clock):], "[redacted-mac]")
	out = ipv4Re.ReplaceAllString(out, "[redacted-ip]")
	out = ipv6Re.ReplaceAllStringFunc(out, redactIPv6Candidate)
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
