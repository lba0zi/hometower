package audit

import "regexp"

// Names are untrusted. Omit hidden, credential-like, redacted, control,
// overly long, ambiguous path and high-entropy-looking values entirely.
var directoryName = regexp.MustCompile(`^[\p{L}\p{N}_-][\p{L}\p{N}_. -]{0,95}$`)
var privateName = regexp.MustCompile(`(?i)(password|passwd|secret|credential|token|cookie|session|private|key|shadow|cert|id_rsa|id_ed25519|\.env|\.pem|\.pfx|\.p12|\.kdbx|\.db|\.sqlite|[a-z0-9]{24,})`)

func SafeDirectoryName(name string) bool {
	return directoryName.MatchString(name) && !privateName.MatchString(name) && SanitizeText(name) == name
}
