package agentclient

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/lba0zi/hometower/internal/keyring"
)

// Default connections have a distinct ID namespace. Neither a display name
// nor an ID supplied by an adapter can address an SSH key or a root password.
var defaultID = regexp.MustCompile("^cli-local-[0-9a-f]{32}$")

func IsDefault(id string) bool { return defaultID.MatchString(id) }

func CredentialRef(id string) string { return "hometower:mcp:" + id }

var ErrCredentialMismatch = errors.New("MCP credential does not match this local console")

// ReadCredential only accepts a keyring entry bound to this loopback origin.
// It never falls back to a different client's environment or token file.
func ReadCredential(ctx context.Context, store keyring.Store, id, server string) (string, error) {
	base, err := ValidateServerURL(server)
	if err != nil || !IsDefault(id) {
		return "", ErrCredentialMismatch
	}
	secret, err := store.Get(ctx, CredentialRef(id))
	if err != nil {
		return "", err
	}
	defer clear(secret)
	origin, token, ok := strings.Cut(strings.TrimSpace(string(secret)), "\n")
	if !ok || origin != base || token == "" || strings.ContainsAny(token, "\r\n \t") {
		return "", ErrCredentialMismatch
	}
	return token, nil
}
