// Package agentclient is the loopback HTTP client of the local MCP adapter.
//
// It forwards one fixed tool call to the console agent endpoint over a client
// credential. It never sends a management request: the only path it knows is
// /api/agent/call, and it refuses any base URL that is not a loopback
// address.
package agentclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// ErrNonLoopbackServer is returned when the configured console address is not
// a loopback address.
var ErrNonLoopbackServer = errors.New("agentclient: the console address must be a loopback address")

// DefaultTimeout bounds one forwarded call. It is longer than the console
// timeout because a call may wait for the fixed read-only command.
const DefaultTimeout = 60 * time.Second

// Client forwards tool calls to the console.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// ValidateServerURL accepts only a bare http URL on a loopback host.
//
// The accepted shape is exactly http://<loopback>[:port]: no userinfo, no
// path (a single trailing slash is tolerated), no query and no fragment. Any
// of those could smuggle a different target or a credential into a request
// that is built from this base, so they are refused instead of normalized
// away.
func ValidateServerURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("agentclient: a console address is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("agentclient: invalid console address: %w", err)
	}
	if parsed.Scheme != "http" {
		return "", fmt.Errorf("%w: only http on loopback is supported, got %q", ErrNonLoopbackServer, parsed.Scheme)
	}
	if parsed.Opaque != "" {
		return "", fmt.Errorf("%w: the address must be an absolute http URL", ErrNonLoopbackServer)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("%w: the address must not carry credentials", ErrNonLoopbackServer)
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", fmt.Errorf("%w: the address must not carry a path, got %q", ErrNonLoopbackServer, parsed.Path)
	}
	if parsed.RawQuery != "" || parsed.ForceQuery {
		return "", fmt.Errorf("%w: the address must not carry a query", ErrNonLoopbackServer)
	}
	if parsed.Fragment != "" || parsed.RawFragment != "" {
		return "", fmt.Errorf("%w: the address must not carry a fragment", ErrNonLoopbackServer)
	}
	host := parsed.Hostname()
	if host == "" {
		return "", fmt.Errorf("%w: the address has no host", ErrNonLoopbackServer)
	}
	if !strings.EqualFold(host, "localhost") {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", fmt.Errorf("%w: %q is not a loopback host", ErrNonLoopbackServer, host)
		}
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

// New builds a client for a loopback console address.
func New(baseURL, token string) (*Client, error) {
	validated, err := ValidateServerURL(baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("agentclient: a client token is required")
	}
	return &Client{
		baseURL: validated,
		token:   token,
		http:    &http.Client{Timeout: DefaultTimeout},
	}, nil
}

type callRequest struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// responseCode returns the stable error code of a console answer, if it has
// one. An answer that is not a JSON object yields an empty code.
func responseCode(payload []byte) string {
	var decoded struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return ""
	}
	return decoded.Code
}

// Call forwards one tool call. It implements mcp.Backend.
func (c *Client) Call(_ domain.ClientID, action domain.Action, args map[string]any) domain.CallResult {
	result := domain.CallResult{
		Action:     action,
		ResultCode: domain.ResultError,
		Decision:   domain.AuditDecisionFailed,
	}
	if args == nil {
		args = map[string]any{}
	}
	encoded, err := json.Marshal(callRequest{Name: string(action), Arguments: args})
	if err != nil {
		result.Message = "the call could not be encoded"
		return result
	}
	request, err := http.NewRequest(http.MethodPost, c.baseURL+"/api/agent/call", bytes.NewReader(encoded))
	if err != nil {
		result.Message = "the call could not be prepared"
		return result
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-HomeTower-Client-Token", c.token)

	response, err := c.http.Do(request)
	if err != nil {
		result.Message = "the loopback console could not be reached"
		return result
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		result.Message = "the console answer could not be read"
		return result
	}
	// A revoked credential is refused with 403 and the stable code
	// client_revoked; an unknown one with 401. The two must not be confused:
	// only the first one means the operator took the credential away.
	if response.StatusCode == http.StatusForbidden || responseCode(payload) == "client_revoked" {
		result.ResultCode = domain.ResultDeniedClientRevoked
		result.Decision = domain.AuditDecisionDenied
		result.Message = "the client credential was revoked by the console"
		return result
	}
	if response.StatusCode == http.StatusUnauthorized {
		result.ResultCode = domain.ResultDeniedUnknownClient
		result.Decision = domain.AuditDecisionDenied
		result.Message = "the client credential was refused by the console"
		return result
	}
	if response.StatusCode != http.StatusOK {
		result.Message = "the console refused the call"
		return result
	}
	var decoded domain.CallResult
	if err := json.Unmarshal(payload, &decoded); err != nil {
		result.Message = "the console answer could not be decoded"
		return result
	}
	if decoded.Action == "" {
		decoded.Action = action
	}
	return decoded
}
