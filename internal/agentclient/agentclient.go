// Package agentclient is the loopback HTTP client of the local MCP adapter.
//
// It forwards one fixed tool call to the console agent endpoint over a client
// credential. It never sends a management request: the only path it knows is
// /api/agent/call, and it refuses any base URL that is not a loopback
// address.
package agentclient

import (
	"bytes"
	"context"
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

// ErrRedirectRefused is returned when the console tries to redirect the
// client somewhere else. Redirects are never followed because the client
// carries a client credential.
var ErrRedirectRefused = errors.New("agentclient: redirects are refused")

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
//
// The dedicated transport ignores HTTP_PROXY/HTTPS_PROXY/ALL_PROXY, refuses
// every redirect, and resolves the host itself: every resolved candidate must
// be a loopback address, and only a verified loopback candidate is dialed.
func New(baseURL, token string) (*Client, error) {
	validated, err := ValidateServerURL(baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("agentclient: a client token is required")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var candidates []net.IP
			if literal := net.ParseIP(host); literal != nil {
				candidates = []net.IP{literal}
			} else {
				addresses, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
				if lookupErr != nil {
					return nil, lookupErr
				}
				for _, address := range addresses {
					candidates = append(candidates, address.IP)
				}
			}
			if len(candidates) == 0 {
				return nil, fmt.Errorf("%w: %q resolved to no address", ErrNonLoopbackServer, host)
			}
			for _, candidate := range candidates {
				if !candidate.IsLoopback() {
					return nil, fmt.Errorf("%w: %q resolved to a non-loopback address", ErrNonLoopbackServer, host)
				}
			}
			var lastErr error
			for _, candidate := range candidates {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	return &Client{
		baseURL: validated,
		token:   token,
		http: &http.Client{
			Transport: transport,
			Timeout:   DefaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return ErrRedirectRefused
			},
		},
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
		Outcome:    domain.OutcomeFailed,
	}
	taskMutation := action == domain.ActionTaskCreate || action == domain.ActionTaskCancel
	taskGuidance := "Check the task center and local audit log. Do not retry automatically."
	if action == domain.ActionTaskCancel {
		taskGuidance = "Check task_status with the original task_id. Do not retry automatically."
	}
	sent := false
	fail := func(code domain.ResultCode, decision domain.AuditDecision, outcome domain.OperationOutcome, message, nextStep string) domain.CallResult {
		if taskMutation && sent && outcome != domain.OutcomeDenied {
			nextStep = taskGuidance
			outcome = domain.OutcomeStatusUnknown
		} else if action == domain.ActionCommandRun && outcome != domain.OutcomeDenied {
			nextStep = "Check the local audit log. Do not retry automatically."
			outcome = domain.OutcomeStatusUnknown
		} else if (action == domain.ActionConfigUpdate || action.FileProposal() || action.OperationProposal()) && outcome != domain.OutcomeDenied {
			nextStep = "Check pending changes in the local console before submitting another proposal."
		}
		result.ResultCode = code
		result.Decision = decision
		result.Outcome = outcome
		result.Message = message
		result.Failure = &domain.OperationFailure{
			Code:      string(code),
			Stage:     "connection",
			Message:   message,
			NextStep:  nextStep,
			Outcome:   outcome,
			Retryable: !taskMutation && action != domain.ActionCommandRun && !action.OperationProposal() && !action.FileProposal() && action != domain.ActionConfigUpdate && outcome != domain.OutcomeDenied,
		}
		return result
	}
	if args == nil {
		args = map[string]any{}
	}
	encoded, err := json.Marshal(callRequest{Name: string(action), Arguments: args})
	if err != nil {
		return fail(domain.ResultError, domain.AuditDecisionFailed, domain.OutcomeFailed,
			"the call could not be encoded", "Check the tool arguments and retry.")
	}
	request, err := http.NewRequest(http.MethodPost, c.baseURL+"/api/agent/call", bytes.NewReader(encoded))
	if err != nil {
		return fail(domain.ResultError, domain.AuditDecisionFailed, domain.OutcomeFailed,
			"the call could not be prepared", "Check the tool arguments and retry.")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-HomeTower-Client-Token", c.token)

	sent = true
	response, err := c.http.Do(request)
	if err != nil {
		if errors.Is(err, ErrRedirectRefused) {
			return fail(domain.ResultError, domain.AuditDecisionBlocked, domain.OutcomeDenied,
				"the loopback console attempted a redirect, which is refused",
				"Use the exact loopback http://127.0.0.1:PORT address printed by hometowerd.")
		}
		return fail(domain.ResultError, domain.AuditDecisionFailed, domain.OutcomeDisconnected,
			"the loopback console could not be reached",
			"Start the local HomeTower console and confirm the --server loopback address, then retry.")
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fail(domain.ResultError, domain.AuditDecisionFailed, domain.OutcomeFailed,
			"the console answer could not be read", "Retry the connection self-check.")
	}
	// A revoked credential is refused with 403 and the stable code
	// client_revoked; an unknown one with 401; a paused one with 403 and
	// client_paused. They must never be confused.
	if response.StatusCode == http.StatusForbidden || responseCode(payload) == "client_revoked" {
		if responseCode(payload) == "client_paused" {
			return fail(domain.ResultDeniedClientPaused, domain.AuditDecisionDenied, domain.OutcomeDenied,
				"the client credential is paused by the console",
				"Ask the operator to resume this client in the local console, then retry.")
		}
		return fail(domain.ResultDeniedClientRevoked, domain.AuditDecisionDenied, domain.OutcomeDenied,
			"the client credential was revoked by the console",
			"Ask the operator to create a new client credential and update the local token file.")
	}
	if response.StatusCode == http.StatusUnauthorized {
		return fail(domain.ResultDeniedUnknownClient, domain.AuditDecisionDenied, domain.OutcomeDenied,
			"the client credential was refused by the console",
			"Check that the token file contains the current client token from the local console.")
	}
	if response.StatusCode != http.StatusOK {
		return fail(domain.ResultError, domain.AuditDecisionFailed, domain.OutcomeFailed,
			"the console refused the call", "Run connection_check and check the local console status.")
	}
	var decoded domain.CallResult
	err = json.Unmarshal(payload, &decoded)
	if taskMutation {
		// The console may have accepted the task before the reply was lost.
		// Never turn a broken receipt into permission to submit a second time.
		id, _ := decoded.Data["taskId"].(string)
		if err != nil || decoded.ResultCode == "" || (decoded.Action != "" && decoded.Action != action) ||
			decoded.OK != (decoded.ResultCode == domain.ResultOK) || (decoded.OK && id == "") {
			return fail(domain.ResultError, domain.AuditDecisionFailed, domain.OutcomeFailed,
				"the console did not return a valid task receipt", taskGuidance)
		}
		if decoded.Outcome == domain.OutcomeStatusUnknown || decoded.ResultCode == domain.ResultStatusUnknown ||
			(decoded.Failure != nil && decoded.Failure.Outcome == domain.OutcomeStatusUnknown) {
			if decoded.Failure == nil {
				decoded.Failure = &domain.OperationFailure{Code: string(decoded.ResultCode), Stage: "task", Message: decoded.Message}
			}
			decoded.Outcome = domain.OutcomeStatusUnknown
			decoded.Failure.Outcome = decoded.Outcome
			decoded.Failure.NextStep = taskGuidance
		}
		if decoded.Failure != nil {
			decoded.Failure.Retryable = false
		}
	}
	if err != nil {
		result.Message = "the console answer could not be decoded"
		return result
	}
	if decoded.Action == "" {
		decoded.Action = action
	}
	return decoded
}
