package sshclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Routes are explicit owner-only settings supplied at process launch. Neither
// the network discovery protocol nor the Agent API can create a jump route.
type route struct {
	Target   string `json:"target"`
	Timeout  int    `json:"timeoutSeconds"`
	Jump     string `json:"jump,omitempty"`
	User     string `json:"user,omitempty"`
	HostKey  string `json:"hostKey,omitempty"`
	Identity string `json:"identity,omitempty"`
}

var routeUser = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
var errRoute = errors.New("sshclient: invalid HOMETOWER_SSH_ROUTES configuration")

func localEndpoint(s string) bool {
	addr, e := netip.ParseAddrPort(s)
	return e == nil && addr.String() == s && addr.Port() > 0 && addr.Addr().Is4() && (addr.Addr().IsPrivate() || addr.Addr().IsLoopback())
}
func fingerprint(s string) bool {
	b, e := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(s, "SHA256:"))
	return strings.HasPrefix(s, "SHA256:") && e == nil && len(b) == 32 && s == "SHA256:"+base64.RawStdEncoding.EncodeToString(b)
}
func routes() (map[string]route, error) {
	v, set := os.LookupEnv("HOMETOWER_SSH_ROUTES")
	if !set {
		return nil, nil
	}
	if len(v) > 65536 {
		return nil, errRoute
	}
	var rows []route
	d := json.NewDecoder(strings.NewReader(v))
	d.DisallowUnknownFields()
	if d.Decode(&rows) != nil || d.Decode(new(any)) != io.EOF || rows == nil || len(rows) > 64 {
		return nil, errRoute
	}
	out := make(map[string]route)
	for _, r := range rows {
		if !localEndpoint(r.Target) || r.Timeout < 1 || r.Timeout > 60 || out[r.Target].Target != "" {
			return nil, errRoute
		}
		if r.Jump != "" {
			if !localEndpoint(r.Jump) || r.Jump == r.Target || !routeUser.MatchString(r.User) || !fingerprint(r.HostKey) || !fingerprint(r.Identity) {
				return nil, errRoute
			}
		} else if r.User != "" || r.HostKey != "" || r.Identity != "" {
			return nil, errRoute
		}
		out[r.Target] = r
	}
	return out, nil
}
func CheckRoutes() error { _, err := routes(); return err }

// Closing the underlying transport first also interrupts a blocked channel.
type viaJump struct {
	net.Conn
	transport net.Conn
}

func (v *viaJump) Close() error { return v.transport.Close() }

func dialJump(ctx context.Context, r route) (net.Conn, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if !filepath.IsAbs(sock) {
		return nil, errors.New("sshclient: jump requires a local SSH agent")
	}
	d := new(net.Dialer)
	local, e := d.DialContext(ctx, "unix", sock)
	if e != nil {
		return nil, errors.New("sshclient: jump identity agent unavailable")
	}
	defer local.Close()
	stopAgent := closeOnCancel(ctx, local)
	defer stopAgent()
	signers, e := agent.NewClient(local).Signers()
	if e != nil {
		return nil, errors.New("sshclient: cannot list jump identities")
	}
	for _, s := range signers {
		if ssh.FingerprintSHA256(s.PublicKey()) == r.Identity {
			return through(ctx, r, s)
		}
	}
	return nil, errors.New("sshclient: selected jump identity unavailable")
}

func through(ctx context.Context, r route, s ssh.Signer) (net.Conn, error) {
	raw, e := new(net.Dialer).DialContext(ctx, "tcp", r.Jump)
	if e != nil {
		return nil, errors.New("sshclient: jump unavailable")
	}
	stop := closeOnCancel(ctx, raw)
	defer stop()
	used := false
	cfg := &ssh.ClientConfig{User: r.User, Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(func() ([]ssh.Signer, error) { used = true; return []ssh.Signer{s}, nil })},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != r.HostKey {
				return errors.New("jump host key mismatch")
			}
			return nil
		}}
	conn, chs, reqs, e := ssh.NewClientConn(raw, r.Jump, cfg)
	if e != nil || !used {
		raw.Close()
		return nil, errors.New("sshclient: jump verification failed")
	}
	gateway := ssh.NewClient(conn, chs, reqs)
	stream, e := gateway.DialContext(ctx, "tcp", r.Target)
	if e != nil {
		raw.Close()
		return nil, errors.New("sshclient: jump could not reach selected endpoint")
	}
	return &viaJump{stream, raw}, nil
}
func dialRaw(ctx context.Context, cfg Config) (net.Conn, error) {
	table, e := routes()
	if e != nil {
		return nil, e
	}
	timeout := cfg.timeout()
	if r, ok := table[cfg.address()]; ok {
		timeout = time.Duration(r.Timeout) * time.Second
		if r.Jump != "" {
			call, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			return dialJump(call, r)
		}
	}
	dialer := net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", cfg.address())
}
