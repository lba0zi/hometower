package keyring

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

// runner runs one command. It exists so the Secret Service backend can be
// tested without a session bus.
type runner func(ctx context.Context, name string, stdin []byte, args ...string) (stdout []byte, stderr []byte, err error)

// SecretService is the Linux Secret Service backend, driven through the
// system secret-tool client.
//
// The secret itself is passed on standard input, never on the command line,
// so it cannot be read from the process list. When the client or the session
// bus is missing, or the collection is locked, the backend returns
// ErrKeyringUnavailable or ErrKeyringLocked. It never writes a secret to a
// file, an environment variable or the ledger.
type SecretService struct {
	binary string
	run    runner
}

var (
	lockedRe      = regexp.MustCompile("(?i)lock")
	unavailableRe = regexp.MustCompile("(?i)(no such (interface|method)|cannot autolaunch|dbus|session bus|not (found|supported)|unavailable|denied|refused)")
	notFoundRe    = regexp.MustCompile("(?i)no such (secret|item)")
)

// NewSecretService builds the backend from a probe of the real environment.
// It returns ErrKeyringUnavailable when no secure keyring was detected.
func NewSecretService(ctx context.Context) (*SecretService, error) {
	return NewSecretServiceWith(ctx, probeSecretService(ctx), execRunner)
}

func execRunner(ctx context.Context, name string, stdin []byte, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err := cmd.Run()
	return out.Bytes(), errOut.Bytes(), err
}

// NewSecretServiceWith builds the backend from an explicit probe result and
// runner. It is the seam the tests use.
func NewSecretServiceWith(_ context.Context, status Status, run runner) (*SecretService, error) {
	if !status.Available {
		return nil, ErrKeyringUnavailable
	}
	if run == nil {
		run = execRunner
	}
	binary := "secret-tool"
	for _, check := range status.Checks {
		if check.Name == "secret-tool" && check.OK {
			if path := strings.TrimPrefix(check.Detail, "found at "); path != check.Detail && path != "" {
				binary = path
			}
		}
	}
	return &SecretService{binary: binary, run: run}, nil
}

// Status reports the backend identity.
func (s *SecretService) Status() Status {
	return Status{
		Available: true,
		Backend:   "secret-service",
		DemoOnly:  false,
		Reason:    "Secret Service backend through the system secret-tool client",
	}
}

func classify(stderr []byte, err error) error {
	text := strings.TrimSpace(string(stderr))
	switch {
	case notFoundRe.MatchString(text):
		return ErrSecretNotFound
	case lockedRe.MatchString(text):
		return ErrKeyringLocked
	case unavailableRe.MatchString(text):
		return ErrKeyringUnavailable
	case err == nil:
		return nil
	default:
		return fmt.Errorf("keyring: secret-tool failed: %v", err)
	}
}

// Put stores secret under ref.
func (s *SecretService) Put(ctx context.Context, ref string, secret []byte) error {
	if len(secret) == 0 {
		return errors.New("keyring: refusing to store an empty secret")
	}
	_, stderr, err := s.run(ctx, s.binary, secret,
		"store", "--label=hometower device credential", "service", ServiceName, "account", ref)
	if err != nil {
		if classified := classify(stderr, err); classified != nil {
			return classified
		}
	}
	return nil
}

// Get returns the secret stored under ref.
func (s *SecretService) Get(ctx context.Context, ref string) ([]byte, error) {
	stdout, stderr, err := s.run(ctx, s.binary, nil, "lookup", "service", ServiceName, "account", ref)
	if err != nil {
		// secret-tool exits non zero with no output when the item is absent.
		if len(bytes.TrimSpace(stdout)) == 0 && len(bytes.TrimSpace(stderr)) == 0 {
			return nil, ErrSecretNotFound
		}
		classified := classify(stderr, err)
		if classified != nil {
			return nil, classified
		}
	}
	if len(bytes.TrimSpace(stdout)) == 0 {
		return nil, ErrSecretNotFound
	}
	return stdout, nil
}

// Delete removes the secret stored under ref.
func (s *SecretService) Delete(ctx context.Context, ref string) error {
	_, stderr, err := s.run(ctx, s.binary, nil, "clear", "service", ServiceName, "account", ref)
	if err == nil {
		return nil
	}
	classified := classify(stderr, err)
	if errors.Is(classified, ErrSecretNotFound) {
		return nil
	}
	if classified != nil {
		return classified
	}
	return nil
}
