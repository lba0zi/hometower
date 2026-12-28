package sshclient

import (
	"io"

	"golang.org/x/crypto/ssh"
)

// PTY requests an interactive login shell on a dedicated pinned connection.
type PTY struct {
	LineMode bool
	session  *ssh.Session
	Input    io.WriteCloser
}

func (c *Conn) OpenPTY(cols, rows int, output io.Writer) (*PTY, error) {
	s, err := c.client.NewSession()
	if err != nil {
		return nil, err
	}
	in, err := s.StdinPipe()
	if err != nil {
		return nil, err
	}
	s.Stdout, s.Stderr = output, output
	// Installed device keys usually forbid PTY allocation. A regular SSH
	// shell can still serve line input if permitted by the remote server.
	line := s.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{ssh.ECHO: 1}) != nil
	if err = s.Shell(); err != nil {
		return nil, err
	}
	return &PTY{line, s, in}, nil
}
func (p *PTY) Resize(cols, rows int) error {
	if p.LineMode {
		return nil
	}
	return p.session.WindowChange(rows, cols)
}
func (p *PTY) Wait() error { return p.session.Wait() }
