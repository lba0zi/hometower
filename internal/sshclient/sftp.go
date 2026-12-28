package sshclient

import (
	"io"

	"github.com/pkg/sftp"
)

// SFTP opens only the subsystem on an already authenticated transport.
// Bound even directory responses, including a peer that never returns EOF.
func (c *Conn) SFTP() (*sftp.Client, error) {
	session, err := c.client.NewSession()
	if err != nil {
		return nil, err
	}
	in, err := session.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := session.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = session.RequestSubsystem("sftp"); err != nil {
		return nil, err
	}
	return sftp.NewClientPipe(io.LimitReader(out, 12<<20), in, sftp.UseConcurrentReads(false))
}
