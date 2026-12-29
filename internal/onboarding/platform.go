package onboarding

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

// A discovery hint chooses the first fixed command only. If the OS does not
// provide that command, reuse the same authenticated, pinned connection.
// Never retry a failed authentication, transport failure or an interrupted call.
func detectSSH(ctx context.Context, conn *sshclient.Conn, d domain.OnboardDevice) ([]byte, error) {
	out, err := conn.Run(ctx, probeCommandFor(d), nil)
	if d.SSHProfile != "" || ctx.Err() != nil {
		return out, err
	}
	if err != nil {
		var exit *ssh.ExitError
		if !errors.As(err, &exit) || (exit.ExitStatus() != 127 && exit.ExitStatus() != 1 && exit.ExitStatus() != 9009) {
			return nil, err
		}
	} else if _, ok := osFamilyFromUname(string(out)); ok {
		return out, nil
	}
	next := windowsProbeCommand
	if deviceOSFamily(d) == domain.OSFamilyWindows {
		next = probeCommand
	}
	out, err = conn.Run(ctx, next, nil)
	if err != nil {
		return nil, err
	}
	if _, ok := osFamilyFromUname(string(out)); !ok {
		return nil, errors.New("unrecognized system probe")
	}
	return out, nil
}

// CorrectPlatform changes an unverified hint. For a managed device the new
// value must be verified by the existing device key before it can be saved.
func (m *Manager) CorrectPlatform(ctx context.Context, id string, expected, want domain.OSFamily, pin string) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.load(id)
	if err != nil {
		return d, err
	}
	if !want.Valid() || want == domain.OSFamilyAndroid || deviceProtocol(d) != domain.ProtocolSSH || d.SSHProfile != "" {
		return d, fmt.Errorf("%w: choose a supported SSH platform", ErrInvalidInput)
	}
	if d.Paused || m.emergencyStopActive() || d.HostKeyFingerprint != pin || deviceOSFamily(d) != expected ||
		(d.Adoption != domain.AdoptionPendingVerify && d.Adoption != domain.AdoptionPairable && d.Adoption != domain.AdoptionManaged) {
		return d, fmt.Errorf("%w: refresh the device and check its state", ErrInvalidState)
	}
	if m.rotationPending(d) {
		return d, ErrInvalidState
	}
	if want == expected {
		return m.present(d), nil
	}
	lease, err := m.newInstallLease(id, ctx)
	if err != nil {
		return d, err
	}
	defer lease.finish()
	if err = m.audit("device_platform", &d, domain.AuditDecisionAutoAllowed, domain.ResultOK, "operator requested an SSH platform correction"); err != nil {
		return d, err
	}
	if d.Adoption == domain.AdoptionManaged {
		verified, err := m.connectLocked(lease.ctx, d, true, want)
		if err != nil {
			return d, err
		}
		return verified.Device, nil
	}
	d.OSFamily = want
	d.Platform = ""
	d.LastFailure = nil
	if err = m.save(d); err != nil {
		return d, err
	}
	return m.present(d), nil
}

func observedFamily(data []byte) (domain.OSFamily, error) {
	family, ok := osFamilyFromUname(strings.TrimSpace(string(data)))
	if !ok {
		return "", fmt.Errorf("%w: unrecognized platform", ErrInvalidState)
	}
	return family, nil
}
