package control

import (
	"context"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/adbclient"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/transfer"
)

// PlatformRequest binds the click to the exact displayed endpoint. No write
// actions, arbitrary shell, alternate root, or Agent grant are accepted.
type PlatformRequest struct {
	Action      string                `json:"action"`
	Dir         string                `json:"dir"`
	Name        string                `json:"name"`
	OS          domain.OSFamily       `json:"osFamily"`
	Protocol    domain.DeviceProtocol `json:"protocol"`
	Address     string                `json:"address"`
	Username    string                `json:"username"`
	Port        int                   `json:"port"`
	Fingerprint string                `json:"fingerprint"`
	UpdatedAt   time.Time             `json:"updatedAt"`
}

var windowsDeviceName = regexp.MustCompile(`(?i)^(con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³]) *(\.|$)`)

func portableName(n string) bool {
	return !strings.ContainsAny(n, `:"<>|*?~`) && !strings.HasSuffix(n, ".") && !windowsDeviceName.MatchString(n)
}
func (q PlatformRequest) files() transfer.Request {
	return transfer.Request{Action: q.Action, Name: q.Name, Dir: q.Dir}
}
func (q PlatformRequest) valid() bool {
	switch q.Action {
	case "inspect", "services":
		return q.Name == "" && q.Dir == "" && executor.PlatformCommand(q.OS, q.Action, "") != ""
	case "list", "download":
		if !q.files().Valid() {
			return false
		}
		if q.OS == domain.OSFamilyAndroid {
			return q.Dir == "" && executor.PlatformCommand(q.OS, q.Action, q.Name) != ""
		}
		if q.OS != domain.OSFamilyMacOS && q.OS != domain.OSFamilyWindows {
			return false
		}
		for n := range strings.SplitSeq(q.Dir, "/") {
			if !portableName(n) {
				return false
			}
		}
		return portableName(q.Name)
	}
	return false
}

func (q PlatformRequest) matches(d domain.OnboardDevice) bool {
	return d.Adoption.Executable() && !d.Paused && d.KeyRef != "" && d.HostKeyAlgorithm != "" && d.HostKeyFingerprint != "" &&
		d.HostKeyFingerprint == q.Fingerprint && d.Address == q.Address && d.Port == q.Port && d.Username == q.Username &&
		d.OSFamily == q.OS && d.UpdatedAt.Equal(q.UpdatedAt) && deviceProtocol(d) == q.Protocol &&
		((q.OS == domain.OSFamilyAndroid && q.Protocol == domain.ProtocolADBTLS) || (q.OS != domain.OSFamilyAndroid && q.Protocol == domain.ProtocolSSH))
}

func (m *Manager) beginPlatform(ctx context.Context, id string, q PlatformRequest) (*plan, domain.AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var event domain.AuditEvent
	if !q.valid() {
		return nil, event, ErrInvalidInput
	}
	d, e := m.store.Device(id)
	version, verr := m.store.PolicyVersion()
	if e != nil || verr != nil || m.stop || !q.matches(d) {
		return nil, event, ErrPolicyChanged
	}
	lane := m.laneLocked(d)
	select {
	case lane.token <- struct{}{}:
	default:
		return nil, event, ErrPolicyChanged
	}
	event = domain.AuditEvent{ID: "aud-" + m.newID(), Time: m.clock(), DeviceCode: d.Code, ClientCode: "operator", Action: "platform_" + q.Action, PolicyVersion: version, Decision: domain.AuditDecisionInterrupted, ResultCode: domain.ResultStatusUnknown, Note: "owner read"}
	if err := m.record(event); err != nil {
		<-lane.token
		return nil, event, err
	}
	p := m.startLocked(ctx, &plan{device: d, owner: true, action: domain.Action(event.Action), lane: lane, policy: version})
	p.running.inspectID = id
	return p, event, nil
}

func (m *Manager) PlatformRead(ctx context.Context, id string, q PlatformRequest) (out executor.PlatformReading, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	p, event, err := m.beginPlatform(ctx, id, q)
	if err != nil {
		return out, err
	}
	defer m.finish(p)
	currentLocked := func() bool {
		d, e := m.store.Device(id)
		version, verr := m.store.PolicyVersion()
		return e == nil && verr == nil && version == p.policy && !m.stop && p.ctx.Err() == nil && q.matches(d) && bindingOf(d) == p.lane.endpoint && m.inspections[id] == p.lane
	}
	current := func() bool { m.mu.Lock(); defer m.mu.Unlock(); return currentLocked() && m.store.AuditWritable() }
	failed := executor.PlatformReading{Outcome: "failed"}
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		defer func() { <-p.lane.token }()
		if !currentLocked() {
			out = failed
		}
		event.DurationMS = m.clock().Sub(event.Time).Milliseconds()
		event.Time = m.clock()
		event.Decision, event.ResultCode = domain.AuditDecisionFailed, domain.ResultError
		if out.Outcome == "ok" {
			event.Decision, event.ResultCode = domain.AuditDecisionAutoAllowed, domain.ResultOK
		}
		if m.store.FinalizeAudit(event) != nil || !currentLocked() {
			out = failed
			return
		}
		p.recordContact(m.clock())
	}()
	d := p.device
	command := executor.PlatformCommand(q.OS, q.Action, q.Name)
	const limit = 256 << 10
	if q.Protocol == domain.ProtocolADBTLS {
		identity, e := m.adbIdentity(p.ctx, d)
		if e != nil || !current() {
			return failed, nil
		}
		conn, e := adbclient.DialTLS(p.ctx, adbclient.Config{Address: d.Address, Port: d.Port, Identity: identity, Expected: &adbclient.HostKey{Algorithm: d.HostKeyAlgorithm, Fingerprint: d.HostKeyFingerprint}, Timeout: m.exec.Timeout()})
		if e != nil {
			return failed, nil
		}
		defer conn.Close()
		m.attach(p.running, conn)
		if !current() {
			return failed, nil
		}
		raw, e := conn.RunLimited(p.ctx, command, limit)
		if e != nil {
			return failed, nil
		}
		return executor.ParsePlatform(q.OS, q.Action, raw), nil
	}
	signer, e := m.signer(p.ctx, d)
	if e != nil || !current() {
		return failed, nil
	}
	conn, e := sshclient.Dial(p.ctx, sshclient.Config{Address: d.Address, Port: d.Port, Username: d.Username, Signer: signer, Timeout: m.exec.Timeout(), Expected: &sshclient.HostKey{Algorithm: d.HostKeyAlgorithm, Fingerprint: d.HostKeyFingerprint}})
	if e != nil {
		p.sshStatus = executor.DialStatus(e)
		return failed, nil
	}
	defer conn.Close()
	m.attach(p.running, conn)
	stop := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
	defer stop()
	if !current() || d.SSHProfile == domain.SSHProfileOpenWrt && !conn.IsDropbear() {
		return failed, nil
	}
	p.sshStatus = domain.ReachabilityOnline
	if q.Action == "list" || q.Action == "download" {
		// These platforms have no writable configuration registration. Fail
		// closed if the device was reclassified with prior protected paths.
		registered, e := m.store.RegisteredFiles(id)
		if e != nil || len(registered) != 0 {
			return failed, nil
		}
		c, e := conn.SFTP()
		if e != nil {
			return executor.PlatformReading{Outcome: "unavailable"}, nil
		}
		defer c.Close()
		if !current() {
			return failed, nil
		}
		// A server rooted at a filesystem/drive root is not a home scope.
		home, e := c.RealPath(".")
		if e != nil || home == "/" || !path.IsAbs(home) || path.Clean(home) != home || strings.Contains(home, "\\") || (len(home) == 3 && home[2] == ':') {
			return executor.PlatformReading{Outcome: "blocked"}, nil
		}
		if q.Action == "download" {
			target := path.Join(home, q.Dir, q.Name)
			if real, e := c.RealPath(target); e != nil || real != target {
				return executor.PlatformReading{Outcome: "blocked"}, nil
			}
		}
		files := transfer.Run(p.ctx, c, q.files(), nil, nil)
		for i, f := range files.Entries {
			if !portableName(f.Name) {
				files.Entries[i].Kind = "blocked"
			}
		}
		return executor.PlatformReading{Outcome: files.Outcome, Files: &files}, nil
	}
	raw, e := conn.RunLimited(p.ctx, command, nil, limit)
	if e != nil {
		return failed, nil
	}
	out = executor.ParsePlatform(q.OS, q.Action, raw)
	if q.Action == "inspect" && out.Outcome == "ok" && current() {
		if c, e := conn.SFTP(); e == nil {
			if _, e := c.RealPath("."); e == nil {
				out.Tools = append(out.Tools, "SFTP")
			}
			_ = c.Close()
		}
	}
	return out, nil
}
