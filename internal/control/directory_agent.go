package control

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/transfer"
)

// Called only by runInspection, which holds the device lane and rechecks
// policy on completion. Never forward arguments into the owner file API.
func (m *Manager) listAgentRoot(p *plan, target executor.Target, h executor.Hooks, res domain.CallResult) domain.CallResult {
	fail := func() domain.CallResult {
		return m.failExec(res, errors.New("directory unavailable"), "directory unavailable")
	}
	conn, e := sshclient.Dial(p.ctx, sshclient.Config{Address: target.Address, Port: target.Port, Username: target.Username, Signer: target.Signer, Timeout: m.exec.Timeout(), Expected: &target.Expected})
	if e != nil {
		p.sshStatus = executor.DialStatus(e)
		return fail()
	}
	defer conn.Close()
	h.OnConn(conn)
	stop := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
	defer stop()
	if target.SSHProfile == domain.SSHProfileOpenWrt && !conn.IsDropbear() {
		return fail()
	}
	p.sshStatus = domain.ReachabilityOnline
	client, e := conn.SFTP()
	if e != nil {
		return fail()
	}
	defer client.Close()
	m.mu.Lock()
	root, ok := m.fileRoot(p.device, p.directoryID)
	current := ok && root.ID != "" && m.currentLocked(p, res.Approval != nil)
	m.mu.Unlock()
	if !current {
		return inspectionRefused(res)
	}
	registered, e := m.store.RegisteredFiles(p.device.ID)
	if e != nil {
		return fail()
	}
	paths := make([]string, 0, len(registered))
	for _, file := range registered {
		paths = append(paths, file.Path)
	}
	root.Writable = false
	result := transfer.RunAt(p.ctx, client, transfer.Request{Action: "list", RootID: p.directoryID}, paths, func(transfer.Stamp) bool { return false }, root, nil)
	if result.Outcome != "ok" {
		return fail()
	}
	rows := []map[string]any{}
	for _, entry := range result.Entries {
		if (entry.Kind != "file" && entry.Kind != "folder") || !audit.SafeDirectoryName(entry.Name) {
			continue
		}
		if len(rows) == 100 {
			result.Limited = true
			break
		}
		rows = append(rows, map[string]any{"name": entry.Name, "kind": entry.Kind})
	}
	res.OK = true
	res.Decision = domain.AuditDecisionAutoAllowed
	res.ResultCode = domain.ResultOK
	res.Data = map[string]any{"entries": rows, "limited": result.Limited}
	return res
}

// Removing a root immediately drops it from every agent-facing capability
// list. Re-registering even the same path generates a new random ID.
func (m *Manager) effectiveGrant(d domain.OnboardDevice, g domain.AgentGrant, pol domain.DevicePolicy, now time.Time) domain.AgentGrant {
	g = g.Effective(pol, now)
	g.Actions = slices.DeleteFunc(g.Actions, func(a domain.Action) bool {
		if !a.FileProposal() {
			return false
		}
		r, _ := g.Rule(a, "")
		root, ok := m.fileRoot(d, r.RootID)
		return !ok || !root.Writable || r.RootID == ""
	})
	if g.Allows(domain.ActionDirectory) {
		r, _ := g.Rule(domain.ActionDirectory, "")
		if _, ok := m.fileRoot(d, r.RootID); !ok || r.RootID == "" {
			g.Actions = slices.DeleteFunc(g.Actions, func(a domain.Action) bool { return a == domain.ActionDirectory })
		}
	}
	return g
}
