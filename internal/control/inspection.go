package control

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
)

// The token serializes SSH samples for one device. All other fields except
// pool are protected by Manager.mu. Network and keyring I/O never hold it.
type inspectionLane struct {
	alertFailed           bool
	files                 fileTicket
	terminal              *terminalSession
	terminalTicket        terminalTicket
	contact               contactEvidence
	preview               servicePreview
	processes             map[string]executor.Process
	processExpiry         time.Time
	historyFailed         bool
	token                 chan struct{}
	pool                  executor.InspectionPool
	endpoint              endpoint
	cache                 map[readingKey]reading
	last                  map[readingKey]Observation
	lastAttempt           time.Time
	lastError             domain.ResultCode
	onBattery, lowBattery bool
}

type endpoint struct {
	address, user, algorithm, pin, key, profile string
	port                                        int
	os                                          domain.OSFamily
}

func bindingOf(d domain.OnboardDevice) endpoint {
	return endpoint{d.Address, d.Username, d.HostKeyAlgorithm, d.HostKeyFingerprint, d.KeyRef, d.SSHProfile, d.Port, d.OSFamily}
}

type readingKey struct {
	action         domain.Action
	service, mount string
	root           bool
}

type reading struct {
	at             time.Time
	policy, signer string
	data           map[string]any
}

func (p *plan) key() readingKey {
	return readingKey{p.action, p.service, p.mount, p.includeRoot}
}

func (m *Manager) laneLocked(d domain.OnboardDevice) *inspectionLane {
	l := m.inspections[d.ID]
	if l != nil && l.endpoint != bindingOf(d) {
		m.dropInspectionsLocked(d.ID)
		l = nil
	}
	if l == nil {
		l = &inspectionLane{token: make(chan struct{}, 1), endpoint: bindingOf(d), cache: map[readingKey]reading{}, last: map[readingKey]Observation{}}
		m.inspections[d.ID] = l
	}
	return l
}

func (m *Manager) dropInspectionsLocked(id string) {
	if l := m.inspections[id]; l != nil {
		delete(m.inspections, id)
		l.pool.Close()
	}
	for _, run := range m.active {
		if run.inspectID == id {
			run.cancel()
		}
	}
}

func (m *Manager) clearInspectionsLocked() {
	for id := range m.inspections {
		m.dropInspectionsLocked(id)
	}
}

// Only the already-filtered, typed fields from these three operations may
// enter memory. Never share a CallResult, client identity or approval.
func cloneReading(data map[string]any) map[string]any {
	out := maps.Clone(data)
	if h, ok := data["health"].(domain.SystemHealth); ok {
		var copy domain.SystemHealth
		b, _ := json.Marshal(h)
		_ = json.Unmarshal(b, &copy)
		out["health"] = copy
	}
	if s, ok := data["service"].(map[string]any); ok {
		out["service"] = maps.Clone(s)
	}
	if vs, ok := data["volumes"].([]map[string]any); ok {
		volumes := make([]map[string]any, len(vs))
		for i, v := range vs {
			volumes[i] = maps.Clone(v)
		}
		out["volumes"] = volumes
	}
	return out
}

func (p *plan) cached(now time.Time) (reading, bool) {
	hit, ok := p.lane.cache[p.key()]
	ttl := 30 * time.Second
	if p.action == domain.ActionDiskUsage {
		ttl = 2 * time.Minute
	}
	if p.cacheLimit > 0 {
		ttl = min(ttl, p.cacheLimit)
	}
	if !ok || hit.policy != p.policy || hit.signer != p.signerID || now.Before(hit.at) || now.Sub(hit.at) >= ttl {
		return reading{}, false
	}
	hit.data = cloneReading(hit.data)
	return hit, true
}

// Re-check after waiting, after credential lookup and after a slow probe.
// A pending single-use grant is NEVER consumed a second time here.
func (m *Manager) currentLocked(p *plan, approved bool) bool {
	if m.stop || p.ctx.Err() != nil || m.inspections[p.device.ID] != p.lane {
		return false
	}
	version, err := m.store.PolicyVersion()
	if err != nil || p.policy != version {
		return false
	}
	d, err := m.store.Device(p.device.ID)
	if err != nil || d.Paused || !d.Adoption.Executable() || bindingOf(d) != p.lane.endpoint || deviceProtocol(d) != domain.ProtocolSSH {
		return false
	}
	pol, err := m.devicePolicyLocked(d.ID)
	if err != nil || !slices.Equal(pol.AllowedMounts, p.devicePolicy.AllowedMounts) || !slices.Equal(pol.AllowedServices, p.devicePolicy.AllowedServices) {
		return false
	}
	if p.owner {
		s, err := m.store.Inspection(d.ID)
		return err == nil && p.revision == s.Revision
	}
	c, err := m.store.Client(p.client.ID)
	if err != nil || c.Paused || c.Revoked {
		return false
	}
	g, err := m.store.Grant(c.ID, d.ID)
	if err != nil {
		return false
	}
	now := m.clock()
	if p.action == domain.ActionDirectory {
		r, ok := g.Rule(p.action, "")
		if g.Revoked || !ok || p.directoryID == "" || p.directoryID != r.RootID || !serviceAllowed(d) {
			return false
		}
		if _, ok := m.fileRoot(d, r.RootID); !ok {
			return false
		}
	}
	mode := g.ReadMode(p.action, p.service, now)
	if p.countedVersion != "" {
		r, ok := g.Rule(p.action, p.service)
		if !ok || g.Revoked || !g.Allows(p.action) || g.PolicyVersion != p.countedVersion || r.Mode != domain.AccessLimited {
			return false
		}
		// This invocation already reserved a slot, possibly the last one.
		mode = domain.AccessPermanent
	} else if mode == domain.AccessLimited {
		return false
	}
	if mode == domain.AccessDeny || (mode == domain.AccessAsk && !approved) {
		return false
	}
	if p.includeRoot {
		disk := g.ReadMode(domain.ActionDiskUsage, "", now)
		if disk != domain.AccessPermanent && disk != domain.AccessTimed {
			return false
		}
	}
	return true
}

func inspectionRefused(res domain.CallResult) domain.CallResult {
	res.OK, res.Cached, res.Data, res.SampledAtUnixMS = false, false, nil, 0
	res.ResultCode, res.Decision = domain.ResultDeniedPolicyChanged, domain.AuditDecisionBlocked
	res.Message = "inspection canceled or permissions changed"
	return res
}

func (m *Manager) runInspection(p *plan, res domain.CallResult, startID string, started time.Time) domain.CallResult {
	ctx, cancel := context.WithTimeout(p.ctx, m.exec.Timeout())
	defer cancel()
	p.ctx = ctx
	select {
	case p.lane.token <- struct{}{}:
		defer func() { <-p.lane.token }()
		m.mu.Lock()
		current := m.currentLocked(p, res.Approval != nil)
		m.mu.Unlock()
		if current {
			res = m.execute(p, res)
		} else {
			res = inspectionRefused(res)
		}
	case <-ctx.Done():
		res = inspectionRefused(res)
		if ctx.Err() == context.DeadlineExceeded {
			res.ResultCode, res.Decision = domain.ResultError, domain.AuditDecisionFailed
			res.Message = "the inspection timed out in the queue before dispatch"
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	if res.OK && !m.currentLocked(p, res.Approval != nil) {
		res = inspectionRefused(res)
	}
	if res.OK && res.Approval != nil {
		res.Decision = domain.AuditDecisionApproved
	}
	if res.OK && !res.Cached {
		res.SampledAtUnixMS = now.UnixMilli()
		if h, ok := res.Data["health"].(domain.SystemHealth); ok {
			h.SampledAtUnixMS = res.SampledAtUnixMS
			res.Data["health"] = h
		}
	}
	note := res.Message
	if res.Cached {
		note = "recent inspection reused; no remote command"
	}
	clientCode := p.client.Code
	if p.owner {
		clientCode = "operator"
		if p.scheduled {
			note = "scheduled inspection. " + note
		} else {
			note = "manual inspection. " + note
		}
	}
	err := m.store.FinalizeAudit(domain.AuditEvent{ID: startID, Time: now, ClientCode: clientCode, DeviceCode: p.device.Code,
		Action: string(p.action), Decision: res.Decision, ResultCode: res.ResultCode, RequestID: res.RequestID,
		PolicyVersion: p.policy, DurationMS: time.Since(started).Milliseconds(), Note: note})
	res.AuditWritten = err == nil
	if err != nil {
		res = inspectionRefused(res)
		res.Message, res.ResultCode = "the inspection could not be audited", domain.ResultAuditUnavailable
	}
	if res.AuditWritten && !res.Cached && p.ctx.Err() != context.Canceled && m.inspections[p.device.ID] == p.lane && !m.stop {
		p.recordContact(now)
		if p.owner && serviceAllowed(p.device) {
			m.observeAlerts(p, res, now.UnixMilli())
		}
	}
	if p.owner && res.OK && !res.Cached && res.AuditWritten {
		if values := resourceValues(res.Data); len(values) > 0 {
			p.lane.historyFailed = m.store.RecordResources(p.device.ID, now, values) != nil
		}
	}
	if !res.Cached {
		// A failed live query must not leave an old success behind. A
		// single-use call neither consumes nor publishes a cached answer.
		// Invalidate other projections of the same probe too (root
		// visibility, or one mount vs the full set). Never serve an
		// unrelated old success after losing the pinned connection.
		if !res.OK && res.ResultCode != domain.ResultNotFound {
			clear(p.lane.cache)
		} else {
			maps.DeleteFunc(p.lane.cache, func(k readingKey, old reading) bool {
				return (k.action == p.action && k.service == p.service) ||
					old.policy != p.policy || now.Sub(old.at) >= 2*time.Minute
			})
		}
		if res.OK && res.Approval == nil && !p.action.Diagnostic() {
			if len(p.lane.cache) >= 64 {
				clear(p.lane.cache)
			}
			p.lane.cache[p.key()] = reading{now, p.policy, p.signerID, cloneReading(res.Data)}
		}
	}
	return res
}
