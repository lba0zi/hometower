package control

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/policy"
	"github.com/lba0zi/hometower/internal/store"
)

type Observation struct {
	Action          domain.Action     `json:"action"`
	Service         string            `json:"service,omitempty"`
	SampledAtUnixMS int64             `json:"sampledAtUnixMs,omitempty"`
	Cached          bool              `json:"cached"`
	ResultCode      domain.ResultCode `json:"resultCode"`
	Data            map[string]any    `json:"data,omitempty"`
}

type InspectionView struct {
	Alerts        *Alerts                   `json:"alerts,omitempty"`
	Reachability  domain.Reachability       `json:"reachability"`
	HistoryFailed bool                      `json:"historyFailed,omitempty"`
	Settings      domain.InspectionSettings `json:"settings"`
	Version       string                    `json:"version"`
	NextAt        time.Time                 `json:"nextAt,omitzero"`
	LastAttempt   time.Time                 `json:"lastAttempt,omitzero"`
	LastError     domain.ResultCode         `json:"lastError,omitempty"`
	Observations  []Observation             `json:"observations"`
	Running       bool                      `json:"running"`
	Stopped       bool                      `json:"stopped"`
	OnBattery     bool                      `json:"onBattery"`
	LowBattery    bool                      `json:"lowBattery"`
	BackingOff    bool                      `json:"backingOff"`
}

func supportsInspection(d domain.OnboardDevice) bool {
	return d.Adoption.Executable() && deviceProtocol(d) == domain.ProtocolSSH &&
		(healthCapable(d) || d.OSFamily == domain.OSFamilyMacOS || d.OSFamily == domain.OSFamilyWindows)
}

// Presets and bounds belong to the controller. Manual is the only default.
// Seconds not applicable to this device or selection are always zero.
func normalizeInspection(d domain.OnboardDevice, pol domain.DevicePolicy, in domain.InspectionSettings) (domain.InspectionSettings, error) {
	if !supportsInspection(d) || (in.Disk && len(pol.AllowedMounts) == 0) ||
		policy.ValidateServices(in.Services) != nil || len(in.Services) != len(dedupe(in.Services)) {
		return in, ErrInvalidInput
	}
	in.Services = append([]string{}, in.Services...)
	for _, svc := range in.Services {
		if !pol.AllowsService(svc) {
			return in, ErrInvalidInput
		}
	}
	switch in.Mode {
	case "manual":
		in.SystemSeconds, in.DiskSeconds, in.ServiceSeconds = 0, 0, 0
	case "eco":
		in.SystemSeconds, in.DiskSeconds, in.ServiceSeconds = 1800, 3600, 1800
	case "balanced":
		in.SystemSeconds, in.DiskSeconds, in.ServiceSeconds = 300, 1800, 600
	case "realtime":
		in.SystemSeconds, in.DiskSeconds, in.ServiceSeconds = 30, 300, 60
	case "custom":
		for _, n := range []int{in.SystemSeconds, in.DiskSeconds, in.ServiceSeconds} {
			if n != 0 && (n < 30 || n > 86400) {
				return in, ErrInvalidInput
			}
		}
		if (healthCapable(d) && in.SystemSeconds == 0) || (in.Disk && in.DiskSeconds == 0) || (len(in.Services) > 0 && in.ServiceSeconds == 0) {
			return in, ErrInvalidInput
		}
	default:
		return in, ErrInvalidInput
	}
	if !healthCapable(d) {
		in.SystemSeconds = 0
	}
	if !in.Disk {
		in.DiskSeconds = 0
	}
	if len(in.Services) == 0 {
		in.ServiceSeconds = 0
	}
	if in.Mode != "manual" && in.SystemSeconds+in.DiskSeconds+in.ServiceSeconds == 0 {
		return in, ErrInvalidInput
	}
	return in, nil
}

func inspectionDue(s domain.InspectionSchedule) time.Time {
	if s.Settings.Mode == "manual" || s.LowBattery {
		return time.Time{}
	}
	first := firstDeadline(s.NextSystem, s.NextDisk, s.NextService)
	if first.IsZero() || first.After(s.NotBefore) {
		return first
	}
	return s.NotBefore
}

func firstDeadline(times ...time.Time) time.Time {
	var first time.Time
	for _, at := range times {
		if !at.IsZero() && (first.IsZero() || at.Before(first)) {
			first = at
		}
	}
	return first
}

func later(now time.Time, seconds int) time.Time {
	if seconds == 0 {
		return time.Time{}
	}
	return now.Add(time.Duration(seconds) * time.Second)
}

// Keep the last known power constraint when a device cannot report a
// reading. An explicit refresh can lift the hold after the device charges.
func updatePower(s *domain.InspectionSchedule, data map[string]any) {
	h, ok := data["health"].(domain.SystemHealth)
	if !ok || h.OnBattery == nil {
		return
	}
	s.OnBattery = *h.OnBattery
	if !s.OnBattery {
		s.LowBattery = false
	} else if h.BatteryPercent != nil {
		s.LowBattery = *h.BatteryPercent < 20
	}
}

func (m *Manager) Inspection(id string) (*InspectionView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.store.Device(id)
	if err != nil || !supportsInspection(d) {
		return nil, ErrDeviceNotFound
	}
	s, err := m.store.Inspection(id)
	if err != nil {
		return nil, err
	}
	view := m.inspectionViewLocked(d, s)
	view.Version = s.Revision + ":" + m.policyVersion()
	for i := range view.Observations {
		view.Observations[i].Data = cloneReading(view.Observations[i].Data)
	}
	return view, nil
}

// Observation data is borrowed under m.mu. Project or clone it before unlocking.
func (m *Manager) inspectionViewLocked(d domain.OnboardDevice, s domain.InspectionSchedule) *InspectionView {
	id := d.ID
	view := &InspectionView{Reachability: m.reachabilityLocked(d, s), Settings: s.Settings, Running: m.rounds[id],
		Stopped: d.Paused || m.stop, OnBattery: s.OnBattery, LowBattery: s.LowBattery, BackingOff: s.Backoff > 0, Observations: []Observation{}}
	if view.Stopped {
		return view
	}
	if serviceAllowed(d) {
		view.Alerts = m.alertsLocked(d)
	}
	view.NextAt = inspectionDue(s)
	if l := m.inspections[id]; l != nil && l.endpoint == bindingOf(d) {
		if view.Alerts != nil && l.alertFailed {
			view.Alerts.Error = true
		}
		view.HistoryFailed = l.historyFailed
		view.LastAttempt, view.LastError = l.lastAttempt, l.lastError
		if s.Revision == "" {
			view.OnBattery, view.LowBattery = l.onBattery, l.lowBattery
		}
		appendOne := func(k readingKey) {
			if v, ok := l.last[k]; ok {
				view.Observations = append(view.Observations, v)
			}
		}
		appendOne(readingKey{action: domain.ActionSystemHealth})
		if s.Settings.Disk {
			appendOne(readingKey{action: domain.ActionDiskUsage})
		}
		for _, svc := range s.Settings.Services {
			appendOne(readingKey{action: domain.ActionServiceHealth, service: svc})
		}
	}
	return view
}

func (m *Manager) SetInspection(id, version string, in domain.InspectionSettings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.store.Device(id)
	if err != nil || !supportsInspection(d) {
		return ErrDeviceNotFound
	}
	s, err := m.store.Inspection(id)
	if err != nil {
		return err
	}
	if version != s.Revision+":"+m.policyVersion() {
		return ErrPolicyChanged
	}
	if in.Mode != "manual" && (d.Paused || m.stop) {
		return ErrPolicyChanged
	}
	pol, err := m.devicePolicyLocked(id)
	if err != nil {
		return err
	}
	cfg, err := normalizeInspection(d, pol, in)
	if err != nil {
		return err
	}
	now := m.clock()
	s.Revision, s.Settings = m.newID(), cfg
	s.NextSystem, s.NextDisk, s.NextService = later(now, cfg.SystemSeconds), later(now, cfg.DiskSeconds), later(now, cfg.ServiceSeconds)
	// When disk or service checks start sooner, sample power in that
	// first round before issuing any other commands.
	if cfg.SystemSeconds > 0 {
		s.NextSystem = firstDeadline(s.NextSystem, s.NextDisk, s.NextService)
	}
	// A manual refresh on an unconfigured device has no persistent row.
	// Carry its power state into the operator's first opt-in.
	if l := m.inspections[id]; l != nil && l.endpoint == bindingOf(d) && l.onBattery {
		s.OnBattery, s.LowBattery = true, l.lowBattery
		s.NotBefore = later(l.lastAttempt, 1800)
	}
	// Changing the interval alone cannot lift a low-battery hold.
	s.Backoff = 0
	if !s.OnBattery {
		s.NotBefore = time.Time{}
	}
	event := domain.AuditEvent{ID: "aud-" + m.newID(), Time: now, DeviceCode: d.Code, ClientCode: "operator", Action: "inspection_settings",
		Decision: domain.AuditDecisionAutoAllowed, ResultCode: domain.ResultOK, PolicyVersion: m.policyVersion(),
		Note: fmt.Sprintf("mode=%s system=%ds disk=%ds services=%ds count=%d", cfg.Mode, cfg.SystemSeconds, cfg.DiskSeconds, cfg.ServiceSeconds, len(cfg.Services))}
	if err = m.store.SaveInspection(d, s, event); err != nil {
		if errors.Is(err, store.ErrAuditWrite) {
			return ErrAuditUnavailable
		}
		return err
	}
	m.dropInspectionsLocked(id)
	return nil
}

// Each action goes through the same dispatch, pin, keyring, projection,
// audit and interrupt path as an Agent. This entry is management-only and
// never borrows an Agent identity, grant or single-use approval.
func (m *Manager) ownerSample(ctx context.Context, s domain.InspectionSchedule, key readingKey, manual bool) (domain.CallResult, error) {
	m.mu.Lock()
	if ctx.Err() != nil {
		m.mu.Unlock()
		return domain.CallResult{}, ctx.Err()
	}
	if m.stop {
		m.mu.Unlock()
		return domain.CallResult{}, ErrEmergencyStopEngaged
	}
	d, err := m.store.Device(s.DeviceID)
	if err != nil || !supportsInspection(d) || d.Paused {
		m.mu.Unlock()
		return domain.CallResult{}, ErrPolicyChanged
	}
	live, err := m.store.Inspection(d.ID)
	if err != nil || live.Revision != s.Revision {
		m.mu.Unlock()
		return domain.CallResult{}, ErrPolicyChanged
	}
	pol, err := m.devicePolicyLocked(d.ID)
	if err != nil {
		m.mu.Unlock()
		return domain.CallResult{}, err
	}
	allowed := false
	switch key.action {
	case domain.ActionSystemHealth:
		allowed = healthCapable(d)
	case domain.ActionDiskUsage:
		allowed = live.Settings.Disk && len(pol.AllowedMounts) > 0
	case domain.ActionServiceHealth:
		allowed = slices.Contains(live.Settings.Services, key.service) && pol.AllowsService(key.service)
	}
	if !allowed {
		m.mu.Unlock()
		return domain.CallResult{}, ErrInvalidInput
	}
	task, _ := ctx.Value(taskContextKey{}).(inspectionTaskContext)
	if task.plan != nil && (!task.plan.matches(m, d, live) || m.tasks.closing) {
		m.mu.Unlock()
		return domain.CallResult{}, ErrPolicyChanged
	}
	p := m.startLocked(ctx, &plan{owner: true, scheduled: !manual || task.plan != nil, fresh: manual, revision: live.Revision, device: d, devicePolicy: pol, action: key.action, service: key.service})
	if key.action == domain.ActionDiskUsage {
		p.cacheLimit = time.Duration(live.Settings.DiskSeconds) * time.Second
	}
	res := domain.CallResult{Action: key.action, ResultCode: domain.ResultError, Decision: domain.AuditDecisionFailed}
	res.RequestID = task.id
	res = m.dispatchLocked(res, d.Code, p, time.Now(), m.clock())
	return res, nil
}

// Begin a single bounded round only if its revision is still current. This
// applies both to an explicit refresh and to a timer fired before an edit.
func (m *Manager) beginRound(id, version string, manual bool) (domain.InspectionSchedule, *inspectionLane, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.store.Inspection(id)
	if err != nil {
		return s, nil, err
	}
	if m.stop {
		return s, nil, ErrEmergencyStopEngaged
	}
	if m.rounds[id] || (manual && version != s.Revision+":"+m.policyVersion()) || (!manual && version != s.Revision) {
		return s, nil, ErrPolicyChanged
	}
	if at := inspectionDue(s); !manual && (at.IsZero() || at.After(m.clock())) {
		return s, nil, ErrPolicyChanged
	}
	d, err := m.store.Device(id)
	if err != nil || !supportsInspection(d) || d.Paused {
		return s, nil, ErrPolicyChanged
	}
	pol, err := m.devicePolicyLocked(id)
	if err != nil {
		return s, nil, err
	}
	expected, err := normalizeInspection(d, pol, s.Settings)
	if err != nil || expected.SystemSeconds != s.Settings.SystemSeconds || expected.DiskSeconds != s.Settings.DiskSeconds || expected.ServiceSeconds != s.Settings.ServiceSeconds {
		return s, nil, ErrInvalidInput
	}
	if !healthCapable(d) && !s.Settings.Disk && len(s.Settings.Services) == 0 {
		return s, nil, ErrInvalidInput
	}
	// Reserve a retry delay before opening SSH. If storage fails while
	// committing the outcome or the server exits mid-round, an overdue
	// device must not be queried again every five seconds.
	if !manual {
		reserved := s
		reserved.NotBefore = later(m.clock(), max(60, s.Backoff))
		if s.Settings.SystemSeconds > 0 {
			reserved.NotBefore = later(m.clock(), max(1800, s.Backoff))
		}
		if err := m.store.AdvanceInspection(reserved); err != nil {
			return s, nil, err
		}
	}
	m.rounds[id] = true
	l := m.laneLocked(d)
	if s.Revision == "" {
		s.OnBattery, s.LowBattery = l.onBattery, l.lowBattery
	}
	return s, l, nil
}

func (m *Manager) RefreshInspection(ctx context.Context, id, version string) error {
	return m.inspectionRound(ctx, id, version, true)
}

func (m *Manager) inspectionRound(parent context.Context, id, version string, manual bool) error {
	return m.inspectionResult(parent, id, version, manual, nil)
}
func (m *Manager) inspectionResult(parent context.Context, id, version string, manual bool, out *domain.ResultCode) error {
	if err := parent.Err(); err != nil {
		return err
	}
	s, l, err := m.beginRound(id, version, manual)
	if err != nil {
		return err
	}
	defer func() { m.mu.Lock(); delete(m.rounds, id); m.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(parent, 24*time.Second)
	defer cancel()
	now := m.clock()
	cfg := s.Settings
	due := func(at time.Time) bool { return manual || (!at.IsZero() && !at.After(now)) }
	system := l.endpoint.os == domain.OSFamilyLinux && (due(s.NextSystem) || s.OnBattery)
	disk := cfg.Disk && due(s.NextDisk)
	services := len(cfg.Services) > 0 && due(s.NextService)
	task, _ := ctx.Value(taskContextKey{}).(inspectionTaskContext)
	if task.plan != nil {
		m.mu.Lock()
		held := m.planHeldLocked(s, l)
		m.mu.Unlock()
		if held {
			return ErrPolicyChanged
		}
	}
	if task.operation != "" {
		system = system && task.operation == string(domain.ActionSystemHealth)
		disk = disk && task.operation == string(domain.ActionDiskUsage)
		services = services && task.operation == string(domain.ActionServiceHealth)
		if !system && !disk && !services {
			return ErrPolicyChanged
		}
	}
	keys := []readingKey{}
	if system {
		keys = append(keys, readingKey{action: domain.ActionSystemHealth})
	}
	if disk {
		keys = append(keys, readingKey{action: domain.ActionDiskUsage})
	}
	if services {
		for _, svc := range cfg.Services {
			keys = append(keys, readingKey{action: domain.ActionServiceHealth, service: svc})
		}
	}
	var failed domain.ResultCode
	for _, k := range keys {
		res, err := m.ownerSample(ctx, s, k, manual)
		if errors.Is(err, context.DeadlineExceeded) {
			failed = domain.ResultError
			break
		}
		if err != nil {
			return err
		}
		m.mu.Lock()
		if m.inspections[id] != l || m.stop {
			m.mu.Unlock()
			return ErrPolicyChanged
		}
		l.lastAttempt = m.clock()
		l.last[k] = Observation{Action: k.action, Service: k.service, SampledAtUnixMS: res.SampledAtUnixMS, Cached: res.Cached, ResultCode: res.ResultCode, Data: res.Data}
		m.mu.Unlock()
		if !res.OK {
			failed = res.ResultCode
			// Avoid repeated login attempts when offline. An absent volume
			// does not prevent service checks on an otherwise reachable host.
			if failed != domain.ResultNotFound {
				break
			}
		}
		updatePower(&s, res.Data)
		if s.LowBattery && (!manual || task.plan != nil) {
			if task.plan != nil && (services || disk) {
				failed = domain.ResultDeniedPolicyChanged
			}
			break
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inspections[id] != l || m.stop {
		return ErrPolicyChanged
	}
	if out != nil {
		*out = failed
	}
	l.lastError = failed
	if s.Revision == "" {
		l.onBattery, l.lowBattery = s.OnBattery, s.LowBattery
		return nil
	} // no row is created by opening or refreshing a device
	now = m.clock()
	s.NotBefore = time.Time{}
	if failed != "" {
		// Start at the shortest enabled interval, at least one minute.
		base := 3600
		for _, seconds := range []int{cfg.SystemSeconds, cfg.DiskSeconds, cfg.ServiceSeconds} {
			if seconds > 0 {
				base = min(base, seconds)
			}
		}
		s.Backoff = min(3600, max(60, base, 2*s.Backoff))
		s.NotBefore = later(now, s.Backoff)
	} else {
		s.Backoff = 0
	}
	if system && task.plan == nil {
		s.NextSystem = later(now, cfg.SystemSeconds)
	}
	if disk && task.plan == nil {
		s.NextDisk = later(now, cfg.DiskSeconds)
	}
	if services && task.plan == nil {
		s.NextService = later(now, cfg.ServiceSeconds)
	}
	if s.OnBattery && s.Backoff < 1800 {
		s.NotBefore = later(now, 1800)
	}
	return m.store.AdvanceInspection(s)
}

// RunInspections belongs only to the local server. It checks local deadlines,
// never discovers hosts or sends wake packets. No backlog is replayed.
func (m *Manager) RunInspections(ctx context.Context) {
	expiry := time.NewTicker(time.Hour)
	defer expiry.Stop()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var workers sync.WaitGroup
	defer func() {
		m.shutdownTasks()
		workers.Wait()
		m.mu.Lock()
		defer m.mu.Unlock()
		m.clearInspectionsLocked()
	}()
	slots := make(chan struct{}, 4)
	for {
		select {
		case <-ctx.Done():
			return
		case <-expiry.C:
			m.pruneHistory()
		case <-ticker.C:
			m.mu.Lock()
			m.pruneReceiptsLocked()
			if ctx.Err() == nil {
				m.tickPlansLocked()
			}
			m.mu.Unlock()
			if m.EmergencyStopActive() {
				continue
			}
			items, err := m.store.ScheduledInspections()
			if err != nil {
				continue
			}
			for _, s := range items {
				at := inspectionDue(s)
				if at.IsZero() || at.After(m.clock()) {
					continue
				}
				select {
				case slots <- struct{}{}:
					workers.Add(1)
					go func() {
						defer workers.Done()
						defer func() { <-slots }()
						_ = m.inspectionRound(ctx, s.DeviceID, s.Revision, false)
					}()
				default:
				}
			}
		}
	}
}
