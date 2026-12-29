package control

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/sshkey"
	"github.com/lba0zi/hometower/internal/store"
	"github.com/lba0zi/hometower/internal/testssh"
)

const sample = `time0 10
cpu0 20 0 0 50 0 0 0 0
time1 11
cpu1 30 0 0 60 0 0 0 0
cores 2
load 1 1 1
MemTotal: 1000
done
`

func inspectionFixture(t *testing.T) (*Manager, *store.Store, *testssh.Server, domain.OnboardDevice) {
	t.Helper()
	return inspectionTarget(t, false)
}
func inspectionTarget(t *testing.T, router bool) (*Manager, *store.Store, *testssh.Server, domain.OnboardDevice) {
	t.Helper()
	return inspectionTargetWithID(t, router, "fixture")
}
func inspectionTargetWithID(t *testing.T, router bool, id string) (*Manager, *store.Store, *testssh.Server, domain.OnboardDevice) {
	t.Helper()
	m, db := newGate(t)
	d := putDevice(t, db, id, domain.AdoptionManaged)
	key, err := sshkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := sshkey.MarshalPrivate(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "authorized_keys")
	if err = os.WriteFile(path, []byte(sshkey.AuthorizedKeyLine(key.Public, sshkey.Comment(d.ID))+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if router {
		d.Username = "root"
		d.SSHProfile = domain.SSHProfileOpenWrt
	}
	srv, err := testssh.New(testssh.Options{OpenWrt: router, AuthorizedKeysPath: path, Username: d.Username})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	d.Address, d.Port = srv.Host()
	pin := sshclient.HostKeyOf(srv.HostKey())
	d.HostKeyAlgorithm, d.HostKeyFingerprint = pin.Algorithm, pin.Fingerprint
	d.OSFamily, d.Protocol, d.KeyRef = domain.OSFamilyLinux, domain.ProtocolSSH, keyring.DeviceRef(d.ID)
	if err := db.SaveDevice(d); err != nil {
		t.Fatal(err)
	}
	if err := m.keyring.Put(context.Background(), d.KeyRef, secret); err != nil {
		t.Fatal(err)
	}
	if _, _, err = m.SetDevicePolicy(d.ID, []string{"/"}, []string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	srv.SetOutput(executor.SystemHealthCommand(false), sample)
	return m, db, srv, d
}

func TestInspectionFirstOptIn(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	view, _ := m.Inspection(d.ID)
	ctx := context.Background()
	srv.SetOutput(executor.SystemHealthCommand(false), sample+"battery 1 12\n")
	if err := m.RefreshInspection(ctx, d.ID, view.Version); err != nil {
		t.Fatal(err)
	}
	view, _ = m.Inspection(d.ID)
	if !view.LowBattery || view.Settings.Mode != "manual" {
		t.Fatal("manual reading was lost")
	}
	cfg := domain.InspectionSettings{Mode: "custom", SystemSeconds: 600, Disk: true, DiskSeconds: 30}
	if err := m.SetInspection(d.ID, view.Version, cfg); err != nil {
		t.Fatal(err)
	}
	s, _ := db.Inspection(d.ID)
	if !s.LowBattery || !inspectionDue(s).IsZero() || s.NextSystem != s.NextDisk {
		t.Fatal("first opt-in must respect power state and check it before other probes", s)
	}
	srv.SetOutput(executor.SystemHealthCommand(false), sample+"battery 0 100\n")
	view, _ = m.Inspection(d.ID)
	if err := m.RefreshInspection(ctx, d.ID, view.Version); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	if err := m.inspectionRound(ctx, d.ID, s.Revision, false); err != nil {
		t.Fatal(err)
	}
	if srv.DiskUsageExecCount() != 2 {
		t.Fatal("short custom cadence reused an expired disk reading")
	}
}

func TestInspectionTimer(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	view, _ := m.Inspection(d.ID)
	if err := m.SetInspection(d.ID, view.Version, domain.InspectionSettings{Mode: "balanced"}); err != nil {
		t.Fatal(err)
	}
	s, _ := db.Inspection(d.ID)
	s.NextSystem = time.Now().Add(-24 * time.Hour)
	if err := db.AdvanceInspection(s); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); m.RunInspections(ctx) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		view, err := m.Inspection(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !view.Running && view.NextAt.After(time.Now()) {
			if srv.ExecCount() != 1 || len(view.Observations) != 1 || view.LastError != "" {
				t.Fatalf("expected exactly one catch-up probe: %+v", view)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("scheduled inspection did not run")
}

func TestAdaptiveSchedule(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	ctx := context.Background()
	view := func() *InspectionView {
		v, err := m.Inspection(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	set := func(mode string) {
		t.Helper()
		err := m.SetInspection(d.ID, view().Version, domain.InspectionSettings{Mode: mode, Disk: true, Services: []string{"a", "b"}})
		if err != nil {
			t.Fatal(err)
		}
	}
	auto := func(want bool) {
		t.Helper()
		s, err := db.Inspection(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err = m.inspectionRound(ctx, d.ID, s.Revision, false); (err == nil) != want {
			t.Fatalf("due %v got %v", want, err)
		}
	}
	if items, err := db.ScheduledInspections(); err != nil || len(items) != 0 {
		t.Fatal(items, err)
	}
	auto(false)
	set("balanced")
	if view().NextAt != now.Add(5*time.Minute) {
		t.Fatal("wrong cadence")
	}
	now = now.Add(299 * time.Second)
	auto(false)
	if srv.Logins() != 0 {
		t.Fatal("early SSH")
	}
	now = now.Add(time.Second)
	auto(true)
	if srv.ExecCount() != 1 {
		t.Fatal("system should run alone")
	}
	now = now.Add(5 * time.Minute)
	auto(true)
	if srv.ServiceExecCount() != 2 || srv.DiskUsageExecCount() != 0 {
		t.Fatal("service interval")
	}
	cmd := executor.SystemHealthCommand(false)
	srv.SetOutput(cmd, sample+"battery 1 20\n")
	now = now.Add(5 * time.Minute)
	auto(true)
	if v := view(); !v.OnBattery || v.LowBattery || !v.NextAt.Equal(now.Add(30*time.Minute)) {
		t.Fatal("battery throttling", v)
	}
	now = now.Add(29 * time.Minute)
	auto(false)
	now = now.Add(time.Minute)
	srv.SetOutput(cmd, sample+"battery 1 19\n")
	n := srv.ExecCount()
	auto(true)
	if v := view(); !v.LowBattery || !v.NextAt.IsZero() || srv.ExecCount() != n+1 {
		t.Fatal("low power did not suppress disk and service queries", v)
	}
	set("realtime")
	now = now.Add(48 * time.Hour)
	auto(false)
	if !view().LowBattery {
		t.Fatal("resave lifted hold")
	}
	srv.SetOutput(cmd, sample+"battery 0 18\n")
	if err := m.RefreshInspection(ctx, d.ID, view().Version); err != nil {
		t.Fatal(err)
	}
	if v := view(); v.OnBattery || v.LowBattery || !v.NextAt.Equal(now.Add(30*time.Second)) {
		t.Fatal("manual charge recovery", v)
	}
	srv.Close()
	for _, seconds := range []int{60, 120, 240} {
		now = view().NextAt
		auto(true)
		v := view()
		if !v.BackingOff || !v.NextAt.Equal(now.Add(time.Duration(seconds)*time.Second)) {
			t.Fatalf("offline %d: %+v", seconds, v)
		}
	}
	if err := srv.Restart(); err != nil {
		t.Fatal(err)
	}
	now = view().NextAt
	auto(true)
	if view().BackingOff {
		t.Fatal("backoff should reset after success")
	}
	d.HostKeyFingerprint = "changed"
	if err := db.SaveDevice(d); err != nil {
		t.Fatal(err)
	}
	if view().Settings.Mode != "manual" {
		t.Fatal("schedule inherited after pin change")
	}
}

func TestInspectionLimitsAndAudit(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	view, _ := m.Inspection(d.ID)
	for _, bad := range []domain.InspectionSettings{
		{Mode: "any"}, {Mode: "custom", SystemSeconds: 86401}, {Mode: "custom", SystemSeconds: 29},
		{Mode: "custom", SystemSeconds: 30, Disk: true}, {Mode: "custom", SystemSeconds: 30, Services: []string{"a"}},
		{Mode: "eco", Services: []string{"a", "a"}}, {Mode: "realtime", Services: []string{"other"}},
	} {
		if !errors.Is(m.SetInspection(d.ID, view.Version, bad), ErrInvalidInput) {
			t.Fatalf("accepted %+v", bad)
		}
	}
	db.SetAuditFault(errors.New("fixture"))
	if err := m.SetInspection(d.ID, view.Version, domain.InspectionSettings{Mode: "eco"}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatal("audit", err)
	}
	if err := m.RefreshInspection(context.Background(), d.ID, view.Version); err != nil {
		t.Fatal(err)
	}
	if v, _ := m.Inspection(d.ID); v.LastError != domain.ResultAuditUnavailable || srv.Logins() != 0 {
		t.Fatal("executed without audit", v)
	}
	db.SetAuditFault(nil)
	if err := m.SetInspection(d.ID, view.Version, domain.InspectionSettings{Mode: "eco"}); err != nil {
		t.Fatal(err)
	}
	s, _ := db.Inspection(d.ID)
	if s.Settings.SystemSeconds != 1800 || s.Settings.DiskSeconds != 0 || s.Settings.ServiceSeconds != 0 {
		t.Fatal(s)
	}
	d.Paused = true
	if err := db.SaveDevice(d); err != nil {
		t.Fatal(err)
	}
	if items, err := db.ScheduledInspections(); err != nil || len(items) != 0 {
		t.Fatal("scheduled paused device")
	}
}

func TestInspectionRevokedInFlight(t *testing.T) {
	m, _, srv, d := inspectionFixture(t)
	c := newClient(t, m)
	a := domain.ActionSystemHealth
	if _, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{a}, &AccessSettings{Rules: []RuleInput{
		readRule(a, "", domain.AccessPermanent, 0),
	}}); err != nil {
		t.Fatal(err)
	}
	cmd := executor.SystemHealthCommand(false)
	srv.SetDelay(cmd, 300*time.Millisecond)
	result := make(chan domain.CallResult, 1)
	go func() { result <- m.Call(t.Context(), c, a, map[string]any{"device_id": d.ID}) }()
	for deadline := time.Now().Add(time.Second); srv.ExecCountFor(cmd) == 0; {
		if time.Now().After(deadline) {
			t.Fatal("probe never started")
		}
		time.Sleep(time.Millisecond)
	}
	if _, _, err := m.RevokeGrant(c.ID, d.ID); err != nil {
		t.Fatal(err)
	}
	r := <-result
	if r.OK || r.Data != nil || !r.AuditWritten || r.ResultCode != domain.ResultDeniedPolicyChanged {
		t.Fatal("released sample after revocation", r)
	}
}

func TestInspectionExpiryAndChangedVisibility(t *testing.T) {
	m, _, srv, d := inspectionFixture(t)
	c := newClient(t, m)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	a := domain.ActionSystemHealth
	disk := domain.ActionDiskUsage
	grant, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{a, disk}, &AccessSettings{Rules: []RuleInput{
		readRule(a, "", domain.AccessPermanent, 0), readRule(disk, "", domain.AccessTimed, 3600),
	}})
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"device_id": d.ID}
	get := func(a domain.Action) domain.CallResult { return m.Call(context.Background(), c, a, args) }
	srv.SetOutput(executor.SystemHealthCommand(true), sample+"root 100 30 70\n")
	if !get(disk).OK || !get(a).OK {
		t.Fatal("initial probes")
	}
	now = now.Add(30 * time.Second)
	if !get(disk).Cached || get(a).Cached {
		t.Fatal("health TTL")
	}
	now = now.Add(90 * time.Second)
	if get(disk).Cached {
		t.Fatal("disk TTL")
	}
	now = grant.UpdatedAt.Add(time.Hour - time.Second)
	if r := get(a); !r.OK || r.Data["health"].(domain.SystemHealth).Root == nil {
		t.Fatal(r)
	}
	now = now.Add(time.Second)
	if r := get(a); !r.OK || r.Cached || r.Data["health"].(domain.SystemHealth).Root != nil {
		t.Fatal("root leaked through cache", r)
	}
	if get(disk).OK {
		t.Fatal("timed disk permission expired")
	}
}
