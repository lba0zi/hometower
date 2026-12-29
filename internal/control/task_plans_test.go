package control

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// The simulated Linux server rejects links in any path component. Resolve
// only the host's temporary root, never paths supplied by the client.
func planFixtureRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func nextPlan(t *testing.T, m *Manager) TaskPlan {
	t.Helper()
	rows, e := m.TaskPlans()
	if e != nil || len(rows) != 1 || rows[0].Versions != nil || rows[0].Bindings != nil {
		t.Fatal(rows, e)
	}
	return rows[0]
}
func tickPlan(m *Manager) {
	m.mu.Lock()
	m.tickPlansLocked()
	m.mu.Unlock()
	m.tasks.workers.Wait()
}

func TestPlanReadOnlyScheduling(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	view, _ := m.Inspection(d.ID)
	r := TaskRequest{Action: "schedule", Operation: "system_health", Order: []string{d.ID}, Versions: map[string]string{d.ID: view.Version}, Minutes: 1440, Parallel: 1}
	for _, op := range []string{"command_run", "config_update", "disk_usage", "service_health", "other"} {
		bad := r
		bad.Operation = op
		if _, err := m.UpdateTasks(bad); err == nil {
			t.Fatal("accepted operation", op)
		}
	}
	bad := r
	bad.Minutes = 4
	if _, err := m.UpdateTasks(bad); err == nil {
		t.Fatal("interval too short")
	}
	db.SetAuditFault(errors.New("audit offline"))
	if _, err := m.UpdateTasks(r); err == nil {
		t.Fatal("accepted unaudited plan")
	}
	db.SetAuditFault(nil)
	id, e := m.UpdateTasks(r)
	if e != nil {
		t.Fatal(e)
	}
	r.Order[0] = "mutated"
	r.Versions[d.ID] = "mutated"
	p := nextPlan(t, m)
	if !p.Next.Equal(now.Add(24*time.Hour)) || p.Order[0] != d.ID {
		t.Fatal(p)
	}
	if _, e = m.UpdateTasks(TaskRequest{Action: "pause", ID: id, Revision: p.Revision}); e != nil {
		t.Fatal(e)
	}
	if _, e = m.UpdateTasks(TaskRequest{Action: "resume", ID: id, Revision: p.Revision}); e == nil {
		t.Fatal("stale action accepted")
	}
	now = now.Add(24 * time.Hour)
	tickPlan(m)
	p = nextPlan(t, m)
	if !p.Paused || srv.ExecCount() != 0 {
		t.Fatal("ran paused plan")
	}
	if _, e = m.UpdateTasks(TaskRequest{Action: "resume", ID: id, Revision: p.Revision}); e != nil {
		t.Fatal(e)
	}
	now = now.Add(24 * time.Hour)
	// Restart with no memory of the selected targets or deadlines.
	m.tasks.plans = nil
	tickPlan(m)
	tickPlan(m)
	history, e := m.Tasks()
	if e != nil || len(history) != 1 || history[0].State != "success" || history[0].PlanID != id || srv.ExecCount() != 1 {
		t.Fatal(history, e, srv.ExecCount())
	}
	p = nextPlan(t, m)
	if p.Skipped != 1 || !p.Next.Equal(now.Add(24*time.Hour)) {
		t.Fatal(p)
	}
	now = now.Add(72*time.Hour + time.Minute)
	tickPlan(m)
	if p = nextPlan(t, m); p.Skipped != 4 || srv.ExecCount() != 1 {
		t.Fatal("replayed missed deadlines", p)
	}
	now = p.Next
	if _, e = db.BumpPolicyVersion(); e != nil {
		t.Fatal(e)
	}
	tickPlan(m)
	if p = nextPlan(t, m); !p.Stale || !p.Paused || srv.ExecCount() != 1 {
		t.Fatal("ran stale plan", p)
	}
	if _, e = m.UpdateTasks(TaskRequest{Action: "remove", ID: id, Revision: p.Revision}); e != nil {
		t.Fatal(e)
	}
	m.tasks.plans = nil
	if rows, e := m.TaskPlans(); e != nil || len(rows) != 0 {
		t.Fatal(rows, e)
	}
}
func TestPlanOnceAndPowerHold(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	view, _ := m.Inspection(d.ID)
	r := TaskRequest{Action: "schedule", Operation: "system_health", Order: []string{d.ID}, Versions: map[string]string{d.ID: view.Version}, StartAt: now.Add(time.Minute).UnixMilli(), Parallel: 1}
	if _, e := m.UpdateTasks(r); e != nil {
		t.Fatal(e)
	}
	m.laneLocked(d).lowBattery = true
	now = now.Add(time.Minute)
	tickPlan(m)
	if srv.ExecCount() != 0 {
		t.Fatal("ignored battery hold")
	}
	m.laneLocked(d).lowBattery = false
	tickPlan(m)
	m.tasks.plans = nil
	tickPlan(m)
	if srv.ExecCount() != 1 || !nextPlan(t, m).Paused {
		t.Fatal("one-off replayed")
	}
	s, e := db.Inspection(d.ID)
	if e != nil || s.Settings.Mode != "manual" || !s.NextSystem.IsZero() {
		t.Fatal(s, e)
	}
	if _, e := m.UpdateTasks(TaskRequest{Action: "resume", ID: nextPlan(t, m).ID, Revision: nextPlan(t, m).Revision}); e == nil {
		t.Fatal("resumed completed one-off")
	}
	if e := os.WriteFile(db.Path()+".plans", []byte("[{}]"), 0600); e != nil {
		t.Fatal(e)
	}
	m.tasks.plans = nil
	tickPlan(m)
	if _, e := m.TaskPlans(); e == nil {
		t.Fatal("invalid plan accepted")
	}
}
func TestPlanStopAndScope(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	view, _ := m.Inspection(d.ID)
	r := TaskRequest{Action: "schedule", Operation: string(domain.ActionSystemHealth), Order: []string{d.ID}, Versions: map[string]string{d.ID: view.Version}, Minutes: 5, Parallel: 1}
	if _, e := m.UpdateTasks(r); e != nil {
		t.Fatal(e)
	}
	m.stop = true
	now = now.Add(5 * time.Minute)
	tickPlan(m)
	if srv.ExecCount() != 0 {
		t.Fatal("ignored stop")
	}
	m.stop = false
	d.KeyRef = "other"
	if e := db.SaveDevice(d); e != nil {
		t.Fatal(e)
	}
	tickPlan(m)
	if !nextPlan(t, m).Stale || srv.ExecCount() != 0 {
		t.Fatal("ignored binding change")
	}
}

func TestPlanAuthorizedReadOnlyCommands(t *testing.T) {
	m, _, srv, d := inspectionFixture(t)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	view, _ := m.Inspection(d.ID)
	add := func(text string) RegisteredCommand {
		t.Helper()
		if _, e := m.Commands(t.Context(), d.ID, CommandRequest{Action: "add", ID: "sample", Text: text, Version: view.Version}); e != nil {
			t.Fatal(e)
		}
		c, _ := m.lookupCommand(d, "sample")
		return c
	}
	remove := func(c RegisteredCommand) {
		if _, e := m.Commands(t.Context(), d.ID, CommandRequest{Action: "remove", ID: c.ID, Revision: c.Revision, Version: view.Version}); e != nil {
			t.Fatal(e)
		}
	}
	r := TaskRequest{Action: "schedule", Operation: planCommand, Order: []string{d.ID}, Versions: map[string]string{d.ID: view.Version}, Minutes: 5, Parallel: 1, Ref: "sample", Confirm: d.Code + " sample"}
	unsupported := add("/usr/bin/uptime -x")
	r.Registration, r.Exact = unsupported.Revision, unsupported.Text
	if _, e := m.UpdateTasks(r); e == nil {
		t.Fatal("accepted unlisted command")
	}
	remove(unsupported)
	c := add("/usr/bin/uptime")
	srv.SetOutput(c.Text, "read-only sample")
	r.Registration, r.Exact = c.Revision, c.Text
	bad := r
	bad.Confirm = ""
	if _, e := m.UpdateTasks(bad); e == nil {
		t.Fatal("missing explicit consent")
	}
	bad = r
	bad.Action = "inspect"
	if _, e := m.UpdateTasks(bad); e == nil {
		t.Fatal("immediate dispatch via plan")
	}
	if _, e := m.UpdateTasks(r); e != nil {
		t.Fatal(e)
	}
	now = now.Add(5 * time.Minute)
	tickPlan(m)
	if srv.ExecCount() != 1 || len(m.tasks.history) != 1 || m.tasks.history[0].State != "success" {
		t.Fatal(srv.ExecCount(), m.tasks.history)
	}
	remove(c)
	add(c.Text)
	now = now.Add(5 * time.Minute)
	tickPlan(m)
	if srv.ExecCount() != 1 || !nextPlan(t, m).Stale {
		t.Fatal("registration reuse inherited old schedule")
	}
}

func TestPlanRegisteredFileLocalSnapshot(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	root := planFixtureRoot(t)
	srv.SetFileRoot(root)
	content := "private fixture data\n"
	if e := os.WriteFile(filepath.Join(root, "example.txt"), []byte(content), 0600); e != nil {
		t.Fatal(e)
	}
	f, _, e := m.RegisterFile(d.ID, "/fixture/example.txt", "Example")
	if e != nil {
		t.Fatal(e)
	}
	view, _ := m.Inspection(d.ID)
	r := TaskRequest{Action: "schedule", Operation: planBackup, Order: []string{d.ID}, Versions: map[string]string{d.ID: view.Version}, Minutes: 10080, Parallel: 1, Ref: f.Ref, Confirm: d.Code + " " + f.Ref}
	if _, e = m.UpdateTasks(r); e != nil {
		t.Fatal(e)
	}
	now = now.Add(7 * 24 * time.Hour)
	tickPlan(m)
	if srv.ExecCount() != 1 || len(m.tasks.history) != 1 || m.tasks.history[0].State != "success" {
		t.Fatal(srv.ExecCount(), m.tasks.history)
	}
	raw, e := os.ReadFile(db.Path() + ".plans")
	if e != nil || bytes.Contains(raw, []byte("private fixture")) || bytes.Contains(raw, []byte("example.txt")) {
		t.Fatal("file contents or path exposed")
	}
	m.tasks.plans = nil
	p := nextPlan(t, m)
	if p.Latest == "" || len(p.Sealed) != 0 || p.Pin != "" {
		t.Fatal("snapshot metadata invalid")
	}
	data, e := m.ReadTaskSnapshot(t.Context(), p.ID, p.Revision)
	if e != nil || string(data) != content || srv.ExecCount() != 1 {
		t.Fatal(e, string(data))
	}
	m.tasks.plans[0].Sealed[0] ^= 1
	if _, e = m.ReadTaskSnapshot(t.Context(), p.ID, p.Revision); e == nil {
		t.Fatal("tampered snapshot accepted")
	}
	m.tasks.plans = nil
	if _, e = m.DeleteRegisteredFile(d.ID, f.Ref); e != nil {
		t.Fatal(e)
	}
	if _, e = m.ReadTaskSnapshot(t.Context(), p.ID, p.Revision); e == nil {
		t.Fatal("deleted reference retained access")
	}
	now = now.Add(7 * 24 * time.Hour)
	tickPlan(m)
	if srv.ExecCount() != 1 || !nextPlan(t, m).Stale {
		t.Fatal("deregistered file read")
	}
}
