package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

const testUnitQuery = "env LC_ALL=C systemctl show --no-pager --property=Id,LoadState,ActiveState -- a.service"
const activeUnit = "Id=a.service\nLoadState=loaded\nActiveState=active\n"
const inactiveUnit = "Id=a.service\nLoadState=loaded\nActiveState=inactive\n"

func TestServiceOwnerLifecycle(t *testing.T) {
	for _, verb := range []string{"start", "stop", "restart"} {
		t.Run(verb, func(t *testing.T) {
			m, db, srv, d := inspectionFixture(t)
			view, _ := m.Inspection(d.ID)
			before, after := activeUnit, activeUnit
			if verb == "start" {
				before = inactiveUnit
			}
			if verb == "stop" {
				after = inactiveUnit
			}
			cmd := "env LC_ALL=C systemctl --no-ask-password " + verb + " -- a.service"
			srv.SetOutput(testUnitQuery, before)
			srv.SetOutput(cmd, "")
			srv.SetDelay(cmd, 100*time.Millisecond)
			q := ServiceRequest{Version: view.Version, Action: verb, Name: "a"}
			preview, err := m.ManageService(t.Context(), d.ID, q)
			if err != nil || preview.Token == "" || srv.ExecCountFor(cmd) != 0 {
				t.Fatal(preview, err)
			}
			q.Confirm = preview.Token
			wrong := q
			wrong.Name = "b"
			if _, err = m.ManageService(t.Context(), d.ID, wrong); err == nil {
				t.Fatal("redirected token")
			}
			done := make(chan ServiceResponse, 1)
			ctx := t.Context()
			go func() { r, _ := m.ManageService(ctx, d.ID, q); done <- r }()
			for limit := time.Now().Add(time.Second); srv.ExecCountFor(cmd) == 0 && time.Now().Before(limit); {
				time.Sleep(time.Millisecond)
			}
			srv.SetOutput(testUnitQuery, after)
			if _, err = m.ManageService(t.Context(), d.ID, q); err == nil {
				t.Fatal("concurrent replay")
			}
			r := <-done
			if r.Outcome != "verified" || srv.ExecCountFor(cmd) != 1 {
				t.Fatal(r, srv.ExecCount())
			}
			if _, err = m.ManageService(t.Context(), d.ID, q); err == nil {
				t.Fatal("replay")
			}
			events, _ := db.AuditEvents(1)
			if len(events) != 1 || events[0].Action != "service_"+verb || events[0].ResultCode != domain.ResultOK {
				t.Fatal(events)
			}
		})
	}
}

func TestServiceGuards(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	_, _, err := m.SetDevicePolicy(d.ID, nil, []string{"a", "sshd.service", "NetworkManager.service", "dropbear"})
	if err != nil {
		t.Fatal(err)
	}
	v, _ := m.Inspection(d.ID)
	q := ServiceRequest{Version: v.Version, Name: "a", Action: "stop"}
	for _, name := range []string{"unknown", "sshd.service", "NetworkManager.service", "dropbear", "../a", "a;id"} {
		bad := q
		bad.Name = name
		if _, err := m.ManageService(t.Context(), d.ID, bad); err == nil {
			t.Fatal(name)
		}
	}
	db.SetAuditFault(errors.New("offline"))
	if _, err := m.ManageService(t.Context(), d.ID, q); err == nil || srv.ExecCount() != 0 {
		t.Fatal("audit bypass")
	}
	db.SetAuditFault(nil)
	srv.SetOutput(testUnitQuery, "Id=sshd.service\nLoadState=loaded\nActiveState=active\n")
	if r, _ := m.ManageService(t.Context(), d.ID, q); r.Token != "" {
		t.Fatal("alias accepted")
	}
	srv.SetOutput(testUnitQuery, activeUnit)
	now := time.Now()
	m.now = func() time.Time { return now }
	preview := func() ServiceRequest {
		out, err := m.ManageService(context.Background(), d.ID, q)
		if err != nil || out.Token == "" {
			t.Fatal(out, err)
		}
		req := q
		req.Confirm = out.Token
		return req
	}
	expire := preview()
	now = now.Add(time.Minute)
	if _, err = m.ManageService(t.Context(), d.ID, expire); err == nil {
		t.Fatal("expired")
	}
	stale := preview()
	srv.SetOutput(testUnitQuery, inactiveUnit)
	if r, _ := m.ManageService(t.Context(), d.ID, stale); r.Outcome != "changed" {
		t.Fatal(r)
	}
	srv.SetOutput(testUnitQuery, activeUnit)
	stopped := preview()
	if _, err = m.EngageEmergencyStop(); err != nil {
		t.Fatal(err)
	}
	if _, err = m.ManageService(t.Context(), d.ID, stopped); err == nil {
		t.Fatal("emergency stop")
	}
	if srv.ExecCountFor("env LC_ALL=C systemctl --no-ask-password stop -- a.service") != 0 {
		t.Fatal("unexpected dispatch")
	}
}

func TestServiceInterruptedDoesNotRetry(t *testing.T) {
	m, _, srv, d := inspectionFixture(t)
	v, _ := m.Inspection(d.ID)
	req := ServiceRequest{Name: "a", Action: "restart", Version: v.Version}
	const cmd = "env LC_ALL=C systemctl --no-ask-password restart -- a.service"
	srv.SetOutput(testUnitQuery, activeUnit)
	srv.SetOutput(cmd, "")
	srv.SetDelay(cmd, 400*time.Millisecond)
	ctx := t.Context()
	preview, err := m.ManageService(ctx, d.ID, req)
	if err != nil || preview.Token == "" {
		t.Fatal(err, preview)
	}
	req.Confirm = preview.Token
	done := make(chan ServiceResponse, 1)
	go func() { r, _ := m.ManageService(ctx, d.ID, req); done <- r }()
	for limit := time.Now().Add(time.Second); srv.ExecCountFor(cmd) == 0 && time.Now().Before(limit); {
		time.Sleep(time.Millisecond)
	}
	if _, err = m.EngageEmergencyStop(); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.Outcome != "unknown" || srv.ExecCountFor(cmd) != 1 {
		t.Fatal(r)
	}
}

func TestServiceDropbear(t *testing.T) {
	m, _, srv, d := inspectionTarget(t, true)
	v, _ := m.Inspection(d.ID)
	const list = `for f in /etc/init.d/*; do [ -f "$f" ] && [ -x "$f" ] && [ ! -L "$f" ] && printf '%s\n' "${f##*/}"; done; true`
	const query = `[ -f /etc/init.d/a ] && [ -x /etc/init.d/a ] || exit 1; command -v jsonfilter >/dev/null || exit 1; data=$(ubus call service list '{"name":"a"}') || exit 1; if [ "$(printf '%s' "$data" | tr -d '[:space:]')" = '{}' ]; then echo '0 false'; exit 0; fi; enabled=0; for f in /etc/rc.d/S[0-9][0-9]a; do [ ! -L "$f" ] || enabled=1; done; echo "$enabled"; printf '%s\n' "$data" | jsonfilter -e '@["a"].instances[*].running'`
	const restart = `f=/etc/init.d/a; [ -f "$f" ] && [ ! -L "$f" ] && [ -x "$f" ] || exit 1; for p in /etc/init.d "$f"; do case "$(stat -c '%u:%a' "$p")" in 0:7[0154][0154]) ;; *) exit 1;; esac; done; exec "$f" restart`
	srv.SetOutput(list, "a\ndropbear\ninvalid/name\n")
	srv.SetOutput(query, "1\ntrue\n")
	srv.SetOutput(restart, "")
	ctx := t.Context()
	if r, err := m.ManageService(ctx, d.ID, ServiceRequest{Version: v.Version, Action: "list"}); err != nil || len(r.Rows) != 2 {
		t.Fatal(r, err)
	}
	req := ServiceRequest{Version: v.Version, Name: "a", Action: "restart"}
	r, err := m.ManageService(ctx, d.ID, req)
	if err != nil || r.Token == "" {
		t.Fatal(r, err)
	}
	req.Confirm = r.Token
	if r, err = m.ManageService(ctx, d.ID, req); err != nil || r.Outcome != "verified" || srv.ExecCountFor(restart) != 1 {
		t.Fatal(r, err)
	}
}
