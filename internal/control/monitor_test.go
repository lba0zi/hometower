package control

import (
	"context"
	"errors"
	"fmt"
	"github.com/lba0zi/hometower/internal/executor"
	"testing"
	"time"
)

func TestMonitorOwner(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	view, _ := m.Inspection(d.ID)
	ctx := context.Background()
	const boot = "00000000-0000-0000-0000-000000000001"
	srv.SetOutput(executor.ProcessListCommand, boot+"\n1000\nyes\n2 0 S 123 1 root\n33 1000 S 3000 97 worker\n")
	query := ServiceRequest{Version: view.Version, Action: "processes"}
	out, err := m.ManageService(ctx, d.ID, query)
	if err != nil || len(out.Processes) != 2 || out.Processes[0].Ref != "" || out.Processes[1].Ref == "" {
		t.Fatal(err, out)
	}
	q := ServiceRequest{Version: view.Version, Action: "terminate", Name: "33"}
	if _, err = m.ManageService(ctx, d.ID, q); err == nil {
		t.Fatal("raw pid")
	}
	q.Name = out.Processes[1].Ref
	check := fmt.Sprintf(executor.ProcessCheckFormat, 33, 1000, boot, "97", "worker", 0)
	send := fmt.Sprintf(executor.ProcessCheckFormat, 33, 1000, boot, "97", "worker", 1)
	srv.SetOutput(check, "preview\n")
	srv.SetOutput(send, "verified\n")
	out, err = m.ManageService(ctx, d.ID, q)
	if err != nil || out.Token == "" || srv.ExecCountFor(send) != 0 {
		t.Fatal(err, out)
	}
	q.Confirm = out.Token
	m.mu.Lock()
	m.inspections[d.ID].preview.expires = time.Time{}
	m.mu.Unlock()
	if _, err = m.ManageService(ctx, d.ID, q); err == nil || srv.ExecCountFor(send) != 0 {
		t.Fatal("expired")
	}
	q.Confirm = ""
	out, _ = m.ManageService(ctx, d.ID, q)
	q.Confirm = out.Token
	out, err = m.ManageService(ctx, d.ID, q)
	if err != nil || out.Outcome != "verified" {
		t.Fatal(err, out)
	}
	if _, err = m.ManageService(ctx, d.ID, q); err == nil || srv.ExecCountFor(send) != 1 {
		t.Fatal("replay")
	}
	db.SetAuditFault(errors.New("offline"))
	if _, err = m.ManageService(ctx, d.ID, query); err == nil || srv.ExecCountFor(executor.ProcessListCommand) != 1 {
		t.Fatal("audit")
	}
}
func TestMonitorLogSources(t *testing.T) {
	for _, router := range []bool{true, false} {
		m, _, srv, d := inspectionTarget(t, router)
		v, _ := m.Inspection(d.ID)
		cmd, data := executor.JournalCommand, "error\npassword=abc\n"
		if router {
			cmd = executor.RouterLogCommand
			data += "HT_LOG_OK\n"
		}
		srv.SetOutput(cmd, data)
		q := ServiceRequest{Version: v.Version, Action: "logs"}
		out, err := m.ManageService(context.Background(), d.ID, q)
		if err != nil || len(out.Logs) != 2 || out.Logs[1].Text != "[•••]" {
			t.Fatal(err, out)
		}
		if _, err = m.EngageEmergencyStop(); err != nil {
			t.Fatal(err)
		}
		if _, err = m.ManageService(context.Background(), d.ID, q); err == nil || srv.ExecCountFor(cmd) != 1 {
			t.Fatal("stop")
		}
	}
}
