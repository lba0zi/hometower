package control

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTerminal(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	v, _ := m.Inspection(d.ID)
	before := srv.Logins()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ticket, e := m.TerminalPreview(d.ID, v.Version)
	if e != nil || srv.Logins() != before {
		t.Fatal("preview")
	}
	q := TerminalRequest{Action: "open", Token: ticket.Token, Version: v.Version, Rows: 24, Cols: 80}
	frames := make(chan TerminalFrame, 10)
	done := make(chan string, 1)
	go func() { done <- m.Terminal(ctx, d.ID, q, func(f TerminalFrame) error { frames <- f; return nil }) }()
	next := func() TerminalFrame {
		t.Helper()
		select {
		case f := <-frames:
			return f
		case s := <-done:
			t.Fatal(s)
		case <-ctx.Done():
			t.Fatal("timeout")
		}
		return TerminalFrame{}
	}
	f := next()
	if f.State != "ready" || f.Token == "" {
		t.Fatal("open")
	}
	if string(next().Data) != "HT-TEST> " {
		t.Fatal("prompt")
	}
	in := TerminalRequest{Action: "input", Token: q.Token, Data: []byte("secret_sample")}
	if m.TerminalInput(d.ID, in) == nil {
		t.Fatal("used preview as session")
	}
	in.Token = f.Token
	if m.TerminalInput(d.ID, in) != nil || string(next().Data) != string(in.Data) {
		t.Fatal("input")
	}
	if m.TerminalInput(d.ID, TerminalRequest{Action: "resize", Token: f.Token, Rows: 45, Cols: 100}) != nil {
		t.Fatal("resize")
	}
	if _, e = m.EngageEmergencyStop(); e != nil {
		t.Fatal(e)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("stop")
	}
	if m.TerminalInput(d.ID, in) == nil {
		t.Fatal("late input")
	}
	events, _ := db.AuditEvents(100)
	found := false
	for _, ev := range events {
		if ev.Action == "ssh_terminal" {
			found = true
		}
		if strings.Contains(ev.Note, "secret_sample") || strings.Contains(ev.Note, f.Token) {
			t.Fatal("audit leak")
		}
	}
	if !found {
		t.Fatal("missing audit")
	}
}
func TestTerminalGuards(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	v, _ := m.Inspection(d.ID)
	before := srv.Logins()
	if _, e := m.TerminalPreview(d.ID, "wrong"); e == nil {
		t.Fatal("version")
	}
	ticket, _ := m.TerminalPreview(d.ID, v.Version)
	q := TerminalRequest{Action: "open", Token: ticket.Token, Version: v.Version, Rows: 24, Cols: 80}
	m.inspections[d.ID].terminalTicket.expires = time.Time{}
	if m.Terminal(context.Background(), d.ID, q, nil) != "denied" {
		t.Fatal("expired")
	}
	db.SetAuditFault(errors.New("offline"))
	if _, e := m.TerminalPreview(d.ID, v.Version); e == nil || srv.Logins() != before {
		t.Fatal("audit")
	}
}

func TestTerminalLineMode(t *testing.T) {
	m, _, server, d := inspectionFixture(t)
	server.DenyPTY()
	v, _ := m.Inspection(d.ID)
	ticket, _ := m.TerminalPreview(d.ID, v.Version)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	q := TerminalRequest{Action: "open", Token: ticket.Token, Version: v.Version, Rows: 24, Cols: 80}
	var session string
	var echoed bool
	var out string
	state := m.Terminal(ctx, d.ID, q, func(f TerminalFrame) error {
		switch f.State {
		case "ready":
			if !f.Line {
				t.Error("expected line mode")
			}
			session = f.Token
			return m.TerminalInput(d.ID, TerminalRequest{Action: "input", Token: session, Data: []byte("echo 中文\n")})
		case "output":
			out += string(f.Data)
			if strings.Contains(out, "echo 中文\n") {
				echoed = true
				return m.TerminalInput(d.ID, TerminalRequest{Action: "close", Token: session})
			}
		}
		return nil
	})
	if state != "closed" || !echoed || ctx.Err() != nil {
		t.Fatal("line mode failed", state)
	}
	if m.Terminal(ctx, d.ID, q, nil) != "denied" {
		t.Fatal("replayed open")
	}
}
