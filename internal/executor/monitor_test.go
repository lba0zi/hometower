package executor

import (
	"strings"
	"testing"
)

func TestMonitorLogs(t *testing.T) {
	lines := cleanLogs(strings.Repeat("x\n", 100) + "\x1b[31merror\x1b[0m\nwarn\napi_key: abc\nBEGIN TEST PRIVATE KEY\nabc\nEND TEST PRIVATE KEY\nhello")
	if len(lines) != 100 || lines[93].Text != "error" || lines[93].Level != "error" || lines[94].Level != "warn" || lines[99].Text != "hello" {
		t.Fatal(lines)
	}
	for _, l := range lines[95:99] {
		if l.Text != "[•••]" {
			t.Fatal("leak")
		}
	}
}
func TestMonitorIdentity(t *testing.T) {
	s := "00000000-0000-0000-0000-000000000001\n1000\nyes\n1 1000 S 5 1 init\n2 0 R 5 2 user\n3 1000 S 5 3 sshd\n4 1000 S 5 4 bad;cmd\n5 1000 S 5 5 worker\n6 1001 R 5 6 other\n"
	for _, allow := range []bool{true, false} {
		rows, err := parseProcesses(s, allow)
		if err != nil || len(rows) != 6 {
			t.Fatal(err)
		}
		for _, p := range rows {
			if p.Mutable() != (allow && p.PID == 5) {
				t.Fatal(p)
			}
		}
	}
	if _, err := parseProcesses("bad"+s, true); err == nil {
		t.Fatal("bad boot")
	}
}
