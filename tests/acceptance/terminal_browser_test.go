package acceptance

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/webui"
)

// Opt in after make build. Both the HTTP and SSH endpoints are disposable loopback fixtures.
func TestTerminalBrowser(t *testing.T) {
	if os.Getenv("HT_BROWSER_TEST") != "1" {
		t.Skip("requires Playwright and Chromium")
	}
	if !webui.Built() {
		t.Fatal("build web assets first")
	}
	for _, mode := range []string{"pty", "line"} {
		t.Run(mode, func(t *testing.T) {
			target, _ := newIsolatedSSH(t)
			if mode == "line" {
				target.server.DenyPTY()
			}
			c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
			defer c.stop()
			managedDevice(t, c, target)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "node", "../scripts/terminal-browser.mjs", c.base, mode)
			out, err := cmd.CombinedOutput()
			t.Log(string(out))
			if err != nil {
				t.Fatal(err)
			}
			events, err := c.ledger.AuditEvents(100)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(events)
			if err != nil || strings.Contains(string(raw), "HT_ECHO_SAMPLE") {
				t.Fatal("audit content check failed")
			}
			sessions := 0
			for _, e := range events {
				if e.Action == "ssh_terminal" {
					sessions++
				}
			}
			if sessions != 2 {
				t.Fatalf("expected two audited sessions, got %d", sessions)
			}
		})
	}
}
