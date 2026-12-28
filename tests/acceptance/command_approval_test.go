package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/server"
)

func TestCommandApprovalLifecycle(t *testing.T) {
	for _, scenario := range []string{"concurrent", "regrant", "restart"} {
		t.Run(scenario, func(t *testing.T) {
			dir, keys := t.TempDir(), keyring.NewMemory()
			target, _ := newIsolatedSSH(t)
			c := startM2Console(t, dir, keys, m2Options{})
			defer func() {
				if c != nil {
					c.stop()
				}
			}()
			id := managedDevice(t, c, target)
			cid, token := c.newClient("Runner")
			const op = "command_run"
			const cmd = "uname -m"
			target.server.SetOutput(cmd, "fixture-arch\n")
			c.grant(cid, id, op)
			base := "/api/local/devices/" + id
			version := c.mustGet(base, 200)["inspection"].(map[string]any)["version"]
			c.mustPost(base+"/commands", map[string]any{"action": "add", "id": "arch", "text": cmd, "version": version}, 200)
			args := map[string]any{"device_id": id, "command_id": "arch"}
			approve := func() string {
				delete(args, "approval_request_id")
				if got := c.callCode(token, op, args); got != string(domain.ResultApprovalPending) {
					t.Fatal(got)
				}
				rid := c.pendingRequest(cid, id, "arch")
				c.approve(rid)
				args["approval_request_id"] = rid
				return rid
			}
			rid := approve()
			switch scenario {
			case "concurrent":
				payload, err := json.Marshal(map[string]any{"name": op, "arguments": args})
				if err != nil {
					t.Fatal(err)
				}
				const n = 8
				start := make(chan struct{})
				results := make(chan string, n)
				var ready sync.WaitGroup
				ready.Add(n)
				for range n {
					req, err := http.NewRequest(http.MethodPost, c.base+"/api/agent/call", bytes.NewReader(payload))
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set(server.ClientTokenHeader, token)
					go func() {
						ready.Done()
						<-start
						resp, err := c.client.Do(req)
						if err != nil {
							results <- err.Error()
							return
						}
						defer resp.Body.Close()
						var out struct{ ResultCode string }
						if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != 200 {
							results <- fmt.Sprint(resp.StatusCode, err)
							return
						}
						results <- out.ResultCode
					}()
				}
				ready.Wait()
				close(start)
				counts := map[string]int{}
				for range n {
					counts[<-results]++
				}
				if counts["ok"] != 1 || counts[string(domain.ResultDeniedApprovalReplay)] != n-1 {
					t.Fatal(counts)
				}
			case "regrant":
				c.mustPost("/api/local/grants/revoke", map[string]any{"clientId": cid, "deviceId": id}, 200)
				c.grant(cid, id, op)
			case "restart":
				c.stop()
				c = nil
				c = startM2Console(t, dir, keys, m2Options{})
			}
			if scenario != "concurrent" {
				got := c.callCode(token, op, args)
				t.Log("old approval", got)
				want := domain.ResultDeniedPolicyChanged
				if scenario == "restart" {
					want = domain.ResultDeniedApprovalDenied
				}
				if got != string(want) {
					t.Fatal(got)
				}
				if target.server.ExecCountFor(cmd) != 0 {
					t.Fatal("stale approval executed")
				}
				rid = approve()
				if got := c.callCode(token, op, args); got != "ok" {
					t.Fatal("fresh approval", got)
				}
			}
			if target.server.ExecCountFor(cmd) != 1 {
				t.Fatal("expected one execution")
			}
			events, err := c.ledger.AuditEvents(100)
			if err != nil {
				t.Fatal(err)
			}
			successes := 0
			for _, ev := range events {
				if ev.Action == op && ev.ResultCode == domain.ResultOK {
					if ev.RequestID != rid {
						t.Fatal("audit approval mismatch")
					}
					successes++
				}
			}
			if successes != 1 {
				t.Fatal("successful audit count", successes)
			}
		})
	}
}
