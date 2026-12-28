package acceptance

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/lba0zi/hometower/internal/keyring"
)

func TestOwnerServiceAPI(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	id := managedDevice(t, c, target)
	c.whitelist(id, nil, []string{"example.service", "sshd.service"})
	cid, token := c.newClient("Read")
	c.grant(cid, id, "service_health")
	base := "/api/local/devices/" + id
	path := base + "/services"
	v := c.mustGet(base, 200)["inspection"].(map[string]any)["version"]
	const list = "env LC_ALL=C SYSTEMD_COLORS=0 systemctl list-units --type=service --all --plain --no-pager --no-legend --full"
	const query = "env LC_ALL=C systemctl show --no-pager --property=Id,LoadState,ActiveState -- example.service"
	const restart = "env LC_ALL=C systemctl --no-ask-password restart -- example.service"
	target.server.SetOutput(list, "example.service loaded active running private text\nmalformed\nother.timer loaded active waiting\n")
	target.server.SetOutput(query, "Id=example.service\nLoadState=loaded\nActiveState=active\n")
	target.server.SetOutput(restart, "")
	req, _ := http.NewRequest(http.MethodPost, c.base+path, bytes.NewBufferString("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-HomeTower-CSRF", c.token)
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatal("agent reached management route", resp.StatusCode)
	}
	rows := c.mustPost(path, map[string]any{"version": v, "action": "list"}, 200)["rows"].([]any)
	if len(rows) != 1 || len(rows[0].(map[string]any)) != 2 {
		t.Fatal(rows)
	}
	data := map[string]any{"version": v, "action": "restart", "name": "example.service"}
	preview := c.mustPost(path, data, 200)
	if preview["outcome"] != "preview" || target.server.ExecCountFor(restart) != 0 {
		t.Fatal(preview)
	}
	data["confirm"] = preview["token"]
	if r := c.mustPost(path, data, 200); r["outcome"] != "verified" {
		t.Fatal(r)
	}
	c.mustPost(path, data, 409)
	if target.server.ExecCountFor(restart) != 1 {
		t.Fatal("replayed service change")
	}
}
