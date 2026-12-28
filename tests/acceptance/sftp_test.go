package acceptance

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/lba0zi/hometower/internal/keyring"
)

func TestOwnerSFTPAPI(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	target.server.EnableSFTP()
	id := managedDevice(t, c, target)
	c.whitelist(id, nil, []string{"example.service", "sshd.service"})
	cid, token := c.newClient("Read")
	c.grant(cid, id, "service_health")
	base := "/api/local/devices/" + id
	path := base + "/sftp"
	v := c.mustGet(base, 200)["inspection"].(map[string]any)["version"]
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

	c.mustPost(path, map[string]any{"version": v, "action": "list", "dir": ".."}, 400)
	q := map[string]any{"version": v, "action": "mkdir", "name": "work"}
	ticket := c.mustPost(path, q, 200)
	if ticket["outcome"] != "preview" {
		t.Fatal("no preview")
	}
	list := map[string]any{"version": v, "action": "list"}
	q["confirm"] = ticket["token"]
	if c.mustPost(path, q, 200)["outcome"] != "ok" {
		t.Fatal("mkdir")
	}
	c.mustPost(path, q, 409)
	if r := c.mustPost(path, list, 200); r["entries"].([]any)[0].(map[string]any)["name"] != "work" {
		t.Fatal("listing")
	}
}
