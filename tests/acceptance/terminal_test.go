package acceptance

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/lba0zi/hometower/internal/keyring"
)

func TestOwnerTerminalAPI(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()

	id := managedDevice(t, c, target)
	c.whitelist(id, nil, []string{"example.service", "sshd.service"})
	cid, token := c.newClient("Read")
	c.grant(cid, id, "service_health")
	base := "/api/local/devices/" + id
	path := base + "/terminal"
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

	ticket := c.mustPost(path, map[string]any{"version": v, "action": "preview"}, 200)
	if ticket["state"] != "preview" || ticket["token"] == "" {
		t.Fatal("preview")
	}
	c.mustPost(path, map[string]any{"action": "input", "token": ticket["token"], "data": "QQ=="}, 409)
}
