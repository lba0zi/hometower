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

func TestOwnerDirectories(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	target.server.EnableSFTP()
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	id := managedDevice(t, c, target)
	base := "/api/local/devices/" + id
	v := c.mustGet(base, 200)["inspection"].(map[string]any)["version"]
	request := func(api, action string, args map[string]any, status int) map[string]any {
		t.Helper()
		args["action"] = action
		args["version"] = v
		return c.mustPost(base+"/"+api, args, status)
	}
	dirs := func(action string, args map[string]any) []any {
		return request("directories", action, args, 200)["directories"].([]any)
	}
	for _, path := range []string{"/", "/home", "/proc", "/config/../home", "/missing", "/config/.ssh", "relative"} {
		request("directories", "add", map[string]any{"path": path}, 400)
	}
	read := dirs("add", map[string]any{"path": "/config"})[0].(map[string]any)["id"]
	request("sftp", "list", map[string]any{"rootId": "/config"}, 409)
	request("sftp", "mkdir", map[string]any{"rootId": read, "name": "work"}, 409)
	request("sftp", "list", map[string]any{"rootId": read, "dir": ".."}, 400)
	if request("sftp", "list", map[string]any{"rootId": read}, 200)["outcome"] != "ok" {
		t.Fatal("read")
	}
	dirs("remove", map[string]any{"id": read})
	add := func() any {
		return dirs("add", map[string]any{"path": "/config", "writable": true})[0].(map[string]any)["id"]
	}
	rw := add()
	request("sftp", "list", map[string]any{"rootId": read}, 409)
	q := map[string]any{"rootId": rw, "name": "example.conf", "data": "YWJj"}
	q["confirm"] = request("sftp", "upload", q, 200)["token"]
	dirs("remove", map[string]any{"id": rw})
	q["rootId"] = add()
	request("sftp", "upload", q, 409)
	delete(q, "confirm")
	q["confirm"] = request("sftp", "upload", q, 200)["token"]
	if r := request("sftp", "upload", q, 200); r["outcome"] != "ok" {
		t.Fatal(r)
	}
	if request("sftp", "open", map[string]any{"name": "example.conf", "rootId": q["rootId"]}, 200)["data"] != "YWJj" {
		t.Fatal("missing file")
	}
	if request("sftp", "open", map[string]any{"name": "example.conf"}, 200)["outcome"] == "ok" {
		t.Fatal("wrong boundary")
	}

	open := map[string]any{"rootId": q["rootId"], "name": "example.conf"}
	original := request("sftp", "open", open, 200)
	edit := map[string]any{"rootId": q["rootId"], "name": "example.conf", "base": original["base"], "data": "ZGVm"}
	preview := request("sftp", "edit", edit, 200)
	if preview["outcome"] != "preview" {
		t.Fatal(preview)
	}
	edit["confirm"] = preview["token"]
	if r := request("sftp", "edit", edit, 200); r["outcome"] != "ok" {
		t.Fatal(r)
	}
	if request("sftp", "open", open, 200)["data"] != "ZGVm" {
		t.Fatal("edit failed")
	}
	versions := request("sftp", "versions", map[string]any{"rootId": q["rootId"]}, 200)["versions"].([]any)
	restore := map[string]any{"rootId": q["rootId"], "name": "example.conf", "backup": versions[0].(map[string]any)["id"]}
	restore["confirm"] = request("sftp", "restore", restore, 200)["token"]
	if request("sftp", "restore", restore, 200)["outcome"] != "ok" || request("sftp", "open", open, 200)["data"] != "YWJj" {
		t.Fatal("restore failed")
	}
}
