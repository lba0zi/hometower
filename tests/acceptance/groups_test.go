package acceptance

import (
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/keyring"
)

func TestLocalDeviceGroup(t *testing.T) {
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	const path = "/api/local/device-groups"
	type object = map[string]any
	targets := []object{}
	for _, port := range []int{2223, 2224} {
		d := deviceOf(t, c.mustPost("/api/local/devices", object{"alias": "twin", "address": "127.0.0.1", "port": port, "username": "operator"}, 201))
		targets = append(targets, object{"id": d["id"], "alias": "twin", "group": ""})
	}
	c.mustPost(path, object{"targets": targets}, 400)
	c.mustPost(path, object{"targets": targets, "group": strings.Repeat("a", 81)}, 400)
	c.mustPost(path, object{"targets": []object{targets[0], targets[0]}, "group": "lab"}, 400)
	body := object{"targets": targets, "group": "lab"}
	targets[1]["group"] = "changed"
	c.mustPost(path, body, 409)
	targets[1]["group"] = ""
	if c.mustPost(path, body, 200)["changed"] != float64(2) {
		t.Fatal("expected two changes")
	}
	c.mustPost(path, body, 409)
	for _, target := range targets {
		d, err := c.ledger.Device(target["id"].(string))
		if err != nil || d.Group != "lab" || d.Adoption != "pending_verify" || d.KeyRef != "" {
			t.Fatal("invalid device", err)
		}
		target["group"] = "lab"
	}
	if c.mustPost(path, body, 200)["changed"] != float64(0) {
		t.Fatal("unexpected change")
	}
	rows, err := c.ledger.AuditEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range rows {
		if e.Action == "device_metadata" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("audit count %d", count)
	}
	c.mustPost(path, object{"targets": targets, "group": ""}, 200)
}
