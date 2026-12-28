package acceptance

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/agentclient"
	"github.com/lba0zi/hometower/internal/keyring"
)

func TestMCPDefaultCopy(t *testing.T) {
	keys := keyring.NewMemory()
	c := startM2Console(t, t.TempDir(), keys, m2Options{})
	defer c.stop()
	const path = "/api/local/clients/default"
	list := func() []any { return c.mustGet("/api/local/clients", http.StatusOK)["clients"].([]any) }
	if len(list()) != 0 || len(keys.Refs()) != 0 {
		t.Fatal("page view has side effects")
	}
	c.mustPost(path, map[string]any{"allowDiscoveryRead": true}, http.StatusBadRequest)
	keys.SetLocked(true)
	c.mustPost(path, struct{}{}, http.StatusServiceUnavailable)
	keys.SetLocked(false)
	a := c.mustPost(path, struct{}{}, http.StatusOK)
	b := c.mustPost(path, struct{}{}, http.StatusOK)
	if len(list()) != 1 || list()[0].(map[string]any)["defaultConnection"] != true || !reflect.DeepEqual(a, b) {
		t.Fatal("unstable default")
	}
	id := stringOf(t, a["client"].(map[string]any), "id")
	token, err := agentclient.ReadCredential(context.Background(), keys, id, c.base)
	if err != nil {
		t.Fatal(err)
	}
	info := c.mustGet("/api/local/clients/"+id+"/instructions", http.StatusOK)
	if !reflect.DeepEqual(info, a["instructions"]) {
		t.Fatal("config and panel disagree")
	}
	raw, _ := json.Marshal(a)
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), "--token-file") || strings.Contains(string(raw), "/path/to/") {
		t.Fatal("unexpected secret or placeholder")
	}
	var cfg map[string]any
	if json.Unmarshal([]byte(stringOf(t, info, "configText")), &cfg) != nil || !reflect.DeepEqual(cfg, info["config"]) {
		t.Fatal("copied JSON is invalid")
	}
	args := cfg["mcpServers"].(map[string]any)["hometower"].(map[string]any)["args"]
	if !reflect.DeepEqual(args, []any{"--mode", "local", "--server", c.base, "--keyring-client", id}) {
		t.Fatal("wrong adapter arguments")
	}
	receipt := func() any { return c.mustGet("/api/local/clients/"+id+"/self-check", http.StatusOK)["lastVerifiedAt"] }
	if receipt() != nil || receipt() != nil {
		t.Fatal("console checks must not impersonate an agent")
	}
	if code := c.callCode(token, "connection_check", nil); code != "ok" {
		t.Fatal(code)
	}
	if receipt() == nil {
		t.Fatal("missing agent receipt")
	}
	other, _ := c.newClient("Other")
	if c.mustGet("/api/local/clients/"+other+"/self-check", 200)["lastVerifiedAt"] != nil {
		t.Fatal("another client inherited the receipt")
	}
	c.mustPost("/api/local/clients/"+id+"/pause", struct{}{}, http.StatusOK)
	c.mustPost(path, struct{}{}, http.StatusConflict)
	c.mustPost("/api/local/clients/"+id+"/revoke", struct{}{}, http.StatusOK)
	if len(keys.Refs()) != 0 {
		t.Fatal("revoke did not retire the credential")
	}
}
