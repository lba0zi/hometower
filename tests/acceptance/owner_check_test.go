package acceptance

import (
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/ownercheck"
	"github.com/lba0zi/hometower/internal/server"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestOwnerVerification(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "codes")
	codes, e := ownercheck.Generate(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Setenv("HOMETOWER_OWNER_CODES", dir)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	stop := func() { c.mustPost("/api/local/emergency-stop", map[string]any{}, http.StatusOK) }
	reset := func(code string, want int) {
		req, e := http.NewRequest(http.MethodPost, c.base+"/api/local/emergency-stop/reset", strings.NewReader("{}"))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(server.CSRFHeader, c.token)
		req.Header.Set("X-HomeTower-Owner-Code", code)
		resp, e := c.client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("reset: %d, want %d", resp.StatusCode, want)
		}
	}
	stop()
	reset("", 428)
	reset("invalid", 403)
	reset(codes[0], 200)
	stop()
	reset(codes[0], 403)
	reset(codes[1], 200)
}
