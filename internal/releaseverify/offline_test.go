package releaseverify

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHostBundleRefusesUntrustedPackage(t *testing.T) {
	ext := ".tar.gz"
	if runtime.GOOS == "windows" {
		ext = ".zip"
	}
	file := filepath.Join(t.TempDir(), "hometower-v0.2.0-"+runtime.GOOS+"-"+runtime.GOARCH+ext)
	if e := os.WriteFile(file, []byte("tampered package"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := HostBundle(file, strings.Repeat("0", 64)); e == nil || !strings.Contains(e.Error(), "SHA-256") {
		t.Fatal(e)
	}
	if _, _, _, e := HostBundle(file, ""); e == nil {
		t.Fatal("missing digest accepted")
	}
	if _, _, _, e := HostBundle(file+".extra", strings.Repeat("0", 64)); e == nil {
		t.Fatal("renamed archive accepted")
	}
}
