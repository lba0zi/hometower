package releaseverify

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyChecksumsRejectsDifferentFileSets(t *testing.T) {
	for _, tc := range []struct {
		name, extra, sums string
		ok                bool
	}{
		{"exact", "", "correct", true},
		{"stale archive", "hometower-v1.2.2-linux-amd64.tar.gz", "correct", false},
		{"duplicate checksum", "", "duplicate", false},
		{"unlisted archive", "", "missing", false},
		{"wrong digest", "", "wrong", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			artifact := "hometower-v1.2.3-linux-amd64.tar.gz"
			content := []byte("synthetic archive")
			line := fmt.Sprintf("%x  %s\n", sha256.Sum256(content), artifact)
			sum := map[string]string{"correct": line, "duplicate": line + line, "missing": "", "wrong": strings.Repeat("0", 64) + "  " + artifact + "\n"}[tc.sums]
			writeFile(t, dir, artifact, string(content))
			writeFile(t, dir, checksums, sum)
			if tc.extra != "" {
				writeFile(t, dir, tc.extra, "stale")
			}
			if err := verifyChecksums(dir, []string{checksums, artifact}); (err == nil) != tc.ok {
				t.Fatalf("verifyChecksums: %v", err)
			}
		})
	}
}

func TestBinaryIdentityReadsNonNativeGoStrings(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "go.mod", "module "+module+"\n\ngo 1.26.0\n")
	writeFile(t, dir, "internal/buildinfo/info.go", `package buildinfo
 var Version = "development"
 var Stage = "development"
 `)
	writeFile(t, dir, "cmd/hometower-mcp/main.go", `package main
 import "`+module+`/internal/buildinfo"
 func main() { println(buildinfo.Version, buildinfo.Stage) }
 `)
	path := filepath.Join(dir, "fixture")
	prefix := module + "/internal/buildinfo."
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-w -X "+prefix+"Version=2.3.4-rc.1 -X "+prefix+"Stage=v2.3.4-rc.1", "-o", path, "./cmd/hometower-mcp")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=darwin", "GOARCH=arm64", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v: %s", err, out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		program, version, os, arch string
		ok                         bool
	}{
		{"hometower-mcp", "v2.3.4-rc.1", "darwin", "arm64", true},
		{"hometower-mcp", "v2.3.5-rc.1", "darwin", "arm64", false},
		{"hometower-mcp", "v2.3.4-rc.1", "linux", "amd64", false},
		{"hometower-mcp", "v2.3.4-rc.1", "darwin", "amd64", false},
		{"hometowerd", "v2.3.4-rc.1", "darwin", "arm64", false},
	} {
		if _, err := binaryIdentity(data, tc.program, tc.version, tc.os, tc.arch); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if _, err := openExecutable(bytes.NewReader(data), "darwin", "amd64"); err == nil {
		t.Fatal("an arm64 Mach-O header passed as amd64")
	}
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
