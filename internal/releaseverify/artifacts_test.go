package releaseverify

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
 var Commit = "unknown"
 `)
	main := `package main
 import "` + module + `/internal/buildinfo"
 func main() { println(buildinfo.Version, buildinfo.Stage, buildinfo.Commit) }
 `
	writeFile(t, dir, "cmd/hometower-mcp/main.go", main)
	writeFile(t, dir, "cmd/hometowerd/main.go", main)
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("git", "init", "-q", "--template=")
	run("git", "add", ".")
	run("git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.com",
		"-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
	commit := run("git", "rev-parse", "HEAD")
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("GOOS", "darwin")
	t.Setenv("GOARCH", "amd64")
	t.Setenv("GOWORK", "off")

	path := filepath.Join(t.TempDir(), "fixture")
	prefix := module + "/internal/buildinfo."
	build := func(program, displayCommit string) []byte {
		t.Helper()
		run("go", "build", "-trimpath", "-ldflags",
			"-w -X "+prefix+"Version=2.3.4-rc.1 -X "+prefix+"Stage=v2.3.4-rc.1 -X "+prefix+"Commit="+displayCommit,
			"-o", path, "./cmd/"+program)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	data := build("hometower-mcp", commit)
	for _, tc := range []struct {
		program, version, os, arch string
		ok                         bool
	}{
		{"hometower-mcp", "v2.3.4-rc.1", "darwin", "amd64", true},
		{"hometower-mcp", "v2.3.5-rc.1", "darwin", "amd64", false},
		{"hometower-mcp", "v2.3.4-rc.1", "linux", "amd64", false},
		{"hometower-mcp", "v2.3.4-rc.1", "darwin", "arm64", false},
		{"hometowerd", "v2.3.4-rc.1", "darwin", "amd64", false},
	} {
		if _, err := binaryIdentity(data, tc.program, tc.version, commit, tc.os, tc.arch); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if _, err := openExecutable(bytes.NewReader(data), "darwin", "arm64"); err == nil {
		t.Fatal("an amd64 Mach-O header passed as arm64")
	}
	if _, err := binaryIdentity(data, "hometower-mcp", "v2.3.4-rc.1", strings.Repeat("0", 40), "darwin", "amd64"); err == nil || !strings.Contains(err.Error(), "vcs.revision") {
		t.Fatalf("accepted the wrong VCS commit: %v", err)
	}

	wrong := build("hometowerd", strings.Repeat("0", 40))
	info, err := buildinfo.Read(bytes.NewReader(wrong))
	if err != nil {
		t.Fatal(err)
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" && setting.Value != commit {
			t.Fatalf("fixture changed vcs.revision to %q", setting.Value)
		}
	}
	dist := t.TempDir()
	writeReleaseWithWrongCommit(t, dist, wrong)
	if _, err := Verify(dist, "v2.3.4-rc.1", commit); err == nil || !strings.Contains(err.Error(), "/hometowerd: Commit is") {
		t.Fatalf("wrong display commit with regenerated checksums: %v", err)
	}
}

func writeReleaseWithWrongCommit(t *testing.T, dist string, executable []byte) {
	t.Helper()
	const archiveRoot = "hometower-v2.3.4-rc.1-darwin-amd64"
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tarball := tar.NewWriter(gz)
	for _, name := range []string{"hometowerd", "hometower-mcp", "LICENSE", "NOTICE", notices, "README.md", "README.zh-CN.md", "docs/assets/hometower-lockup-dark.svg", "docs/assets/hometower-lockup-light.svg"} {
		contents := []byte("fixture")
		mode := int64(0o644)
		if strings.HasPrefix(name, "hometower") {
			contents, mode = executable, 0o755
		}
		if err := tarball.WriteHeader(&tar.Header{Name: archiveRoot + "/" + name, Mode: mode, Size: int64(len(contents))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarball.Write(contents); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarball.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"hometower-v2.3.4-rc.1-sbom.cdx.json": fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"hometower","version":"2.3.4-rc.1"}},"components":[{"name":"Go standard library","version":%q,"scope":"required","properties":[{"name":"hometower:kind","value":"go-stdlib"}]}]}`, runtime.Version()),
	}
	for _, target := range targets {
		files["hometower-v2.3.4-rc.1-"+target.os+"-"+target.arch+target.ext] = "fixture"
	}
	files[archiveRoot+".tar.gz"] = archive.String()
	var sums strings.Builder
	for name, data := range files {
		writeFile(t, dist, name, data)
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256([]byte(data)), name)
	}
	writeFile(t, dist, checksums, sums.String())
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
