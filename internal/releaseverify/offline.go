package releaseverify

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// HostBundle checks a caller-pinned digest before parsing the archive. The
// same private snapshot feeds the release workflow's closed entry allowlist
// and both executable identity checks. Neither executable is run.
func HostBundle(archive, pin string) (version, commit string, files map[string][]byte, err error) {
	fail := func(e error) (string, string, map[string][]byte, error) { return "", "", nil, e }
	name := filepath.Base(archive)
	ext, suffix := ".tar.gz", ""
	if runtime.GOOS == "windows" {
		ext, suffix = ".zip", ".exe"
	}
	root := strings.TrimSuffix(name, ext)
	target := "-" + runtime.GOOS + "-" + runtime.GOARCH
	version = strings.TrimSuffix(strings.TrimPrefix(root, "hometower-"), target)
	if name != "hometower-"+version+target+ext || !versionPattern.MatchString(version) {
		return fail(errors.New("expected original release archive name for this platform"))
	}
	digest, e := hex.DecodeString(pin)
	if e != nil || len(digest) != sha256.Size {
		return fail(errors.New("supply a trusted 64-digit SHA-256 digest"))
	}
	info, e := os.Lstat(archive)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return fail(errors.New("expected a regular archive up to 128 MiB"))
	}
	f, e := os.Open(archive)
	if e != nil {
		return fail(e)
	}
	defer f.Close()
	tmp, e := os.CreateTemp("", "hometower-release-*")
	if e != nil {
		return fail(e)
	}
	defer os.Remove(tmp.Name())
	hash := sha256.New()
	n, e := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(f, 128<<20+1))
	ce := tmp.Close()
	if e != nil || ce != nil || n != info.Size() || !bytes.Equal(hash.Sum(nil), digest) {
		return fail(errors.New("archive read or SHA-256 verification failed"))
	}
	files, e = readArchive(tmp.Name(), root, runtime.GOOS)
	if e != nil {
		return fail(e)
	}
	bi, e := buildinfo.Read(bytes.NewReader(files["hometowerd"+suffix]))
	if e != nil {
		return fail(e)
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" {
			commit = s.Value
		}
	}
	if !commitPattern.MatchString(commit) {
		return fail(errors.New("missing release commit"))
	}
	for _, program := range []string{"hometowerd", "hometower-mcp"} {
		if _, e = binaryIdentity(files[program+suffix], program, version, commit, runtime.GOOS, runtime.GOARCH); e != nil {
			return fail(fmt.Errorf("release identity: %w", e))
		}
	}
	return version, commit, files, nil
}
