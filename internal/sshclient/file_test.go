package sshclient

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseFileFrameValidatesEveryField(t *testing.T) {
	content := []byte("hello\n")
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	makeFrame := func(size, digest, b64 string) []byte {
		return []byte("BEGIN_HOMETOWER_FILE_V1\nOK\n" + size + "\n" + digest + "\n" + b64 + "\nEND_HOMETOWER_FILE_V1\n")
	}
	valid := makeFrame("6", digest, base64.StdEncoding.EncodeToString(content))
	snap, err := ParseFileFrame(valid, 64)
	if err != nil {
		t.Fatalf("valid frame: %v", err)
	}
	if string(snap.Content) != "hello\n" || snap.SHA256 != digest || snap.Size != 6 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	for name, frame := range map[string][]byte{
		"wrong digest": makeFrame("6", strings.Repeat("0", 64), base64.StdEncoding.EncodeToString(content)),
		"wrong size":   makeFrame("5", digest, base64.StdEncoding.EncodeToString(content)),
		"bad base64":   makeFrame("6", digest, "!!!"),
		"wrong begin":  []byte(strings.Replace(string(valid), "BEGIN_HOMETOWER_FILE_V1", "OTHER", 1)),
		"missing end":  valid[:len(valid)-1],
		"carriage":     []byte(strings.Replace(string(valid), "\n", "\r\n", 1)),
	} {
		if _, err := ParseFileFrame(frame, 64); err == nil {
			t.Fatalf("%s frame must be refused", name)
		}
	}
	if _, err := ParseFileFrame(valid, 5); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("over-limit frame must report too large, got %v", err)
	}
	badText := makeFrame("1", sha256Hex([]byte{0}), base64.StdEncoding.EncodeToString([]byte{0}))
	if _, err := ParseFileFrame(badText, 64); !errors.Is(err, ErrFileInvalidText) {
		t.Fatalf("NUL content must be refused as non-text, got %v", err)
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestValidateRegisteredPathRejectsTraversalAndSensitivePaths(t *testing.T) {
	for _, good := range []string{"/srv/example/config.json", "/var/lib/demo/app.conf"} {
		if got, err := ValidateRegisteredPath(good); err != nil || got != good {
			t.Fatalf("valid path %q refused: %v", good, err)
		}
	}
	for _, bad := range []string{
		"", "relative.txt", "/srv/../etc/x", "/srv/./x", "/srv//x", "/srv/x/",
		"/srv/x\n", "/srv/x\x00",
		strings.Join([]string{"", "home", "user", ".ssh", "authorized_keys"}, "/"),
		"/etc/shadow", "/srv/cert.pem", "/srv/id_rsa", "/proc/self/environ",
	} {
		if _, err := ValidateRegisteredPath(bad); err == nil {
			t.Fatalf("unsafe path %q must be refused", bad)
		}
	}
}

func TestFileReadShellHelperReadsOnlySmallTextAndRejectsSymlinks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Remote helper requires Linux utilities and path semantics")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no POSIX shell available")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "config.json")
	content := "{\"title\":\"Home\"}\n"
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	run := func(path string) ([]byte, error) {
		cmd := exec.Command("sh", "-c", FileReadCommand)
		cmd.Stdin = strings.NewReader(path + "\n")
		return cmd.CombinedOutput()
	}
	out, err := run(file)
	if err != nil {
		t.Fatalf("helper failed: %v: %s", err, out)
	}
	snap, err := ParseFileFrame(out, MaxRegisteredFileBytes)
	if err != nil {
		t.Fatalf("parse helper output: %v: %s", err, out)
	}
	if string(snap.Content) != content {
		t.Fatalf("content mismatch: %q", snap.Content)
	}

	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(file, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if out, err := run(link); err == nil || !strings.Contains(string(out), "HOMETOWER_FILE_SYMLINK") {
		t.Fatalf("symlink must be refused: %v: %s", err, out)
	}
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatalf("dir symlink: %v", err)
	}
	if out, err := run(filepath.Join(linkDir, "config.json")); err == nil || !strings.Contains(string(out), "HOMETOWER_FILE_SYMLINK") {
		t.Fatalf("parent symlink must be refused: %v: %s", err, out)
	}
	large := filepath.Join(dir, "large.txt")
	if err := os.WriteFile(large, []byte(strings.Repeat("A", MaxRegisteredFileBytes+1)), 0o600); err != nil {
		t.Fatalf("write large: %v", err)
	}
	if out, err := run(large); err == nil || !strings.Contains(string(out), "HOMETOWER_FILE_TOO_LARGE") {
		t.Fatalf("large file must be refused: %v: %s", err, out)
	}
	binary := filepath.Join(dir, "binary.bin")
	if err := os.WriteFile(binary, []byte{0xff, 0xfe, 0x00}, 0o600); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	out, err = run(binary)
	if err != nil {
		t.Fatalf("helper should frame binary bytes for client-side text validation: %v: %s", err, out)
	}
	if _, err := ParseFileFrame(out, MaxRegisteredFileBytes); !errors.Is(err, ErrFileInvalidText) {
		t.Fatalf("binary content must be reported as invalid text, got %v", err)
	}
}
