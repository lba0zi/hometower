package sshclient

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPilotRefusesUnsafeReplacements(t *testing.T) {
	for _, kind := range []string{"lock", "hardlink", "symlink", "parent", "mode", "dir", "stale", "ok"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "hometower-pilot")
			check := func(err error) {
				if err != nil {
					t.Fatal(err)
				}
			}
			check(os.Mkdir(dir, 0700))
			original := filepath.Join(dir, "display.txt")
			check(os.WriteFile(original, []byte("old"), 0600))
			file := original
			switch kind {
			case "lock":
				d, e := os.Open(dir)
				check(e)
				defer d.Close()
				check(syscall.Flock(int(d.Fd()), syscall.LOCK_EX))
			case "hardlink":
				check(os.Link(file, filepath.Join(dir, "second")))
			case "symlink":
				file = filepath.Join(dir, "link.txt")
				check(os.Symlink(original, file))
			case "parent":
				check(os.Symlink(root, filepath.Join(root, "link")))
				file = filepath.Join(root, "link", "hometower-pilot", "display.txt")
			case "mode":
				check(os.Chmod(file, 0644))
			case "dir":
				check(os.Chmod(dir, 0755))
			case "stale":
				check(os.WriteFile(file, []byte("other"), 0600))
			}
			base, next := sha256Hex([]byte("old")), sha256Hex([]byte("new"))
			cmd := exec.Command("/bin/sh", "-c", FileWriteCommand)
			cmd.Stdin = strings.NewReader(fmt.Sprintf("HOMETOWER_WRITE_V1\n%s\n%s\n%s\n3\nfile-abcdef\nnew", file, base, next))
			out, err := cmd.CombinedOutput()
			data, e := os.ReadFile(original)
			check(e)
			if kind == "ok" {
				check(err)
				_, err = ParseWriteFrame(out, base, next, 3)
				check(err)
				if string(data) != "new" {
					t.Fatal("replacement missing")
				}
				info, e := os.Stat(original)
				check(e)
				if info.Mode().Perm() != 0600 {
					t.Fatal("mode changed")
				}
			} else if err == nil || string(data) == "new" {
				t.Fatal("unsafe replacement")
			}
		})
	}
}
