package transfer

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

func TestPaths(t *testing.T) {
	for _, s := range []string{"", ".", "..", "../x", "a/b", "/a", "a\\b", ".ssh", "authorized_keys", "id_ed25519", "a\x00", "a\nb", "a\u202eb"} {
		if (Request{Action: "download", Name: s}).Valid() {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{"../a", "a//b", "a/../b", "a/.ssh", "/root", "x/"} {
		if (Request{Action: "list", Dir: s}).Valid() {
			t.Errorf("accepted directory %q", s)
		}
	}
	if (Request{Action: "upload", Name: "large", Data: make([]byte, MaxFile+1)}).Valid() {
		t.Fatal("oversize")
	}
}

func TestOpenSSHSubsystem(t *testing.T) {
	bin := "/usr/lib/ssh/sftp-server"
	if _, err := os.Stat(bin); err != nil {
		bin = "/usr/lib/openssh/sftp-server"
		if _, err = os.Stat(bin); err != nil {
			t.Skip("OpenSSH subsystem not installed")
		}
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin)
	cmd.Dir = root
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	c, err := sftp.NewClientPipe(out, in)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if CheckRoot(c, root) {
		t.Fatal("home must not be reauthorized")
	}
	// When TMPDIR is under a non-shared path, also test against the real
	// subsystem in a sibling directory outside the SSH home.
	outside, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if CheckRoot(c, outside) {
		scope := Root{ID: "example", Path: outside, Writable: true}
		q := Request{RootID: scope.ID, Action: "upload", Name: "test.conf", Data: []byte("key=value"), Confirm: "confirmed"}
		allow := func(Stamp) bool { return true }
		if RunAt(ctx, c, q, nil, allow, scope).Outcome != "ok" {
			t.Fatal("root upload")
		}
		if err = os.Symlink(root, filepath.Join(outside, "redirect")); err != nil {
			t.Fatal(err)
		}
		q = Request{RootID: scope.ID, Action: "list", Dir: "redirect"}
		if CheckRoot(c, filepath.Join(outside, "redirect")) || RunAt(ctx, c, q, nil, allow, scope).Outcome != "blocked" {
			t.Fatal("followed a symlink")
		}
		if err = os.Chmod(outside, 0777); err != nil {
			t.Fatal(err)
		}
		if CheckRoot(c, outside) {
			t.Fatal("accepted shared root")
		}
		t.Log("custom OpenSSH directory verified")
	}
	reserved := filepath.Join(root, "reserved.txt")
	run := func(q Request, want string) Result {
		t.Helper()
		r := Run(ctx, c, q, []string{reserved}, func(Stamp) bool { return true })
		if r.Outcome != want {
			t.Fatalf("%s: %s want %s", q.Action, r.Outcome, want)
		}
		return r
	}
	if err := os.Symlink(root, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	run(Request{Action: "list", Dir: "link"}, "blocked")
	run(Request{Action: "download", Name: "link"}, "blocked")
	run(Request{Action: "upload", Name: "reserved.txt", Data: []byte{1}}, "blocked")
	run(Request{Action: "mkdir", Name: "dir", Confirm: "test"}, "ok")
	data := bytes.Repeat([]byte{0, 255}, MaxFile/2)
	q := Request{Action: "upload", Dir: "dir", Name: "file", Data: data, Confirm: "test"}
	run(q, "ok")
	run(q, "exists")
	st, err := os.Stat(filepath.Join(root, "dir", "file"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("file permissions", err)
	}
	run(Request{Action: "rename", Dir: "dir", Name: "file", Dest: "new", Confirm: "test"}, "ok")
	if got := run(Request{Action: "download", Dir: "dir", Name: "new"}, "ok"); !bytes.Equal(data, got.Data) {
		t.Fatal("download mismatch")
	}
	run(Request{Action: "open", Dir: "dir", Name: "new"}, "binary")
	run(Request{Action: "delete", Name: "link"}, "blocked")
	run(Request{Action: "delete", Name: "reserved.txt"}, "blocked")
	run(Request{Action: "delete", Name: "dir"}, "blocked")
	q = Request{Action: "upload", Name: "memo", Data: []byte("原文\r\n"), Confirm: "ok"}
	run(q, "ok")
	open := Request{Action: "open", Name: q.Name}
	original := run(open, "ok")
	edit := Request{Action: "edit", Name: q.Name, Base: original.Base, Data: []byte("更新\r\n")}
	run(edit, "preview")
	edit.Confirm = "ok"
	run(edit, "ok")
	run(edit, "changed")
	versions := Request{Action: "versions"}
	v := run(versions, "ok").Versions
	if len(v) != 1 || v[0].Name != q.Name {
		t.Fatal("backup missing")
	}
	restore := Request{Action: "restore", Name: q.Name, Backup: v[0].ID, Confirm: "ok"}
	run(restore, "ok")
	if run(open, "ok").Base != original.Base {
		t.Fatal("restore over existing")
	}
	q.Action = "overwrite"
	q.Data = []byte{}
	run(q, "ok")
	if got := run(open, "ok"); len(got.Data) != 0 {
		t.Fatal("empty overwrite")
	}
	del := Request{Action: "delete", Name: q.Name}
	var preview Stamp
	if Run(ctx, c, del, nil, func(s Stamp) bool { preview = s; return true }).Outcome != "preview" {
		t.Fatal("delete preview")
	}
	del.Confirm = "ok"
	q.Data = []byte("concurrent")
	run(q, "ok")
	if Run(ctx, c, del, nil, func(s Stamp) bool { return s == preview }).Outcome != "changed" {
		t.Fatal("stale delete")
	}
	run(del, "ok")
	if _, e := os.Stat(filepath.Join(root, q.Name)); !os.IsNotExist(e) {
		t.Fatal("not deleted")
	}
	run(restore, "ok")
	if run(open, "ok").Base != original.Base {
		t.Fatal("restore missing")
	}
	if err := os.WriteFile(filepath.Join(root, prefix+v[0].ID+"-"+q.Name), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	run(restore, "changed")
	if run(open, "ok").Base != original.Base {
		t.Fatal("corrupt backup used")
	}
	restore.Backup = "../x"
	run(restore, "blocked")
}

func TestAuthorizedRootBoundaries(t *testing.T) {
	for _, dir := range []string{"/", "/sys/kernel", "/dev/shm", "/proc/1", "/.ssh", "/opt/../etc", "/srv//config", "/dir/", "/run/\u202eservice"} {
		if ValidRoot(dir) {
			t.Fatalf("accepted %q", dir)
		}
	}
	if !ValidRoot("/srv/my app/config") || !Overlap("/srv", "/srv/config") || Overlap("/srv", "/srv2") {
		t.Fatal("incorrect directory boundary")
	}
}
