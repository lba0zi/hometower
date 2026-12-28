// Package transfer implements the local operator's bounded SFTP workspace.
// All names are relative to the SSH home or one explicit owner-authorized root.
package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pkg/sftp"
)

const MaxFile = 8 << 20
const MaxEntries = 1000

type Request struct {
	RootID  string `json:"rootId,omitempty"`
	Base    string `json:"base"`
	Backup  string `json:"backup"`
	Version string `json:"version"`
	Action  string `json:"action"`
	Dir     string `json:"dir"`
	Name    string `json:"name"`
	Dest    string `json:"dest"`
	Data    []byte `json:"data"`
	Confirm string `json:"confirm"`
}
type Entry struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
}
type Result struct {
	Base     string    `json:"base,omitempty"`
	Versions []Version `json:"versions,omitempty"`
	Before   *int      `json:"before,omitempty"`
	After    int       `json:"after"`
	Outcome  string    `json:"outcome"`
	Entries  []Entry   `json:"entries,omitempty"`
	Data     []byte    `json:"data,omitempty"`
	Limited  bool      `json:"limited,omitempty"`
	Token    string    `json:"token,omitempty"`
}

func validName(n string) bool {
	if n == "" || len(n) > 255 || strings.HasPrefix(n, ".") || strings.TrimSpace(n) != n || strings.ContainsAny(n, "/\\") || !utf8.ValidString(n) {
		return false
	}
	if strings.IndexFunc(n, func(r rune) bool { return !unicode.IsPrint(r) || unicode.In(r, unicode.Cf) }) >= 0 {
		return false
	}
	switch strings.ToLower(n) {
	case "authorized_keys", "authorized_keys2", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "known_hosts":
		return false
	}
	return true
}
func (q Request) Valid() bool {
	if len(q.RootID) > 64 || len(q.Dir) > 2048 || strings.Count(q.Dir, "/") >= 32 || len(q.Data) > MaxFile {
		return false
	}
	if q.Dir != "" {
		for _, n := range strings.Split(q.Dir, "/") {
			if !validName(n) {
				return false
			}
		}
	}
	if (q.Action == "edit") != (q.Base != "") || (q.Action == "restore") != (q.Backup != "") {
		return false
	}
	if q.Action != "upload" && q.Action != "overwrite" && q.Action != "edit" && q.Data != nil {
		return false
	}
	if q.Action != "rename" && q.Dest != "" {
		return false
	}
	switch q.Action {
	case "edit":
		return validName(q.Name) && len(q.Base) == 64 && q.Data != nil && textOK(q.Data)
	case "delete":
		return validName(q.Name)
	case "restore":
		return validName(q.Name) && validBackup(q.Backup, q.Name)
	case "versions", "list":
		return q.Name == "" && q.Confirm == ""
	case "download", "open":
		return validName(q.Name) && q.Confirm == ""
	case "mkdir":
		return validName(q.Name) && len(path.Join(q.Dir, q.Name)) <= 2048 && strings.Count(path.Join(q.Dir, q.Name), "/") < 32
	case "upload", "overwrite":
		return validName(q.Name) && q.Data != nil
	case "rename":
		return validName(q.Name) && validName(q.Dest) && q.Name != q.Dest
	}
	return false
}
func (q Request) Write() bool {
	return q.replace() || q.Action == "mkdir" || q.Action == "rename" || q.Action == "upload"
}

// Stamp binds a preview to the canonical home, destination and exact bytes.
// Only this digest and a short-lived ticket are held between requests.
type Stamp struct {
	Home, Action, Dir, Name, Dest string
	Digest                        [32]byte
	Original                      string
	Mode                          os.FileMode
	UID, GID                      uint32
}

func read(c *sftp.Client, p string) ([]byte, string) {
	info, err := c.Lstat(p)
	if err != nil || !info.Mode().IsRegular() {
		return nil, "blocked"
	}
	if info.Size() < 0 || info.Size() > MaxFile {
		return nil, "large"
	}
	f, err := c.Open(p)
	if err != nil {
		return nil, "failed"
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Size() != info.Size() {
		return nil, "changed"
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil || int64(len(b)) != info.Size() {
		return nil, "changed"
	}
	return b, "ok"
}
func protected(p string, registered []string) bool {
	return slices.Contains(registered, p)
}

func list(ctx context.Context, c *sftp.Client, dir string, registered []string) Result {
	files, err := c.ReadDirContext(ctx, dir)
	if err != nil {
		return Result{Outcome: "failed"}
	}
	entries := []Entry{}
	for _, f := range files {
		n := f.Name()
		if !validName(n) {
			continue
		}
		kind := "blocked"
		if f.IsDir() {
			kind = "folder"
		} else if f.Mode().IsRegular() && !protected(path.Join(dir, n), registered) {
			kind = "file"
		}
		entries = append(entries, Entry{n, kind, f.Size(), f.ModTime().Unix()})
	}
	slices.SortFunc(entries, func(a, b Entry) int {
		if (a.Kind == "folder") != (b.Kind == "folder") {
			if a.Kind == "folder" {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return Result{Outcome: "ok", Limited: len(entries) > MaxEntries, Entries: entries[:min(len(entries), MaxEntries)]}
}

// Run never constructs a shell command. New files use non-replacing rename.
// Explicit replacements require the POSIX rename extension. The SSH server is trusted to honor SFTP v3 semantics.
func Run(ctx context.Context, c *sftp.Client, q Request, registered []string, approve func(Stamp) bool) Result {
	return RunAt(ctx, c, q, registered, approve, Root{})
}

func RunAt(ctx context.Context, c *sftp.Client, q Request, registered []string, approve func(Stamp) bool, scope Root) Result {
	fail := func(code string) Result { return Result{Outcome: code} }
	if !q.Valid() || q.RootID != scope.ID || (q.RootID == "" && scope.Path != "") || (q.RootID != "" && q.Write() && !scope.Writable) {
		return fail("blocked")
	}
	home, err := c.RealPath(".")
	if err != nil || !path.IsAbs(home) || path.Clean(home) != home {
		return fail("failed")
	}
	if scope.ID != "" {
		if Overlap(home, scope.Path) || !verifyRoot(c, scope.Path) {
			return fail("blocked")
		}
		home = scope.Path
	}
	dir := home
	root, err := c.Lstat(home)
	if err != nil || !root.IsDir() || root.Mode().Perm()&0002 != 0 {
		return fail("blocked")
	}
	if q.Dir != "" {
		for _, part := range strings.Split(q.Dir, "/") {
			dir = path.Join(dir, part)
			st, e := c.Lstat(dir)
			if e != nil || !st.IsDir() || st.Mode()&fs.ModeSymlink != 0 || st.Mode().Perm()&0002 != 0 || (scope.ID != "" && st.Mode().Perm()&0020 != 0) {
				return fail("blocked")
			}
		}
	}
	real, err := c.RealPath(dir)
	if err != nil || real != dir {
		return fail("blocked")
	}
	if q.Action == "list" {
		return list(ctx, c, dir, registered)
	}
	if q.Action == "versions" {
		return versions(ctx, c, dir, registered)
	}
	src := path.Join(dir, q.Name)
	if protected(src, registered) {
		return fail("blocked")
	}
	if q.replace() {
		return replace(ctx, c, q, home, dir, src, approve)
	}
	if q.Action == "open" {
		b, code := read(c, src)
		if code != "ok" {
			return fail(code)
		}
		if !textOK(b) {
			return fail("binary")
		}
		return Result{Outcome: "ok", Data: b, Base: digest(b)}
	}
	var b []byte
	if q.Action == "download" || q.Action == "rename" {
		var code string
		b, code = read(c, src)
		if code != "ok" {
			return fail(code)
		}
		if q.Action == "download" {
			return Result{Outcome: "ok", Data: b}
		}
	} else {
		b = q.Data
	}
	dst := src
	if q.Action == "rename" {
		dst = path.Join(dir, q.Dest)
	}
	if protected(dst, registered) {
		return fail("blocked")
	}
	if _, e := c.Lstat(dst); e == nil {
		return fail("exists")
	} else if !errors.Is(e, fs.ErrNotExist) {
		return fail("failed")
	}
	stamp := Stamp{Home: home, Action: q.Action, Dir: q.Dir, Name: q.Name, Dest: q.Dest, Digest: sha256.Sum256(b)}
	if ctx.Err() != nil || !approve(stamp) {
		return fail("changed")
	}
	if q.Confirm == "" {
		return fail("preview")
	}
	switch q.Action {
	case "mkdir":
		if c.Mkdir(dst) != nil {
			return fail("unknown")
		}
		st, e := c.Lstat(dst)
		if e != nil || !st.IsDir() {
			return fail("unknown")
		}
		return fail("ok")
	case "rename":
		if c.Rename(src, dst) != nil {
			return fail("unknown")
		}
	case "upload":
		tmp := path.Join(dir, ".hometower-"+rand.Text()+".part")
		f, e := c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if e != nil {
			return fail("failed")
		}
		complete := false
		defer func() {
			if !complete {
				_ = c.Remove(tmp)
			}
		}()
		e = f.Chmod(0600)
		if e == nil {
			_, e = f.Write(b)
		}
		if closeErr := f.Close(); e != nil || closeErr != nil {
			return fail("unknown")
		}
		if ctx.Err() != nil || !approve(stamp) || c.Rename(tmp, dst) != nil {
			return fail("unknown")
		}
		complete = true
	}
	got, code := read(c, dst)
	if code != "ok" || !bytes.Equal(got, b) {
		return fail("unknown")
	}
	return fail("ok")
}
