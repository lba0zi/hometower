package transfer

import (
	"archive/zip"
	"bytes"
	"context"
	"io/fs"
	"path"
	"strings"

	"github.com/pkg/sftp"
)

func (q Request) relocate() bool { return q.Action == "copy" || q.Action == "move" }

func validDir(d string) bool {
	if len(d) > 2048 || strings.Count(d, "/") >= 32 {
		return false
	}
	if d == "" {
		return true
	}
	for _, part := range strings.Split(d, "/") {
		if !validName(part) {
			return false
		}
	}
	return true
}

// Every source, destination, and archived directory passes the same checks.
func directory(c *sftp.Client, home, relative string, scope Root) (string, bool) {
	if !validDir(relative) {
		return "", false
	}
	dir := home
	if relative != "" {
		for _, part := range strings.Split(relative, "/") {
			dir = path.Join(dir, part)
			st, e := c.Lstat(dir)
			if scope.desktop {
				if real, err := c.RealPath(dir); err != nil || real != dir {
					return "", false
				}
			}
			if e != nil || !st.IsDir() || st.Mode()&fs.ModeSymlink != 0 || st.Mode().Perm()&0002 != 0 || ((scope.ID != "" || scope.desktop) && st.Mode().Perm()&0020 != 0) {
				return "", false
			}
		}
	}
	real, e := c.RealPath(dir)
	return dir, e == nil && real == dir
}

// Return a bounded ZIP of visible files only. Never publish partial data on
// failure, traverse links, or include registered files or hidden backups.
func archive(ctx context.Context, c *sftp.Client, home, start string, registered []string, scope Root) Result {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	remaining, count := MaxFile, MaxEntries
	var walk func(string, string) string
	walk = func(rel, label string) string {
		if ctx.Err() != nil {
			return "failed"
		}
		dir, ok := directory(c, home, rel, scope)
		if !ok {
			return "blocked"
		}
		if _, err := z.Create(label + "/"); err != nil {
			return "failed"
		}
		entries := list(ctx, c, dir, registered, scope.desktop)
		if entries.Outcome != "ok" {
			return entries.Outcome
		}
		count -= len(entries.Entries)
		if entries.Limited || count < 0 {
			return "large"
		}
		for _, entry := range entries.Entries {
			if ctx.Err() != nil {
				return "failed"
			}
			if entry.Kind == "blocked" {
				continue
			}
			name := path.Join(label, entry.Name)
			if strings.Contains(entry.Name, ":") {
				return "blocked"
			}
			if entry.Kind == "folder" {
				if code := walk(path.Join(rel, entry.Name), name); code != "ok" {
					return code
				}
				continue
			}
			if entry.Size > int64(remaining) {
				return "large"
			}
			if scope.desktop && !canonicalFile(c, path.Join(dir, entry.Name), false) {
				return "blocked"
			}
			b, code := read(c, path.Join(dir, entry.Name))
			if code != "ok" {
				return code
			}
			remaining -= len(b)
			if remaining < 0 {
				return "large"
			}
			w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
			if err != nil {
				return "failed"
			}
			if _, err = w.Write(b); err != nil {
				return "failed"
			}
		}
		return "ok"
	}
	if strings.Contains(path.Base(start), ":") {
		return Result{Outcome: "blocked"}
	}
	if code := walk(start, path.Base(start)); code != "ok" {
		return Result{Outcome: code}
	}
	if z.Close() != nil || ctx.Err() != nil {
		return Result{Outcome: "failed"}
	}
	return Result{Outcome: "ok", Data: buf.Bytes()}
}
