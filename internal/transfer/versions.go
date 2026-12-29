package transfer

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pkg/sftp"
)

type Version struct {
	ID     string `json:"id"`
	Source string `json:"source,omitempty"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Time   int64  `json:"time"`
}

func textOK(b []byte) bool   { return len(b) <= 256<<10 && utf8.Valid(b) && !bytes.ContainsRune(b, 0) }
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func (q Request) replace() bool {
	return q.Action == "edit" || q.Action == "overwrite" || q.Action == "delete" || q.Action == "restore"
}

const prefix = ".hometower-v1-"

func validBackup(id, name string) bool {
	if len(id) != 81 || id[16] != '-' || !validName(name) || len(prefix)+len(id)+1+len(name) > 255 {
		return false
	}
	if origin(id) != "" {
		id = "0" + id[1:]
	}
	_, err := hex.DecodeString(id[:16] + id[17:])
	return err == nil
}
func versions(ctx context.Context, c *sftp.Client, dir string, registered []string, desktop bool) Result {
	files, e := c.ReadDirContext(ctx, dir)
	if e != nil {
		return Result{Outcome: "failed"}
	}
	var rows []Version
	for _, f := range files {
		n, ok := strings.CutPrefix(f.Name(), prefix)
		encrypted := !ok
		maxSize := MaxFile
		if encrypted {
			n, ok = strings.CutPrefix(f.Name(), sealedPrefix)
			maxSize += sealedOverhead
		}
		if !ok || len(n) < 83 || encrypted != (origin(n) != "") || n[81] != '-' || !validBackup(n[:81], n[82:]) || !f.Mode().IsRegular() || f.Size() > int64(maxSize) || protected(path.Join(dir, n[82:]), registered) {
			continue
		}
		if desktop && (!encrypted || !desktopName(n[82:])) {
			continue
		}
		rows = append(rows, Version{n[:81], origin(n), n[82:], f.Size(), f.ModTime().Unix()})
	}
	slices.SortFunc(rows, func(a, b Version) int {
		if a.Time == b.Time {
			return cmp.Compare(a.ID, b.ID)
		}
		return cmp.Compare(b.Time, a.Time)
	})
	return Result{Outcome: "ok", Versions: rows[:min(MaxEntries, len(rows))], Limited: len(rows) > MaxEntries}
}

// A desktop server may acknowledge chmod while ignoring POSIX permissions.
// Check the open handle before sending any plaintext or backup bytes.
func preparePrivate(f *sftp.File, desktop bool) error {
	if err := f.Chmod(0600); err != nil || !desktop {
		return err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode() != 0600 {
		return errors.New("private staging unavailable")
	}
	return nil
}

// Stage privately, verify by reading back, then publish via rename.
func stage(c *sftp.Client, dir string, b []byte, desktop bool) (string, error) {
	tmp := path.Join(dir, ".hometower-"+rand.Text()+".part")
	f, e := c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if e != nil {
		return "", e
	}
	e = preparePrivate(f, desktop)
	if e == nil {
		_, e = f.Write(b)
	}
	closeErr := f.Close()
	if desktop && e == nil && closeErr == nil {
		if st, err := c.Lstat(tmp); err != nil || st.Mode() != 0600 {
			e = errors.New("staging mode changed")
		}
	}
	if e == nil && closeErr == nil {
		if got, code := readBounded(c, tmp, MaxFile+sealedOverhead); code == "ok" && bytes.Equal(got, b) {
			return tmp, nil
		}
	}
	_ = c.Remove(tmp)
	return "", errors.New("staging failed")
}

func replace(ctx context.Context, c *sftp.Client, q Request, home, dir, src string, approve func(Stamp) bool, key BackupKey, desktop bool) Result {
	fail := func(s string) Result { return Result{Outcome: s} }
	if len(prefix)+82+len(q.Name) > 255 {
		return fail("longName")
	}
	original := ""
	var old []byte
	var before *int
	mode := os.FileMode(0600)
	info, e := c.Lstat(src)
	if e == nil {
		if !info.Mode().IsRegular() || info.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky|0022) != 0 {
			return fail("blocked")
		}
		mode = info.Mode().Perm()
		var code string
		old, code = read(c, src)
		if code != "ok" {
			return fail(code)
		}
		original = digest(old)
		n := len(old)
		before = &n
	} else if !errors.Is(e, fs.ErrNotExist) || q.Action != "restore" {
		return fail("changed")
	}
	if q.Action == "edit" && (original != q.Base || !textOK(old)) {
		return fail("changed")
	}
	b := q.Data
	if q.Action == "restore" {
		var code string
		b, code = readBackup(c, key, dir, q.Name, q.Backup)
		if code != "ok" {
			return fail(code)
		}
	}
	if before != nil && q.Action != "delete" {
		if _, ok := c.HasExtension("posix-rename@openssh.com"); !ok {
			return fail("unsupported")
		}
	}
	stamp := Stamp{Home: home, Action: q.Action, Dir: q.Dir, Name: q.Name, Dest: q.Backup, Digest: sha256.Sum256(b), Original: original, Mode: mode}
	// A configuration may belong to a service account. Never silently
	// change its owner or group when atomically publishing a replacement.
	if (q.RootID != "" || desktop) && before != nil {
		attrs, ok := info.Sys().(*sftp.FileStat)
		if !ok {
			return fail("blocked")
		}
		stamp.UID, stamp.GID = attrs.UID, attrs.GID
	}
	sameOwner := func(st os.FileInfo) bool {
		if q.RootID == "" && !desktop {
			return true
		}
		attrs, ok := st.Sys().(*sftp.FileStat)
		return ok && attrs.UID == stamp.UID && attrs.GID == stamp.GID
	}
	allowed := func() bool { return ctx.Err() == nil && approve(stamp) }
	if !allowed() {
		return fail("changed")
	}
	if q.Confirm == "" {
		return Result{Outcome: "preview", Before: before, After: len(b), ReviewBefore: old, ReviewAfter: b}
	}
	tmp := ""
	if q.Action != "delete" {
		tmp, e = stage(c, dir, b, desktop)
		if e != nil {
			return fail("failed")
		}
		defer func() {
			if tmp != "" {
				_ = c.Remove(tmp)
			}
		}()
	}
	if before != nil {
		if !allowed() {
			return fail("changed")
		}
		id, sealed, err := sealBackup(key, q.Action, src, old)
		if err != nil || !allowed() {
			return fail("backupFailed")
		}
		backup, e := stage(c, dir, sealed, desktop)
		if e != nil {
			return fail("backupFailed")
		}
		dest := path.Join(dir, sealedPrefix+id+"-"+q.Name)
		if !allowed() || c.Rename(backup, dest) != nil {
			_ = c.Remove(backup)
			return fail("backupFailed")
		}
		if data, status := readBackup(c, key, dir, q.Name, id); status != "ok" || !bytes.Equal(data, old) {
			return fail("backupFailed")
		}
		current, err := c.Lstat(src)
		if err != nil || current.Mode() != info.Mode() || !sameOwner(current) {
			return fail("changed")
		}
		if data, status := read(c, src); status != "ok" || !bytes.Equal(data, old) {
			return fail("changed")
		}
	}
	if !allowed() {
		return fail("changed")
	}
	if q.Action == "delete" {
		if c.Remove(src) != nil {
			return fail("unknown")
		}
		if _, err := c.Lstat(src); !errors.Is(err, fs.ErrNotExist) {
			return fail("unknown")
		}
		return fail("ok")
	}
	if before == nil {
		e = c.Rename(tmp, src)
	} else {
		if q.RootID != "" || desktop {
			staged, err := c.Lstat(tmp)
			if err != nil || !sameOwner(staged) {
				return fail("blocked")
			}
		}
		if c.Chmod(tmp, mode) != nil {
			return fail("failed")
		}
		if desktop {
			// Neither a successful chmod nor the attributes observed before
			// chmod establish the identity and mode at publication time.
			staged, err := c.Lstat(tmp)
			if err != nil || staged.Mode() != mode || !sameOwner(staged) {
				return fail("blocked")
			}
			current, err := c.Lstat(src)
			if err != nil || current.Mode() != mode || !sameOwner(current) {
				return fail("changed")
			}
		}
		if !allowed() {
			return fail("failed")
		}
		e = c.PosixRename(tmp, src)
	}
	if e != nil {
		return fail("unknown")
	}
	tmp = ""
	if data, status := read(c, src); status != "ok" || !bytes.Equal(data, b) {
		return fail("unknown")
	}
	return fail("ok")
}
