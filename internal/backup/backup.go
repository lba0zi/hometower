// Package backup snapshots an offline controller. The archive is one
// authenticated message. No keyring calls or remote operations occur here.
package backup

import (
	"archive/tar"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/lba0zi/hometower/internal/store"
	"golang.org/x/crypto/argon2"
)

const (
	magic      = "HomeTowerBackup\x01"
	saltSize   = 16
	maxSize    = 128 << 20
	maxEntries = 16384
)

var (
	errInvalid = errors.New("invalid HomeTower archive or passphrase")
	errLimit   = errors.New("controller backup exceeds 128 MiB or 16384 entries")
	sidecar    = regexp.MustCompile(`^hometower\.db\.((commands|alerts|directories)-[0-9a-f]{64}|sftp-key-dev-[a-zA-Z0-9_-]{1,96}|tasks|plans|discovery)$`)
	blob       = regexp.MustCompile(`^blobs/[a-zA-Z0-9_-]{1,120}$`)
)

func allowed(name string) bool {
	return name == store.FileName || sidecar.MatchString(name) || blob.MatchString(name)
}

// Lock is shared by the local controller and backup creation. Closing the
// descriptor, including on a process crash, releases the OS lock.
func Lock(dir string) (*os.File, error) {
	name := filepath.Join(dir, ".controller.lock")
	if info, e := os.Lstat(name); !os.IsNotExist(e) && (e != nil || !info.Mode().IsRegular()) {
		return nil, errors.New("invalid controller lock file")
	}
	f, e := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = tryLock(f); e != nil {
		f.Close()
		return nil, fmt.Errorf("controller directory is busy or cannot be locked, stop hometowerd first: %w", e)
	}
	return f, nil
}

func aead(password, salt []byte) (cipher.AEAD, error) {
	if len(password) < 12 || len(password) > 1024 {
		return nil, errors.New("use a passphrase of 12 to 1024 bytes")
	}
	key := argon2.IDKey(password, salt, 3, 64*1024, 4, 32)
	defer clear(key)
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func pack(dir string) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	count := 0
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if p == dir {
			return nil
		}
		rel, e := filepath.Rel(dir, p)
		if e != nil {
			return e
		}
		name := filepath.ToSlash(rel)
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("symbolic links are not permitted in controller backups")
		}
		if d.IsDir() {
			if name == "blobs" {
				return nil
			}
			if allowed(name) {
				return errInvalid
			}
			return filepath.SkipDir
		}
		if !allowed(name) {
			if name == "blobs" || strings.HasPrefix(name, "blobs/") || strings.HasPrefix(name, store.FileName+"-") || strings.HasPrefix(name, store.FileName+".") && !strings.HasSuffix(name, ".bak") {
				return errors.New("unexpected controller sidecar, stop and inspect the data directory")
			}
			return nil
		}
		count++
		st, e := d.Info()
		if e != nil {
			return e
		}
		if !st.Mode().IsRegular() {
			return errInvalid
		}
		if count > maxEntries || st.Size() > maxSize-int64(buf.Len())-2048 {
			return errLimit
		}
		f, e := os.Open(p)
		if e != nil {
			return e
		}
		defer f.Close()
		opened, e := f.Stat()
		if e != nil || !os.SameFile(st, opened) {
			return errInvalid
		}
		if e = tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: st.Size(), Typeflag: tar.TypeReg}); e != nil {
			return e
		}
		if _, e = io.CopyN(tw, f, st.Size()); e != nil {
			return e
		}
		end, e := f.Stat()
		if e != nil || end.Size() != st.Size() || !st.ModTime().Equal(end.ModTime()) {
			return errors.New("controller data changed during backup")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = tw.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > maxSize {
		return nil, errLimit
	}
	return buf.Bytes(), nil
}

func writeNew(p string, b []byte) error {
	f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		_ = os.Remove(p)
	}
	return e
}

// Create requires a stopped, dedicated controller data directory.
func Create(dir, out string, password []byte) error {
	return createLocked(dir, out, password, nil)
}

// BeforeUpdate retains the controller lock through verification and the
// program switch. Any backup error leaves the active programs untouched.
func BeforeUpdate(dir, out string, password []byte, activate func() error) error {
	return createLocked(dir, out, password, func() error {
		if e := Verify(out, password); e != nil {
			return e
		}
		return activate()
	})
}

func createLocked(dir, out string, password []byte, after func() error) error {
	if dir == "" || out == "" {
		return errors.New("missing directory or archive path")
	}
	base, e := filepath.EvalSymlinks(dir)
	if e != nil {
		return e
	}
	dest, e := filepath.EvalSymlinks(filepath.Dir(out))
	if e != nil {
		return e
	}
	base, e = filepath.Abs(base)
	if e != nil {
		return e
	}
	dest, e = filepath.Abs(dest)
	if e != nil {
		return e
	}
	if rel, e := filepath.Rel(base, dest); e == nil && (rel == "." || filepath.IsLocal(rel)) {
		return errors.New("write the backup outside the controller directory")
	}
	lock, e := Lock(base)
	if e != nil {
		return e
	}
	defer lock.Close()
	var b []byte
	e = ledger(base, func() error {
		var err error
		b, err = pack(base)
		return err
	})
	if e != nil {
		return e
	}
	defer clear(b)
	header := make([]byte, len(magic)+saltSize)
	copy(header, magic)
	rand.Read(header[len(magic):])
	box, e := aead(password, header[len(magic):])
	if e != nil {
		return e
	}
	if e = writeNew(out, box.Seal(bytes.Clone(header), nil, b, header)); e != nil {
		return e
	}
	if after != nil {
		return after()
	}
	return nil
}

func openArchive(archive string, password []byte) ([]byte, error) {
	st, e := os.Lstat(archive)
	if e != nil {
		return nil, e
	}
	const headerSize = len(magic) + saltSize
	if !st.Mode().IsRegular() || st.Size() < int64(headerSize+28) || st.Size() > int64(maxSize+headerSize+28) {
		return nil, errInvalid
	}
	f, e := os.Open(archive)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, st.Size()))
	if e != nil || int64(len(b)) != st.Size() || !bytes.Equal(b[:len(magic)], []byte(magic)) {
		return nil, errInvalid
	}
	box, e := aead(password, b[len(magic):headerSize])
	if e != nil {
		return nil, e
	}
	plain, e := box.Open(b[headerSize:headerSize], nil, b[headerSize:], b[:headerSize])
	if e != nil {
		return nil, errInvalid
	}
	return plain, nil
}

func extract(dir string, b []byte) error {
	tr := tar.NewReader(bytes.NewReader(b))
	remaining := int64(maxSize)
	seen := map[string]bool{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil || h.Typeflag != tar.TypeReg || !allowed(h.Name) || !filepath.IsLocal(h.Name) || seen[h.Name] || len(seen) >= maxEntries || h.Size < 0 || h.Size > remaining {
			return errInvalid
		}
		seen[h.Name] = true
		remaining -= h.Size
		if blob.MatchString(h.Name) {
			if e = os.MkdirAll(filepath.Join(dir, "blobs"), 0700); e != nil {
				return e
			}
		}
		data, e := io.ReadAll(io.LimitReader(tr, h.Size))
		if e != nil || int64(len(data)) != h.Size {
			return errInvalid
		}
		e = writeNew(filepath.Join(dir, filepath.FromSlash(h.Name)), data)
		clear(data)
		if e != nil {
			return e
		}
	}
	if !seen[store.FileName] {
		return errInvalid
	}
	return ledger(dir, nil)
}

// Restore always creates a new directory. Existing paths are never reused.
func Restore(archive, dir string, password []byte) error {
	b, e := openArchive(archive, password)
	if e != nil {
		return e
	}
	defer clear(b)
	if e = store.CreatePrivateDir(dir); e != nil {
		return e
	}
	lock, e := Lock(dir)
	if e != nil {
		_ = os.Remove(dir)
		return e
	}
	e = extract(dir, b)
	if closeErr := lock.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		_ = os.RemoveAll(dir)
	}
	return e
}

func Verify(archive string, password []byte) error {
	tmp, e := os.MkdirTemp("", "ht-verify-*")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	return Restore(archive, filepath.Join(tmp, "check"), password)
}
