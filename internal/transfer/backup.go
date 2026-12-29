package transfer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path"

	"github.com/pkg/sftp"
)

type BackupKey func(create bool) ([]byte, error)

const sealedPrefix = ".hometower-v2-"
const sealedOverhead = 28 // AES-GCM nonce and tag

func (key BackupKey) aead(create bool) (cipher.AEAD, error) {
	if key == nil {
		return nil, errors.New("no backup key")
	}
	b, e := key(create)
	if e != nil {
		return nil, e
	}
	defer clear(b)
	if len(b) != 32 {
		return nil, errors.New("invalid backup key")
	}
	block, e := aes.NewCipher(b)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// The first character encodes the operation and is outside the hexadecimal
// alphabet of old unencrypted snapshots. The id hashes ciphertext only.
func origin(id string) string {
	switch id[0] {
	case 't':
		return "edit"
	case 'x':
		return "overwrite"
	case 'q':
		return "delete"
	case 'r':
		return "restore"
	}
	return ""
}

func sealBackup(key BackupKey, action, src string, plaintext []byte) (string, []byte, error) {
	aead, e := key.aead(true)
	if e != nil {
		return "", nil, e
	}
	var nonce [8]byte
	rand.Read(nonce[:])
	tag := map[string]string{"edit": "t", "overwrite": "x", "delete": "q", "restore": "r"}[action] + hex.EncodeToString(nonce[:])[1:]
	if len(tag) != 16 {
		return "", nil, errors.New("unknown action")
	}
	b := aead.Seal(nil, nil, plaintext, []byte(tag+src))
	return tag + "-" + digest(b), b, nil
}

func readBackup(c *sftp.Client, key BackupKey, dir, name, id string) ([]byte, string) {
	encrypted := origin(id) != ""
	p := prefix
	maxSize := MaxFile
	if encrypted {
		p = sealedPrefix
		maxSize += sealedOverhead
	}
	b, code := readBounded(c, path.Join(dir, p+id+"-"+name), maxSize)
	if code != "ok" || digest(b) != id[17:] {
		return nil, "changed"
	}
	if !encrypted {
		return b, "ok"
	}
	aead, e := key.aead(false)
	if e != nil {
		return nil, "backupFailed"
	}
	out, e := aead.Open(nil, nil, b, []byte(id[:16]+path.Join(dir, name)))
	if e != nil {
		return nil, "changed"
	}
	return out, "ok"
}
