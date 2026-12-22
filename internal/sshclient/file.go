package sshclient

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxRegisteredFileBytes is the hard cap of the M2 small text file pilot.
const MaxRegisteredFileBytes = 32 * 1024

// File read errors. The remote helper reports only fixed sentinels, never a
// path; the client maps them to these stable errors.
var (
	ErrFileTooLarge    = errors.New("sshclient: the registered file exceeds the small file limit")
	ErrFileInvalidText = errors.New("sshclient: the registered file is not ordinary UTF-8 text")
	ErrFileNotFound    = errors.New("sshclient: the registered file does not exist or is unreadable")
	ErrFileSymlink     = errors.New("sshclient: the registered path resolves through a symlink")
	ErrFileNotRegular  = errors.New("sshclient: the registered path is not a regular file")
	ErrFileUnreadable  = errors.New("sshclient: the registered file could not be read")
)

// FileSnapshot is one validated read of a small text file.
type FileSnapshot struct {
	Content []byte
	SHA256  string
	Size    int64
}

const fileReadScript = `IFS= read -r p || exit 1
case "$p" in
  /*) ;;
  *) printf "HOMETOWER_FILE_NOT_FOUND\n" >&2; exit 11 ;;
esac
case "$p" in
  *"/../"*|*"/.."|*"/./"*|*"/."|*/) printf "HOMETOWER_FILE_NOT_FOUND\n" >&2; exit 11 ;;
esac
if [ -L "$p" ]; then printf "HOMETOWER_FILE_SYMLINK\n" >&2; exit 13; fi
if command -v readlink >/dev/null 2>&1; then
  rp=$(readlink -f -- "$p" 2>/dev/null)
  if [ -z "$rp" ]; then printf "HOMETOWER_FILE_NOT_FOUND\n" >&2; exit 12; fi
  if [ "$rp" != "$p" ]; then printf "HOMETOWER_FILE_SYMLINK\n" >&2; exit 13; fi
fi
if [ ! -e "$p" ]; then printf "HOMETOWER_FILE_NOT_FOUND\n" >&2; exit 12; fi
if [ ! -f "$p" ]; then printf "HOMETOWER_FILE_NOT_REGULAR\n" >&2; exit 14; fi
if [ ! -r "$p" ]; then printf "HOMETOWER_FILE_UNREADABLE\n" >&2; exit 15; fi
size=$(wc -c < "$p" | tr -d " ") || { printf "HOMETOWER_FILE_UNREADABLE\n" >&2; exit 15; }
case "$size" in ""|*[!0-9]*) printf "HOMETOWER_FILE_UNREADABLE\n" >&2; exit 15 ;; esac
if [ "$size" -gt 32768 ]; then printf "HOMETOWER_FILE_TOO_LARGE\n" >&2; exit 16; fi
if command -v sha256sum >/dev/null 2>&1; then sha=$(sha256sum "$p" | cut -d " " -f 1); elif command -v shasum >/dev/null 2>&1; then sha=$(shasum -a 256 "$p" | cut -d " " -f 1); else printf "HOMETOWER_FILE_UNREADABLE\n" >&2; exit 15; fi
if [ -z "$sha" ]; then printf "HOMETOWER_FILE_UNREADABLE\n" >&2; exit 15; fi
if ! command -v base64 >/dev/null 2>&1; then printf "HOMETOWER_FILE_UNREADABLE\n" >&2; exit 15; fi
printf "BEGIN_HOMETOWER_FILE_V1\nOK\n%s\n%s\n" "$size" "$sha"
base64 < "$p" | tr -d "\n\r"
printf "\nEND_HOMETOWER_FILE_V1\n"`

// FileReadCommand is the single fixed command used to read an owner
// registered small text file. The path is supplied on standard input, never
// interpolated into the command line.
const FileReadCommand = "sh -c '" + fileReadScript + "'"

// ValidateRegisteredPath checks the lexical shape of an owner registered
// absolute POSIX path. It refuses traversal segments, control characters and
// obviously sensitive locations before anything reaches a device.
func ValidateRegisteredPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("a file path is required")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("the file path contains a control character")
		}
	}
	if !strings.HasPrefix(raw, "/") {
		return "", errors.New("the file path must be an absolute Linux path")
	}
	if path.Clean(raw) != raw {
		return "", errors.New("the file path must be canonical and must not contain traversal segments")
	}
	lower := strings.ToLower(raw)
	for _, needle := range []string{
		"/.ssh", "/.gnupg", "/.aws", "/.config/gcloud", "/.kube",
		"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/proc/", "/sys/", "/dev/",
	} {
		if strings.Contains(lower, needle) {
			return "", errors.New("sensitive system or credential locations cannot be registered")
		}
	}
	for _, suffix := range []string{".pem", ".key", ".p12", ".pfx", ".kdbx", ".gpg", ".asc"} {
		if strings.HasSuffix(lower, suffix) {
			return "", errors.New("credential or key files cannot be registered")
		}
	}
	base := strings.ToLower(path.Base(raw))
	if strings.HasPrefix(base, "id_rsa") || strings.HasPrefix(base, "id_ed25519") ||
		strings.HasPrefix(base, "id_ecdsa") || strings.HasPrefix(base, "id_dsa") ||
		strings.Contains(base, "authorized_keys") || strings.Contains(base, "known_hosts") {
		return "", errors.New("SSH key files cannot be registered")
	}
	return raw, nil
}

// ValidateTextContent reports whether content is ordinary UTF-8 text without
// NUL or unexpected control bytes. Newlines, carriage returns and tabs are
// allowed.
func ValidateTextContent(content []byte) error {
	if !utf8.Valid(content) {
		return ErrFileInvalidText
	}
	for _, b := range content {
		if b == 0 || (b < 0x20 && b != '\n' && b != '\r' && b != '\t') || b == 0x7f {
			return ErrFileInvalidText
		}
	}
	return nil
}

// ParseFileFrame strictly parses and validates one framed file answer.
func ParseFileFrame(out []byte, maxBytes int) (FileSnapshot, error) {
	if maxBytes <= 0 || maxBytes > MaxRegisteredFileBytes {
		maxBytes = MaxRegisteredFileBytes
	}
	if !strings.HasSuffix(string(out), "\n") {
		return FileSnapshot{}, fmt.Errorf("%w: missing frame terminator", ErrFileUnreadable)
	}
	raw := strings.TrimSuffix(string(out), "\n")
	if strings.Contains(raw, "\r") {
		return FileSnapshot{}, fmt.Errorf("%w: carriage return in frame", ErrFileUnreadable)
	}
	lines := strings.Split(raw, "\n")
	if len(lines) != 6 || lines[0] != "BEGIN_HOMETOWER_FILE_V1" ||
		lines[1] != "OK" || lines[5] != "END_HOMETOWER_FILE_V1" {
		return FileSnapshot{}, fmt.Errorf("%w: malformed frame", ErrFileUnreadable)
	}
	size, err := strconv.ParseInt(lines[2], 10, 64)
	if err != nil || size < 0 {
		return FileSnapshot{}, fmt.Errorf("%w: malformed size", ErrFileUnreadable)
	}
	if size > int64(maxBytes) {
		return FileSnapshot{}, ErrFileTooLarge
	}
	digest := lines[3]
	if len(digest) != 64 || strings.ToLower(digest) != digest {
		return FileSnapshot{}, fmt.Errorf("%w: malformed digest", ErrFileUnreadable)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return FileSnapshot{}, fmt.Errorf("%w: malformed digest", ErrFileUnreadable)
	}
	decoded, err := base64.StdEncoding.DecodeString(lines[4])
	if err != nil {
		return FileSnapshot{}, fmt.Errorf("%w: malformed content encoding", ErrFileUnreadable)
	}
	if int64(len(decoded)) != size {
		return FileSnapshot{}, fmt.Errorf("%w: content length mismatch", ErrFileUnreadable)
	}
	sum := sha256.Sum256(decoded)
	if hex.EncodeToString(sum[:]) != digest {
		return FileSnapshot{}, fmt.Errorf("%w: content digest mismatch", ErrFileUnreadable)
	}
	if err := ValidateTextContent(decoded); err != nil {
		return FileSnapshot{}, err
	}
	return FileSnapshot{Content: decoded, SHA256: digest, Size: size}, nil
}

func mapRemoteFileError(err error) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	switch {
	case strings.Contains(text, "HOMETOWER_FILE_SYMLINK"):
		return ErrFileSymlink
	case strings.Contains(text, "HOMETOWER_FILE_TOO_LARGE"):
		return ErrFileTooLarge
	case strings.Contains(text, "HOMETOWER_FILE_NOT_REGULAR"):
		return ErrFileNotRegular
	case strings.Contains(text, "HOMETOWER_FILE_NOT_FOUND"):
		return ErrFileNotFound
	case strings.Contains(text, "HOMETOWER_FILE_UNREADABLE"):
		return ErrFileUnreadable
	case strings.Contains(text, "HOMETOWER_FILE_INVALID_TEXT"):
		return ErrFileInvalidText
	default:
		return err
	}
}

// ReadTextFile reads one owner-registered small text file over the pinned
// connection using the fixed helper command. The path is validated locally
// and passed on standard input; the frame is bounds, digest and text checked.
func (c *Conn) ReadTextFile(ctx context.Context, path string, maxBytes int) (FileSnapshot, error) {
	if maxBytes <= 0 || maxBytes > MaxRegisteredFileBytes {
		maxBytes = MaxRegisteredFileBytes
	}
	validated, err := ValidateRegisteredPath(path)
	if err != nil {
		return FileSnapshot{}, ErrFileNotFound
	}
	frameLimit := base64.StdEncoding.EncodedLen(maxBytes) + 4096
	out, err := c.runSession(ctx, FileReadCommand, []byte(validated+"\n"), frameLimit, DefaultMaxStderr, true)
	if err != nil {
		return FileSnapshot{}, mapRemoteFileError(err)
	}
	return ParseFileFrame(out, maxBytes)
}
