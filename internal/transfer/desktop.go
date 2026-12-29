package transfer

import (
	"context"
	"errors"
	"io/fs"
	"regexp"
	"strings"

	"github.com/pkg/sftp"
)

var windowsDeviceName = regexp.MustCompile(`(?i)^(con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³]) *(\.|$)`)

func desktopName(n string) bool {
	if !validName(n) || strings.ContainsAny(n, `:"<>|*?~`) || strings.HasSuffix(n, ".") || windowsDeviceName.MatchString(n) {
		return false
	}
	switch strings.ToLower(n) {
	case "appdata", "library", "startup", "start menu", "windows powershell", "windowspowershell", "powershell", "ntuser.dat", "desktop.ini":
		return false
	}
	return true
}

// ValidDesktop applies identical restrictions to source and destination,
// including every intermediate component and the original name of a backup.
func (q Request) ValidDesktop() bool {
	if !q.Valid() || q.RootID != "" || q.Backup != "" && origin(q.Backup) == "" {
		return false
	}
	for _, p := range []string{q.Dir, q.Name, q.Dest} {
		if p != "" {
			for n := range strings.SplitSeq(p, "/") {
				if !desktopName(n) {
					return false
				}
			}
		}
	}
	return true
}

func desktopHome(home string) bool {
	if home == "/" || strings.Contains(home, "\\") {
		return false
	}
	parts := strings.Split(home[1:], "/")
	for i, n := range parts {
		if i == 0 && len(n) == 2 && n[1] == ':' && (n[0] >= 'a' && n[0] <= 'z' || n[0] >= 'A' && n[0] <= 'Z') {
			if len(parts) == 1 {
				return false
			}
			continue
		}
		if !desktopName(n) {
			return false
		}
	}
	return true
}

func canonicalFile(c *sftp.Client, p string, missingOK bool) bool {
	st, err := c.Lstat(p)
	if err != nil {
		return missingOK && errors.Is(err, fs.ErrNotExist)
	}
	if !st.Mode().IsRegular() {
		return false
	}
	real, err := c.RealPath(p)
	return err == nil && real == p
}

// RunDesktop is confined to the SSH home, with no registered files or
// additional roots. Only authenticated v2 backups are eligible for restore.
func RunDesktop(ctx context.Context, c *sftp.Client, q Request, approve func(Stamp) bool, key BackupKey) Result {
	if !q.ValidDesktop() || q.Write() && approve == nil {
		return Result{Outcome: "blocked"}
	}
	return RunAt(ctx, c, q, nil, approve, Root{desktop: true}, key)
}
