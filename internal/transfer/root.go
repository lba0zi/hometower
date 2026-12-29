package transfer

import (
	"path"
	"strings"

	"github.com/pkg/sftp"
)

// Root is selected by opaque ID. A file operation never supplies its own path.
type Root struct {
	desktop  bool
	ID       string `json:"id"`
	Path     string `json:"path"`
	Writable bool   `json:"writable"`
}

func ValidRoot(p string) bool {
	if !path.IsAbs(p) || p == "/" || path.Clean(p) != p || len(p) > 1024 || strings.Count(p, "/") > 24 {
		return false
	}
	parts := strings.Split(p[1:], "/")
	switch parts[0] {
	case "proc", "sys", "dev":
		return false
	}
	for _, part := range parts {
		if !validName(part) {
			return false
		}
	}
	return true
}
func Overlap(a, b string) bool {
	return a == b || a == "/" || b == "/" || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}
func verifyRoot(c *sftp.Client, p string) bool {
	if !ValidRoot(p) {
		return false
	}
	dir := "/"
	for _, part := range strings.Split(p[1:], "/") {
		dir = path.Join(dir, part)
		st, err := c.Lstat(dir)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return false
		}
	}
	real, err := c.RealPath(p)
	return err == nil && real == p
}

// CheckRoot validates the proposed boundary without reading file contents.
func CheckRoot(c *sftp.Client, p string) bool {
	home, err := c.RealPath(".")
	return err == nil && path.IsAbs(home) && path.Clean(home) == home && !Overlap(home, p) && verifyRoot(c, p)
}
