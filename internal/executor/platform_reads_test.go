package executor

import (
	"github.com/lba0zi/hometower/internal/domain"
	"strings"
	"testing"
)

func TestPlatformRejectsInvalidExport(t *testing.T) {
	for _, s := range []string{"", ".env", "'x'.txt", "file/../data.txt", "data.log\n", "x;id.txt", "b$(x).csv", "abc*.txt", "-danger.json", "a.b.txt", "x.zip", strings.Repeat("x", 65) + ".csv"} {
		if PlatformCommand(domain.OSFamilyAndroid, "download", s) != "" {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"HT1 3\nYQ==\ndone", "HT1 65537\nx\ndone", "HT1 1\nYQ==", "not a frame", "HT1 1\n!\ndone", "HT1 1\nYQ==\ndone\nwarning"} {
		r := ParsePlatform(domain.OSFamilyAndroid, "download", []byte(s))
		if r.Outcome == "ok" || r.Files != nil {
			t.Fatal("invalid frame")
		}
	}
}
func TestPlatformRejectsUnsafeRows(t *testing.T) {
	for _, s := range []string{"0 512 940\ndone", "8 -1 0\ndone", "8 512 45\n<script>\ndone", "8 1024 2\nlaunchctl\n"} {
		r := ParsePlatform(domain.OSFamilyMacOS, "inspect", []byte(s))
		if r.Outcome == "ok" || len(r.Tools) != 0 || r.MemoryMiB != 0 {
			t.Fatal("invalid metrics")
		}
	}
	for _, s := range []string{"a.b Running\n../x Running\n<script> Running\nOther notrunning", "a.b Running\na.b Stopped"} {
		r := ParsePlatform(domain.OSFamilyWindows, "services", []byte(s))
		if len(r.Services) != 1 || r.Services[0].Name != "a.b" {
			t.Fatal("unsafe service")
		}
	}
}
