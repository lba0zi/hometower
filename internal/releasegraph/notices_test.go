package releasegraph

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestFormatNoticesSortsDeterministically(t *testing.T) {
	entries := []noticeEntry{
		{Kind: kindNpm, Name: "scheduler", Version: "0.25.0", File: "LICENSE", Text: "MIT scheduler"},
		{Kind: kindGoModule, Name: "modernc.org/sqlite", Version: "v1.46.0", File: "LICENSE", Text: "BSD sqlite"},
		{Kind: kindNpm, Name: "react", Version: "19.1.0", File: "LICENSE", Text: "MIT react"},
		{Kind: kindGoModule, Name: "golang.org/x/crypto", Version: "v0.48.0", File: "LICENSE", Text: "BSD crypto"},
		{Kind: kindGoStdlib, Name: "Go standard library", Version: "go1.24.0", File: "LICENSE", Text: "BSD go"},
	}

	first := formatNotices(entries)
	shuffled := []noticeEntry{entries[3], entries[1], entries[4], entries[0], entries[2]}
	second := formatNotices(shuffled)
	if string(first) != string(second) {
		t.Fatal("formatting the same entries in a different order must produce identical bytes")
	}

	text := string(first)
	for _, want := range []string{
		"HomeTower Third-Party Notices",
		"Go standard library go1.24.0",
		"Go module golang.org/x/crypto v0.48.0",
		"Go module modernc.org/sqlite v1.46.0",
		"Frontend package react 19.1.0",
		"Frontend package scheduler 0.25.0",
		"File: LICENSE",
		"BSD crypto",
		"MIT react",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("formatted notices must contain %q:\n%s", want, text)
		}
	}

	order := []string{
		"Go standard library go1.24.0",
		"Go module golang.org/x/crypto",
		"Go module modernc.org/sqlite",
		"Frontend package react",
		"Frontend package scheduler",
	}
	last := -1
	for _, needle := range order {
		index := strings.Index(text, needle)
		if index < 0 {
			t.Fatalf("formatted notices are missing %q", needle)
		}
		if index <= last {
			t.Fatalf("%q must appear after the previous component", needle)
		}
		last = index
	}
}

func TestCollectLicenseFilesFailsClosedAndSorts(t *testing.T) {
	dir := t.TempDir()
	if _, err := collectLicenseFiles(dir); err == nil {
		t.Fatal("a directory without a license file must fail closed")
	}

	writeTestFile(t, filepath.Join(dir, "NOTICE"), "notice text")
	writeTestFile(t, filepath.Join(dir, "LICENSE-MIT.md"), "mit text")
	writeTestFile(t, filepath.Join(dir, "README.md"), "not a license")
	if err := os.Mkdir(filepath.Join(dir, "LICENSE-dir"), 0o755); err != nil {
		t.Fatalf("create a license-named directory: %v", err)
	}

	files, err := collectLicenseFiles(dir)
	if err != nil {
		t.Fatalf("collect license files: %v", err)
	}
	want := []string{"LICENSE-MIT.md", "NOTICE"}
	if strings.Join(files, ",") != strings.Join(want, ",") {
		t.Fatalf("unexpected license files %v, want %v", files, want)
	}
}
