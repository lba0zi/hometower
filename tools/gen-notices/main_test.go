package main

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

func TestCollectGoModuleNoticesExcludesMainAndFailsClosed(t *testing.T) {
	missing := t.TempDir()
	if _, err := collectGoModuleNotices([]goModule{
		{Path: "github.com/lba0zi/hometower", Main: true, Dir: missing},
		{Path: "example.com/missing", Version: "v1.0.0", Dir: missing},
	}); err == nil {
		t.Fatal("a module without a license file must fail closed")
	} else if !strings.Contains(err.Error(), "example.com/missing") {
		t.Fatalf("the failure must name the module, got %v", err)
	}

	moduleDir := t.TempDir()
	writeTestFile(t, filepath.Join(moduleDir, "LICENSE"), "MIT license\r\nPermission is hereby granted\r\n")
	entries, err := collectGoModuleNotices([]goModule{
		{Path: "github.com/lba0zi/hometower", Main: true, Dir: missing},
		{Path: "example.com/lib", Version: "v1.2.3", Dir: moduleDir},
	})
	if err != nil {
		t.Fatalf("collect module notices: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected one module entry, got %d", len(entries))
	}
	entry := entries[0]
	if entry.Kind != kindGoModule || entry.Name != "example.com/lib" || entry.Version != "v1.2.3" || entry.File != "LICENSE" {
		t.Fatalf("unexpected module entry: %+v", entry)
	}
	if strings.Contains(entry.Text, "\r") {
		t.Fatalf("license text must have normalized newlines, got %q", entry.Text)
	}
	if !strings.HasSuffix(entry.Text, "Permission is hereby granted") {
		t.Fatalf("license text must be preserved, got %q", entry.Text)
	}
}

func TestCollectNpmNoticesFollowsRuntimeClosure(t *testing.T) {
	web := t.TempDir()
	writeTestFile(t, filepath.Join(web, "package.json"), `{"dependencies":{"demo-lib":"1.0.0"}}`)
	writeTestFile(t, filepath.Join(web, "node_modules", "demo-lib", "package.json"),
		`{"name":"demo-lib","version":"1.0.0","dependencies":{"demo-dep":"1.0.0"}}`)
	writeTestFile(t, filepath.Join(web, "node_modules", "demo-lib", "LICENSE"), "demo lib license")
	writeTestFile(t, filepath.Join(web, "node_modules", "demo-dep", "package.json"),
		`{"name":"demo-dep","version":"1.0.0"}`)
	writeTestFile(t, filepath.Join(web, "node_modules", "demo-dep", "LICENSE"), "demo dep license")

	entries, err := collectNpmNotices(web)
	if err != nil {
		t.Fatalf("collect npm notices: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected direct and transitive packages, got %+v", entries)
	}
	names := []string{}
	for _, entry := range entries {
		if entry.Kind != kindNpm {
			t.Fatalf("unexpected kind %s", entry.Kind)
		}
		names = append(names, entry.Name)
	}
	sortStrings(names)
	if got := strings.Join(names, ","); got != "demo-dep,demo-lib" {
		t.Fatalf("unexpected npm closure %s", got)
	}

	if err := os.Remove(filepath.Join(web, "node_modules", "demo-dep", "LICENSE")); err != nil {
		t.Fatalf("remove the dependency license: %v", err)
	}
	if _, err := collectNpmNotices(web); err == nil {
		t.Fatal("a runtime package without a license file must fail closed")
	} else if !strings.Contains(err.Error(), "demo-dep") {
		t.Fatalf("the failure must name the package, got %v", err)
	}
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
