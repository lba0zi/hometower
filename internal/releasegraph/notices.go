package releasegraph

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type noticeKind string

const (
	kindGoStdlib noticeKind = "go-stdlib"
	kindGoModule noticeKind = "go-module"
	kindNpm      noticeKind = "npm"
)

var kindOrder = map[noticeKind]int{
	kindGoStdlib: 0,
	kindGoModule: 1,
	kindNpm:      2,
}

type noticeEntry struct {
	Kind    noticeKind
	Name    string
	Version string
	File    string
	Text    string
}

// WriteNotices reproduces license text for exactly the shipped dependencies.
func WriteNotices(out string, components []Component) error {
	var entries []noticeEntry
	for _, c := range components {
		if c.Kind == "app" || c.Scope != "required" {
			continue
		}
		if len(c.Dirs) == 0 {
			return fmt.Errorf("no license source directory for %s@%s", c.Name, c.Version)
		}
		kind := kindGoModule
		switch c.Kind {
		case "npm":
			kind = kindNpm
		case "go-stdlib":
			kind = kindGoStdlib
		}

		// Keep each distinct license text, including across pnpm peer variants.
		seen := map[noticeEntry]bool{}
		for _, dir := range c.Dirs {
			files, err := collectLicenseFiles(dir)
			if err != nil {
				return fmt.Errorf("%s@%s: %w", c.Name, c.Version, err)
			}
			for _, file := range files {
				text, err := readLicenseText(filepath.Join(dir, file))
				if err != nil {
					return fmt.Errorf("%s@%s: %w", c.Name, c.Version, err)
				}
				entry := noticeEntry{Kind: kind, Name: c.Name, Version: c.Version, File: file, Text: text}
				if !seen[entry] {
					entries = append(entries, entry)
					seen[entry] = true
				}
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	return os.WriteFile(out, formatNotices(sortNotices(entries)), 0o644)
}

func collectLicenseFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := []string{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if !isLicenseFileName(entry.Name()) {
			continue
		}
		info, err := os.Stat(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		files = append(files, entry.Name())
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("no LICENSE, COPYING or NOTICE file in %s", dir)
	}
	return files, nil
}

func isLicenseFileName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	for _, prefix := range []string{"LICENSE", "LICENCE", "COPYING", "NOTICE"} {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

func readLicenseText(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = strings.TrimRight(text, "\n")
	if strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return text, nil
}

func sortNotices(entries []noticeEntry) []noticeEntry {
	sorted := append([]noticeEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := noticeKindRank(sorted[i].Kind), noticeKindRank(sorted[j].Kind)
		if ri != rj {
			return ri < rj
		}
		if sorted[i].Name != sorted[j].Name {
			return sorted[i].Name < sorted[j].Name
		}
		if sorted[i].Version != sorted[j].Version {
			return sorted[i].Version < sorted[j].Version
		}
		return sorted[i].File < sorted[j].File
	})
	return sorted
}

func noticeKindRank(kind noticeKind) int {
	if rank, ok := kindOrder[kind]; ok {
		return rank
	}
	return len(kindOrder)
}

// formatNotices renders the sorted entries into the deterministic notice file.
func formatNotices(entries []noticeEntry) []byte {
	var b strings.Builder
	b.WriteString("HomeTower Third-Party Notices\n")
	b.WriteString("=============================\n\n")
	b.WriteString("This file reproduces the copyright notices and license texts of the\n")
	b.WriteString("third-party software distributed with HomeTower. The same components are\n")
	b.WriteString("listed in NOTICE and in the CycloneDX bill of materials.\n")

	for _, entry := range sortNotices(entries) {
		b.WriteString("\n")
		b.WriteString(strings.Repeat("=", 80))
		b.WriteString("\n")
		switch entry.Kind {
		case kindGoStdlib:
			fmt.Fprintf(&b, "Go standard library %s\n", entry.Version)
		case kindGoModule:
			fmt.Fprintf(&b, "Go module %s %s\n", entry.Name, entry.Version)
		case kindNpm:
			fmt.Fprintf(&b, "Frontend package %s %s\n", entry.Name, entry.Version)
		default:
			fmt.Fprintf(&b, "%s %s %s\n", entry.Kind, entry.Name, entry.Version)
		}
		fmt.Fprintf(&b, "File: %s\n", entry.File)
		b.WriteString(strings.Repeat("-", 80))
		b.WriteString("\n")
		b.WriteString(strings.TrimRight(entry.Text, "\n"))
		b.WriteString("\n")
	}
	return []byte(b.String())
}
