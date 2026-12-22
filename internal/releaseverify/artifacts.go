// Package releaseverify validates the complete set of publishable artifacts.
package releaseverify

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const checksums = "SHA256SUMS"
const notices = "THIRD_PARTY_NOTICES.txt"

var versionPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
var targets = []struct{ os, arch, ext string }{
	{"darwin", "amd64", ".tar.gz"}, {"darwin", "arm64", ".tar.gz"},
	{"linux", "amd64", ".tar.gz"}, {"linux", "arm64", ".tar.gz"},
	{"windows", "amd64", ".zip"}, {"windows", "arm64", ".zip"},
}

// Verify returns the exact paths that passed validation, including SHA256SUMS.
// The publisher and attestor use this list as their input.
func Verify(dir, version, commit string) ([]string, error) {
	if !versionPattern.MatchString(version) {
		return nil, fmt.Errorf("invalid artifact version")
	}
	prefix := "hometower-" + version + "-"
	sbomName := prefix + "sbom.cdx.json"
	names := []string{checksums, sbomName}
	for _, t := range targets {
		names = append(names, prefix+t.os+"-"+t.arch+t.ext)
	}
	if err := verifyChecksums(dir, names); err != nil {
		return nil, err
	}
	components, err := readSBOM(filepath.Join(dir, sbomName), strings.TrimPrefix(version, "v"))
	if err != nil {
		return nil, err
	}
	var first []byte
	linked := map[string]bool{}
	for _, t := range targets {
		name := prefix + t.os + "-" + t.arch + t.ext
		data, err := readArchive(filepath.Join(dir, name), strings.TrimSuffix(name, t.ext), t.os)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		exe := ""
		if t.os == "windows" {
			exe = ".exe"
		}
		for _, program := range []string{"hometowerd", "hometower-mcp"} {
			info, err := binaryIdentity(data[program+exe], program, version, t.os, t.arch)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", name, program, err)
			}
			if commit != "" {
				found := false
				for _, setting := range info.Settings {
					if setting.Key == "vcs.revision" && setting.Value == commit {
						found = true
					}
				}
				if !found {
					return nil, fmt.Errorf("%s/%s does not identify the selected source commit", name, program)
				}
			}
			if !components["Go standard library "+info.GoVersion] {
				return nil, fmt.Errorf("%s/%s standard library version is missing from the shipped SBOM", name, program)
			}
			for _, dep := range info.Deps {
				heading := "Go module " + dep.Path + " " + dep.Version
				linked[heading] = true
				if !components[heading] {
					return nil, fmt.Errorf("%s/%s links %s, missing from the shipped SBOM", name, program, heading)
				}
			}
		}
		note := data[notices]
		for heading := range components {
			if !bytes.Contains(note, []byte("\n"+heading+"\nFile: ")) {
				return nil, fmt.Errorf("%s lacks the notice for %s", name, heading)
			}
		}
		// Every archive must carry byte-for-byte identical notice text.
		if first == nil {
			first = note
		} else if !bytes.Equal(first, note) {
			return nil, fmt.Errorf("%s disagrees with the other archives' third-party notices", name)
		}
	}
	for heading := range components {
		if strings.HasPrefix(heading, "Go module ") && !linked[heading] {
			return nil, fmt.Errorf("shipped SBOM lists %s, which none of the binaries link", heading)
		}
	}
	for i, name := range names {
		names[i] = filepath.Join(dir, name)
	}
	return names, nil
}

func verifyChecksums(dir string, names []string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	expected := map[string]bool{}
	for _, name := range names {
		expected[name] = true
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !expected[entry.Name()] || !info.Mode().IsRegular() {
			return fmt.Errorf("unexpected release directory entry %q", entry.Name())
		}
	}
	if len(entries) != len(names) {
		return fmt.Errorf("release directory is missing required files")
	}
	raw, err := os.ReadFile(filepath.Join(dir, checksums))
	if err != nil {
		return err
	}
	delete(expected, checksums)
	for line := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\n"), "\n") {
		digest, name, ok := strings.Cut(line, "  ")
		if !ok || !expected[name] {
			return fmt.Errorf("unknown, duplicate or invalid SHA256SUMS entry")
		}
		delete(expected, name)
		file, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		hash := sha256.New()
		_, err = io.Copy(hash, file)
		closeErr := file.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if hex.EncodeToString(hash.Sum(nil)) != digest {
			return fmt.Errorf("%s digest differs from SHA256SUMS", name)
		}
	}
	if len(expected) != 0 {
		return fmt.Errorf("SHA256SUMS is missing required files")
	}
	return nil
}

func readSBOM(file, version string) (map[string]bool, error) {
	type component struct {
		Name, Version, Scope string
		Properties           []struct{ Name, Value string }
	}
	var bom struct {
		BomFormat, SpecVersion string
		Metadata               struct{ Component component }
		Components             []component
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(data, &bom); err != nil {
		return nil, err
	}
	if bom.BomFormat != "CycloneDX" || bom.SpecVersion != "1.5" || bom.Metadata.Component.Name != "hometower" || bom.Metadata.Component.Version != version {
		return nil, fmt.Errorf("unexpected SBOM format, application or version")
	}
	components := map[string]bool{}
	for _, c := range bom.Components {
		if c.Scope != "required" {
			continue
		}
		heading := ""
		for _, prop := range c.Properties {
			if prop.Name != "hometower:kind" {
				continue
			}
			switch prop.Value {
			case "go":
				heading = "Go module "
			case "go-stdlib":
				heading = "Go standard library "
			case "npm":
				heading = "Frontend package "
			}
		}
		if heading == "" || c.Name == "" || c.Version == "" {
			return nil, fmt.Errorf("unrecognized required SBOM component")
		}
		if heading == "Go standard library " {
			components[heading+c.Version] = true
		} else {
			components[heading+c.Name+" "+c.Version] = true
		}
	}
	if len(components) == 0 {
		return nil, fmt.Errorf("SBOM has no shipped dependencies")
	}
	return components, nil
}

func readArchive(file, root, goos string) (map[string][]byte, error) {
	wanted := map[string]os.FileMode{
		"LICENSE": 0o644, "NOTICE": 0o644, notices: 0o644, "README.md": 0o644, "README.zh-CN.md": 0o644,
		"docs/assets/hometower-lockup-dark.svg": 0o644, "docs/assets/hometower-lockup-light.svg": 0o644,
	}
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	wanted["hometowerd"+ext] = 0o755
	wanted["hometower-mcp"+ext] = 0o755
	result := map[string][]byte{}
	seen := map[string]bool{}
	entry := func(name string, mode os.FileMode, read func() ([]byte, error)) error {
		name = strings.TrimSuffix(name, "/")
		if seen[name] {
			return fmt.Errorf("duplicate archive entry %q", name)
		}
		seen[name] = true
		if mode.IsDir() && (name == root || name == root+"/docs" || name == root+"/docs/assets") {
			return nil
		}
		relative, ok := strings.CutPrefix(name, root+"/")
		if !ok || !mode.IsRegular() || wanted[relative] == 0 || mode != wanted[relative] {
			return fmt.Errorf("unexpected entry %q or incorrect mode", name)
		}
		data, err := read()
		if err != nil {
			return err
		}
		if len(data) == 0 {
			return fmt.Errorf("empty archive entry %q", name)
		}
		result[relative] = data
		return nil
	}
	if ext != "" {
		archive, err := zip.OpenReader(file)
		if err != nil {
			return nil, err
		}
		defer archive.Close()
		for _, item := range archive.File {
			err := entry(item.Name, item.Mode(), func() ([]byte, error) {
				r, err := item.Open()
				if err != nil {
					return nil, err
				}
				defer r.Close()
				return readEntry(r)
			})
			if err != nil {
				return nil, err
			}
		}
	} else {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		tarball := tar.NewReader(gz)
		for {
			item, err := tarball.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if err = entry(item.Name, item.FileInfo().Mode(), func() ([]byte, error) { return readEntry(tarball) }); err != nil {
				return nil, err
			}
		}
		if _, err := io.Copy(io.Discard, gz); err != nil {
			return nil, err
		}
	}
	if len(result) != len(wanted) {
		return nil, fmt.Errorf("archive is missing required files")
	}
	return result, nil
}

func readEntry(r io.Reader) ([]byte, error) {
	const maxSize = 128 << 20
	data, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if len(data) > maxSize {
		return nil, fmt.Errorf("archive entry exceeds %d bytes", maxSize)
	}
	return data, err
}
