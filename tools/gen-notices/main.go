// Command gen-notices writes a deterministic third-party notices file for a
// HomeTower release.
//
// It is a plain Go program with no third party dependency: everything it
// needs is already in the repository, in the module cache or in
// web/node_modules, so a release never depends on an external generator.
//
// The file reproduces the actual license and copyright notice text of every
// component shipped in the release archives:
//
//   - the Go standard library LICENSE from the toolchain GOROOT,
//   - every Go module in the build graph ("go list -m -json all", excluding
//     the main module), reading its LICENSE*/COPYING*/NOTICE* files,
//   - every runtime frontend package reachable from web/package.json
//     dependencies through web/node_modules, reading its LICENSE*/NOTICE*
//     files.
//
// A component with no readable license file fails the generation closed: a
// release never ships without the notice text it is required to carry.
//
// The output is deterministic for a given input: entries are sorted by kind,
// name, version and file name, and no timestamp or local path is written.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

type goModule struct {
	Path     string
	Version  string
	Main     bool
	Indirect bool
	Dir      string
}

type npmPackage struct {
	Name    string
	Version string
	Dir     string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gen-notices: "+err.Error())
		os.Exit(1)
	}
}

func run(argv []string) error {
	flags := flag.NewFlagSet("gen-notices", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	out := flags.String("out", filepath.Join("dist", "THIRD_PARTY_NOTICES.txt"), "write the third-party notices to this path")
	webDir := flags.String("web", "web", "frontend directory holding package.json and node_modules")
	if err := flags.Parse(argv); err != nil {
		return err
	}
	if strings.TrimSpace(*out) == "" {
		return errors.New("an output path is required")
	}

	entries, err := collectNotices(*webDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		return fmt.Errorf("create the output directory: %w", err)
	}
	if err := os.WriteFile(*out, formatNotices(entries), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", *out, err)
	}
	fmt.Printf("gen-notices: wrote %s (%d license file(s))\n", *out, len(entries))
	return nil
}

// collectNotices gathers the license text of every component in the release.
func collectNotices(webDir string) ([]noticeEntry, error) {
	goroot, err := goRoot()
	if err != nil {
		return nil, err
	}
	entries := []noticeEntry{}
	stdlib, err := collectStdlibNotices(goroot)
	if err != nil {
		return nil, err
	}
	entries = append(entries, stdlib...)

	modules, err := goModules()
	if err != nil {
		return nil, err
	}
	goEntries, err := collectGoModuleNotices(modules)
	if err != nil {
		return nil, err
	}
	entries = append(entries, goEntries...)

	npmEntries, err := collectNpmNotices(webDir)
	if err != nil {
		return nil, err
	}
	entries = append(entries, npmEntries...)
	return sortNotices(entries), nil
}

// goRoot finds a GOROOT that carries the Go standard library LICENSE.
func goRoot() (string, error) {
	candidates := []string{runtime.GOROOT()}
	if out, err := exec.Command("go", "env", "GOROOT").Output(); err == nil {
		candidates = append(candidates, strings.TrimSpace(string(out)))
	}
	for _, root := range candidates {
		if root == "" {
			continue
		}
		info, err := os.Stat(filepath.Join(root, "LICENSE"))
		if err == nil && info.Mode().IsRegular() {
			return root, nil
		}
	}
	return "", errors.New("cannot find the Go standard library LICENSE under GOROOT")
}

func collectStdlibNotices(goroot string) ([]noticeEntry, error) {
	text, err := readLicenseText(filepath.Join(goroot, "LICENSE"))
	if err != nil {
		return nil, fmt.Errorf("read the Go standard library license: %w", err)
	}
	return []noticeEntry{{
		Kind:    kindGoStdlib,
		Name:    "Go standard library",
		Version: runtime.Version(),
		File:    "LICENSE",
		Text:    text,
	}}, nil
}

// goModules runs "go list -m -json all" and decodes the stream of objects.
func goModules() ([]goModule, error) {
	cmd := exec.Command("go", "list", "-m", "-json", "all")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list -m -json all: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(out)))
	modules := []goModule{}
	for {
		var module goModule
		if err := decoder.Decode(&module); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decode the module list: %w", err)
		}
		modules = append(modules, module)
	}
	if len(modules) == 0 {
		return nil, errors.New("go list returned no module")
	}
	return modules, nil
}

// collectGoModuleNotices reads the license files of every non-main module.
func collectGoModuleNotices(modules []goModule) ([]noticeEntry, error) {
	entries := []noticeEntry{}
	for _, module := range modules {
		if module.Main {
			continue
		}
		if strings.TrimSpace(module.Path) == "" {
			return nil, errors.New("go list returned a module without a path")
		}
		moduleDir, err := goModuleDir(module)
		if err != nil {
			return nil, err
		}
		files, err := collectLicenseFiles(moduleDir)
		if err != nil {
			return nil, fmt.Errorf("module %s: %w", module.Path, err)
		}
		for _, file := range files {
			text, err := readLicenseText(filepath.Join(moduleDir, file))
			if err != nil {
				return nil, fmt.Errorf("module %s: %w", module.Path, err)
			}
			entries = append(entries, noticeEntry{
				Kind:    kindGoModule,
				Name:    module.Path,
				Version: module.Version,
				File:    file,
				Text:    text,
			})
		}
	}
	return entries, nil
}

// goModuleDir returns the source directory of a module. A graph-only module
// can be missing from the module cache even though it appears in "go list -m
// -json all"; download that exact pinned version once so its license can be
// read instead of skipping a component.
func goModuleDir(module goModule) (string, error) {
	if strings.TrimSpace(module.Dir) != "" {
		return module.Dir, nil
	}
	if strings.TrimSpace(module.Version) == "" {
		return "", fmt.Errorf("module %s has no source directory", module.Path)
	}
	cmd := exec.Command("go", "mod", "download", "-json", module.Path+"@"+module.Version)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("module %s@%s is not in the module cache and could not be downloaded: %w", module.Path, module.Version, err)
	}
	var info struct {
		Dir   string `json:"Dir"`
		Error string `json:"Error"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		return "", fmt.Errorf("decode go mod download output for %s: %w", module.Path, err)
	}
	if info.Error != "" || strings.TrimSpace(info.Dir) == "" {
		return "", fmt.Errorf("module %s@%s has no source directory: %s", module.Path, module.Version, info.Error)
	}
	return info.Dir, nil
}

// collectNpmNotices reads the license files of the frontend runtime closure.
func collectNpmNotices(webDir string) ([]noticeEntry, error) {
	manifestPath := filepath.Join(webDir, "package.json")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", manifestPath, err)
	}
	var manifest struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("decode %s: %w", manifestPath, err)
	}
	if len(manifest.Dependencies) == 0 {
		return nil, fmt.Errorf("%s declares no runtime dependency", manifestPath)
	}

	queue := []npmPackage{}
	seen := map[string]bool{}
	add := func(pkg npmPackage) {
		key := pkg.Name + "@" + pkg.Version
		if seen[key] {
			return
		}
		seen[key] = true
		queue = append(queue, pkg)
	}

	rootNodeModules := filepath.Join(webDir, "node_modules")
	direct := make([]string, 0, len(manifest.Dependencies))
	for name := range manifest.Dependencies {
		direct = append(direct, name)
	}
	sort.Strings(direct)
	for _, name := range direct {
		pkg, err := readNpmPackage(filepath.Join(rootNodeModules, filepath.FromSlash(name)))
		if err != nil {
			return nil, fmt.Errorf("frontend runtime dependency %s: %w; run pnpm install first", name, err)
		}
		add(pkg)
	}

	entries := []noticeEntry{}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]

		files, err := collectLicenseFiles(pkg.Dir)
		if err != nil {
			return nil, fmt.Errorf("frontend package %s@%s: %w", pkg.Name, pkg.Version, err)
		}
		for _, file := range files {
			text, err := readLicenseText(filepath.Join(pkg.Dir, file))
			if err != nil {
				return nil, fmt.Errorf("frontend package %s@%s: %w", pkg.Name, pkg.Version, err)
			}
			entries = append(entries, noticeEntry{
				Kind:    kindNpm,
				Name:    pkg.Name,
				Version: pkg.Version,
				File:    file,
				Text:    text,
			})
		}

		deps, err := npmDependencyNames(pkg.Dir)
		if err != nil {
			return nil, fmt.Errorf("frontend package %s@%s: %w", pkg.Name, pkg.Version, err)
		}
		nodeModules := packageNodeModulesDir(pkg.Dir)
		for _, name := range deps {
			dep, err := readNpmPackage(filepath.Join(nodeModules, filepath.FromSlash(name)))
			if err != nil {
				return nil, fmt.Errorf("frontend package %s@%s dependency %s: %w", pkg.Name, pkg.Version, name, err)
			}
			add(dep)
		}
	}
	return entries, nil
}

// readNpmPackage resolves a package directory and reads its identity.
func readNpmPackage(path string) (npmPackage, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return npmPackage{}, err
	}
	data, err := os.ReadFile(filepath.Join(real, "package.json"))
	if err != nil {
		return npmPackage{}, err
	}
	var manifest struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return npmPackage{}, err
	}
	if manifest.Name == "" || manifest.Version == "" {
		return npmPackage{}, errors.New("package.json has no name or version")
	}
	return npmPackage{Name: manifest.Name, Version: manifest.Version, Dir: real}, nil
}

// packageNodeModulesDir returns the node_modules directory that holds the
// dependencies of the installed package rooted at dir.
func packageNodeModulesDir(dir string) string {
	parent := filepath.Dir(filepath.Clean(dir))
	if strings.HasPrefix(filepath.Base(parent), "@") {
		return filepath.Dir(parent)
	}
	return parent
}

// npmDependencyNames returns the runtime dependency names one package declares.
func npmDependencyNames(dir string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil, fmt.Errorf("read package.json: %w", err)
	}
	var manifest struct {
		Dependencies         map[string]string `json:"dependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("decode package.json: %w", err)
	}
	names := map[string]bool{}
	for name := range manifest.Dependencies {
		names[name] = true
	}
	for name := range manifest.OptionalDependencies {
		names[name] = true
	}
	for name := range manifest.PeerDependencies {
		names[name] = true
	}
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// collectLicenseFiles lists the license and notice files at the root of dir.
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
