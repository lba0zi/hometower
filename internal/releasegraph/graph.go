package releasegraph

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// allowedLicenses is the set of licenses a HomeTower release may ship. Every
// entry is permissive and compatible with Apache-2.0 distribution.
var allowedLicenses = map[string]bool{
	"Apache-2.0":   true,
	"MIT":          true,
	"BSD-2-Clause": true,
	"BSD-3-Clause": true,
	"ISC":          true,
	"MPL-2.0":      true,
	"0BSD":         true,
	"Unlicense":    true,
	"CC0-1.0":      true,
}

// reviewedBuildTooling lists the licenses of build time only packages that
// were reviewed by hand. A package listed here never reaches the shipped
// artifact, so its license does not have to be on the allowlist; the reason is
// printed by -check so the exception is visible instead of silent.
var reviewedBuildTooling = map[string]string{
	"caniuse-lite@1.0.30001834 CC-BY-4.0":                   "browser compatibility data used only during the build",
	"minimatch@11.0.20 BlueOak-1.0.0":                       "permissive Blue Oak Model License for lint tooling",
	"@isaacs/nonrecursive-glob-match@1.1.9 BlueOak-1.0.0":   "permissive Blue Oak Model License for lint tooling",
	"lru-cache@11.6.4 BlueOak-1.0.0":                        "cache used by the DOM test harness",
	"@csstools/color-helpers@6.1.3 MIT-0":                   "CSS utility used by the DOM test harness",
	"@csstools/css-syntax-patches-for-csstree@1.1.17 MIT-0": "CSS parser patches used by the DOM test harness",
}

// UnknownLicense marks a component whose license could not be read.
const UnknownLicense = "NOASSERTION"

// Component is a dependency and its outgoing edges in the release inventory.
type Component struct {
	Kind       string // app, go, go-stdlib or npm
	Name       string
	Version    string
	PURL       string
	License    string
	Scope      string // required or excluded
	Direct     bool
	Dev        bool
	Role       string
	LicenseSrc string
	Dirs       []string
	DependsOn  []string
}

type goModule struct {
	Path     string
	Version  string
	Main     bool
	Indirect bool
	Dir      string
}

// Collect gathers the release dependency inventory.
func Collect(webDir, name, version string) ([]Component, error) {
	linked, err := linkedModules()
	if err != nil {
		return nil, err
	}
	modules, err := goModules()
	if err != nil {
		return nil, err
	}
	var mainPath string
	for _, module := range modules {
		if module.Main {
			mainPath = module.Path
		}
	}
	if mainPath == "" {
		return nil, errors.New("go list did not report a main module")
	}

	components := []Component{{
		Kind:       "app",
		Name:       name,
		Version:    version,
		PURL:       golangPURL(mainPath, version),
		License:    "Apache-2.0",
		Scope:      "required",
		Direct:     true,
		LicenseSrc: "repository LICENSE file",
	}}

	for _, module := range modules {
		if module.Main {
			continue
		}
		if _, ok := linked[module.Path]; !ok {
			// Record the pinned module as inventory only. Cache contents do
			// not affect licenses in the generated release SBOM.
			entry := Component{
				Kind:       "go",
				Name:       module.Path,
				Version:    module.Version,
				PURL:       golangPURL(module.Path, module.Version),
				License:    UnknownLicense,
				Scope:      "excluded",
				Role:       "not-linked",
				Direct:     !module.Indirect,
				LicenseSrc: "in the module graph and outside the shipped package graphs",
			}
			components = append(components, entry)
			continue
		}
		license, source, err := goLicense(module)
		if err != nil {
			return nil, err
		}
		components = append(components, Component{
			Kind:       "go",
			Name:       module.Path,
			Version:    module.Version,
			PURL:       golangPURL(module.Path, module.Version),
			License:    license,
			Scope:      "required",
			Direct:     !module.Indirect,
			LicenseSrc: source,
			Dirs:       []string{module.Dir},
		})
	}

	stdlib, err := goStdlib()
	if err != nil {
		return nil, err
	}
	components = append(components, stdlib)

	web, roots, err := webComponents(webDir)
	if err != nil {
		return nil, err
	}
	refs := map[string]string{mainPath: components[0].PURL}
	for _, c := range components[1:] {
		if c.Scope == "required" {
			if c.Kind == "go-stdlib" {
				refs[stdlibPath] = c.PURL
			} else {
				refs[c.Name] = c.PURL
			}
		}
	}
	for i := range components {
		name := components[i].Name
		if i == 0 {
			name = mainPath
		}
		for dep := range linked[name] {
			ref, ok := refs[dep]
			if !ok {
				return nil, fmt.Errorf("linked Go module %s missing from module inventory", dep)
			}
			components[i].DependsOn = append(components[i].DependsOn, ref)
		}
	}
	components[0].DependsOn = append(components[0].DependsOn, roots...)
	components = append(components, web...)

	sort.SliceStable(components, func(i, j int) bool {
		if components[i].Kind != components[j].Kind {
			return components[i].Kind < components[j].Kind
		}
		if components[i].Name != components[j].Name {
			return components[i].Name < components[j].Name
		}
		return components[i].Version < components[j].Version
	})
	return components, nil
}

func goCommand(args ...string) *exec.Cmd {
	tool := os.Getenv("GO")
	if tool == "" {
		tool = "go"
	}
	return exec.Command(tool, args...)
}

// goModules runs "go list -m -json all" and decodes the stream of objects.
func goModules() ([]goModule, error) {
	cmd := goCommand("list", "-m", "-json", "all")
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

const stdlibPath = "std"

func goStdlib() (Component, error) {
	out, err := goCommand("env", "-json", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return Component{}, fmt.Errorf("query Go toolchain: %w", err)
	}
	var env struct{ GOROOT, GOVERSION string }
	if err := json.Unmarshal(out, &env); err != nil {
		return Component{}, err
	}
	if env.GOROOT == "" || env.GOVERSION == "" {
		return Component{}, errors.New("Go toolchain did not report GOROOT and GOVERSION")
	}
	license, source, err := goLicense(goModule{Path: stdlibPath, Dir: env.GOROOT})
	if err != nil {
		return Component{}, err
	}
	return Component{Kind: "go-stdlib", Name: "Go standard library", Version: env.GOVERSION,
		PURL: golangPURL(stdlibPath, env.GOVERSION), License: license, Scope: "required", Direct: true,
		LicenseSrc: source, Dirs: []string{env.GOROOT}}, nil
}

// linkedModules returns the module paths the shipped binaries actually link,
// so the license gate only vouches for what is really in the release.
func linkedModules() (map[string]map[string]bool, error) {
	linked := map[string]map[string]bool{}
	type pkg struct {
		ImportPath string
		Imports    []string
		Module     *goModule
		Standard   bool
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, goarch := range []string{"amd64", "arm64"} {
			cmd := goCommand("list", "-deps", "-json=ImportPath,Imports,Module,Standard", "./cmd/hometowerd", "./cmd/hometower-mcp")
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch)
			cmd.Stderr = os.Stderr
			out, err := cmd.Output()
			if err != nil {
				return nil, fmt.Errorf("go list -deps for %s/%s: %w", goos, goarch, err)
			}
			decoder := json.NewDecoder(strings.NewReader(string(out)))
			packages := map[string]pkg{}
			standard := map[string]bool{}
			for {
				var p pkg
				if err := decoder.Decode(&p); errors.Is(err, io.EOF) {
					break
				} else if err != nil {
					return nil, err
				}
				if p.Module != nil {
					packages[p.ImportPath] = p
				} else if p.Standard {
					standard[p.ImportPath] = true
				}
			}
			for _, p := range packages {
				path := p.Module.Path
				if linked[path] == nil {
					linked[path] = map[string]bool{}
				}
				for _, imp := range p.Imports {
					if target, ok := packages[imp]; ok && target.Module.Path != path {
						linked[path][target.Module.Path] = true
					} else if standard[imp] {
						linked[path][stdlibPath] = true
					}
				}
			}
		}
	}
	if len(linked) == 0 {
		return nil, errors.New("go list -deps reported no module")
	}
	return linked, nil
}

// goLicense reads the license of one module from the files in its source
// directory. A module that is not in the cache cannot be vouched for.
func goLicense(module goModule) (string, string, error) {
	if strings.TrimSpace(module.Dir) == "" {
		return "", "", fmt.Errorf("module %s is not in the module cache, so its license cannot be read; run go mod download", module.Path)
	}
	candidates := []string{"LICENSE", "LICENSE.txt", "LICENSE.md", "LICENCE", "COPYING", "COPYING.txt"}
	for _, candidate := range candidates {
		path := filepath.Join(module.Dir, candidate)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		license := detectLicense(string(data))
		if license == UnknownLicense {
			return "", "", fmt.Errorf("the license of %s could not be identified from %s", module.Path, candidate)
		}
		return license, "module " + candidate + " file", nil
	}
	return "", "", fmt.Errorf("module %s has no LICENSE file in %s", module.Path, module.Dir)
}

// detectLicense identifies the license of a license text. It only recognises
// the permissive licenses a release may ship; anything else stays unknown on
// purpose, so the gate refuses it instead of guessing.
func detectLicense(text string) string {
	normalized := strings.ToLower(text)
	switch {
	case strings.Contains(normalized, "apache license") && strings.Contains(normalized, "version 2.0"):
		return "Apache-2.0"
	case strings.Contains(normalized, "mozilla public license") && strings.Contains(normalized, "2.0"):
		return "MPL-2.0"
	case strings.Contains(normalized, "permission is hereby granted, free of charge"):
		return "MIT"
	case strings.Contains(normalized, "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee"):
		return "ISC"
	case strings.Contains(normalized, "redistribution and use in source and binary forms"):
		if strings.Contains(normalized, "neither the name") || strings.Contains(normalized, "nor the names of its contributors") {
			return "BSD-3-Clause"
		}
		return "BSD-2-Clause"
	case strings.Contains(normalized, "this is free and unencumbered software released into the public domain"):
		return "Unlicense"
	case strings.Contains(normalized, "creative commons") && strings.Contains(normalized, "cc0"):
		return "CC0-1.0"
	case strings.Contains(normalized, "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted"):
		return "0BSD"
	default:
		return UnknownLicense
	}
}

type lockPackage struct {
	name    string
	version string
}

// lockPackages reads every "packages:" section of a pnpm lock file. Only the
// keys are needed: every key is "name@version".
//
// The committed lock file holds more than one YAML document, so every section
// is read and the entries are de-duplicated. Nothing is dropped silently: a
// package named by any document of the lock file ends up in the bill of
// materials.
func lockPackages(text string) ([]lockPackage, error) {
	out := []lockPackage{}
	seen := map[string]bool{}
	inPackages := false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimRight(line, "\r")
		if trimmed != "" && !strings.HasPrefix(trimmed, " ") {
			// A top level key ends the current section; "packages:" opens the
			// next one.
			inPackages = trimmed == "packages:"
			continue
		}
		if !inPackages {
			continue
		}
		if !strings.HasPrefix(trimmed, "  ") || strings.HasPrefix(trimmed, "   ") {
			continue
		}
		key := strings.TrimSpace(trimmed)
		if !strings.HasSuffix(key, ":") {
			continue
		}
		key = strings.TrimSuffix(key, ":")
		key = strings.Trim(key, "'\"")
		name, version, err := splitNameVersion(key)
		if err != nil {
			return nil, err
		}
		if seen[name+"@"+version] {
			continue
		}
		seen[name+"@"+version] = true
		out = append(out, lockPackage{name: name, version: version})
	}
	if len(out) == 0 {
		return nil, errors.New("the lock file lists no package")
	}
	return out, nil
}

func splitNameVersion(key string) (string, string, error) {
	index := strings.LastIndex(key, "@")
	if index <= 0 || index == len(key)-1 {
		return "", "", fmt.Errorf("cannot split the lock file key %q into a name and a version", key)
	}
	return key[:index], key[index+1:], nil
}

// installedPackage is one package pnpm installed in the virtual store.
type installedPackage struct {
	name    string
	version string
	dir     string
	license string
}

// installedPackages maps "name@version" to every package pnpm installed, by
// reading the package.json files of the virtual store.
func installedPackages(nodeModules string) (map[string]installedPackage, error) {
	store := filepath.Join(nodeModules, ".pnpm")
	if _, err := os.Stat(store); err != nil {
		return nil, fmt.Errorf("read the installed frontend packages: %w; run the frontend install first", err)
	}
	packages := map[string]installedPackage{}
	walkErr := filepath.WalkDir(store, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || entry.Name() != "package.json" {
			return nil
		}
		dir := filepath.Dir(path)
		grandparent := filepath.Base(filepath.Dir(dir))
		greatGrandparent := filepath.Base(filepath.Dir(filepath.Dir(dir)))
		scoped := strings.HasPrefix(grandparent, "@") && greatGrandparent == "node_modules"
		if grandparent != "node_modules" && !scoped {
			return nil
		}
		pkg, err := readInstalledPackage(dir)
		if err != nil {
			return fmt.Errorf("read installed package %s: %w", dir, err)
		}
		key := pkg.name + "@" + pkg.version
		if other, exists := packages[key]; exists && other.license != pkg.license {
			return fmt.Errorf("installed copies of %s report different licenses", key)
		}
		packages[key] = pkg
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("walk the installed frontend packages: %w", walkErr)
	}
	if len(packages) == 0 {
		return nil, errors.New("no installed frontend package was found under node_modules/.pnpm")
	}
	return packages, nil
}

// readInstalledPackage reads the identity and the license of one package root.
func readInstalledPackage(dir string) (installedPackage, error) {
	data, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return installedPackage{}, err
	}
	var manifest struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		License json.RawMessage `json:"license"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return installedPackage{}, err
	}
	if manifest.Name == "" || manifest.Version == "" {
		return installedPackage{}, errors.New("the manifest has no name or version")
	}
	license := normalizeNpmLicense(manifest.License)
	if license == "" {
		license = UnknownLicense
	}
	return installedPackage{name: manifest.Name, version: manifest.Version, dir: dir, license: license}, nil
}

func normalizeNpmLicense(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return strings.TrimSpace(text)
	}
	var object struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &object); err == nil && object.Type != "" {
		return strings.TrimSpace(object.Type)
	}
	var list []struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &list); err == nil && len(list) > 0 {
		parts := make([]string, 0, len(list))
		for _, entry := range list {
			license := strings.TrimSpace(entry.Type)
			if license == "" {
				return ""
			}
			parts = append(parts, license)
		}
		if len(parts) > 0 {
			return strings.Join(parts, " OR ")
		}
	}
	return ""
}

func LicenseExempt(c Component) bool {
	return c.Scope == "excluded" && (c.Role == "not-linked" || c.Role == "not-installed")
}

// CheckLicenses enforces the allowlist for shipped components and installed
// build tools, with explicitly reviewed exceptions for build tools.
func CheckLicenses(components []Component) error {
	var problems []string
	excluded := 0
	for _, c := range components {
		if LicenseExempt(c) {
			excluded++
			continue
		}
		if allowedLicenseExpression(c.License) {
			continue
		}
		if c.Scope == "excluded" && c.Role == "build-tooling" {
			if reason, reviewed := reviewedBuildTooling[c.Name+"@"+c.Version+" "+c.License]; reviewed {
				fmt.Printf("gen-sbom: reviewed build time exception: %s %s %s carries %s: %s\n", c.Kind, c.Name, c.Version, c.License, reason)
				continue
			}
		}
		problems = append(problems, fmt.Sprintf("%s %s %s carries the license %q (%s)", c.Kind, c.Name, c.Version, c.License, c.Role))
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("%d Component(s) carry an unknown or incompatible license:\n  %s",
			len(problems), strings.Join(problems, "\n  "))
	}
	fmt.Printf("gen-sbom: %d component licenses checked, %d excluded as not installed or not linked\n",
		len(components)-excluded, excluded)
	return nil
}

// All branches of an AND/OR expression must be allowed. License exceptions
// require their own review, so WITH expressions are refused here.
func allowedLicenseExpression(expression string) bool {
	fields := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(expression))
	expectLicense := true
	depth := 0
	for _, field := range fields {
		switch {
		case expectLicense && field == "(":
			depth++
		case expectLicense && allowedLicenses[field]:
			expectLicense = false
		case !expectLicense && field == ")" && depth > 0:
			depth--
		case !expectLicense && (field == "AND" || field == "OR"):
			expectLicense = true
		default:
			return false
		}
	}
	return !expectLicense && depth == 0
}

func golangPURL(path, version string) string {
	return "pkg:golang/" + path + "@" + version
}

func npmPURL(name, version string) string {
	encoded := name
	if strings.HasPrefix(encoded, "@") {
		encoded = "%40" + encoded[1:]
	}
	return "pkg:npm/" + encoded + "@" + version
}
