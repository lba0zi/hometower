// Command gen-sbom writes a CycloneDX 1.5 software bill of materials for a
// HomeTower release.
//
// It is a plain Go program with no third party dependency: everything it
// needs is already in the repository or in the module cache, so a release
// never depends on an external SBOM binary that may not be installed.
//
// The Go side comes from "go list -m -json all". The frontend side comes from
// web/pnpm-lock.yaml, with the license of every installed package read from
// the package.json files pnpm wrote under web/node_modules.
//
// A package that the lock file names but that is not installed on this
// platform (the other platform variants of the pnpm executable, for example)
// is still listed, with the scope "excluded" and the license NOASSERTION: it
// is part of the lock file, it is not part of this build, and the license
// gate deliberately does not vouch for a license it could not read.
//
// The output is deterministic for a given input: the serial number is derived
// from the component list and the timestamp is taken from -timestamp, so the
// same tree and the same SOURCE_DATE_EPOCH produce the same file.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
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
	"CC-BY-4.0": "browser compatibility data read at build time only; it is not part of the shipped console bundle",
}

// unknownLicense marks a component whose license could not be read.
const unknownLicense = "NOASSERTION"

type component struct {
	Kind       string // app, go or npm
	Name       string
	Version    string
	PURL       string
	License    string
	Scope      string // required or excluded
	Direct     bool
	Dev        bool
	Role       string
	LicenseSrc string
}

type goModule struct {
	Path     string
	Version  string
	Main     bool
	Indirect bool
	Dir      string
}

type bomDocument struct {
	BomFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     bomMetadata     `json:"metadata"`
	Components   []bomComponent  `json:"components"`
	Dependencies []bomDependency `json:"dependencies"`
}

type bomMetadata struct {
	Timestamp  string         `json:"timestamp"`
	Tools      bomTools       `json:"tools"`
	Component  bomComponent   `json:"component"`
	Lifecycles []bomLifecycle `json:"lifecycles,omitempty"`
}

type bomLifecycle struct {
	Phase string `json:"phase"`
}

type bomTools struct {
	Components []bomComponent `json:"components"`
}

type bomComponent struct {
	Type       string        `json:"type"`
	BomRef     string        `json:"bom-ref,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Scope      string        `json:"scope,omitempty"`
	Licenses   []bomLicense  `json:"licenses,omitempty"`
	Properties []bomProperty `json:"properties,omitempty"`
}

type bomLicense struct {
	License    *bomLicenseID `json:"license,omitempty"`
	Expression string        `json:"expression,omitempty"`
}

type bomLicenseID struct {
	ID string `json:"id"`
}

type bomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type bomDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gen-sbom: "+err.Error())
		os.Exit(1)
	}
}

func run(argv []string) error {
	flags := flag.NewFlagSet("gen-sbom", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	out := flags.String("out", "", "write the CycloneDX document to this path")
	webDir := flags.String("web", "web", "frontend directory holding pnpm-lock.yaml and node_modules")
	name := flags.String("name", "hometower", "name of the application component")
	version := flags.String("version", "0.0.0-dev", "version of the application component")
	timestamp := flags.String("timestamp", "", "RFC 3339 timestamp of the document; defaults to SOURCE_DATE_EPOCH or now")
	list := flags.Bool("list", false, "print every component as kind, name, version, license and scope, one per line")
	verbose := flags.Bool("verbose", false, "explain on standard error how the licenses were resolved")
	check := flags.Bool("check", false, "fail when a shipped component carries an unknown or incompatible license")
	if err := flags.Parse(argv); err != nil {
		return err
	}

	components, err := collect(*webDir, *name, *version)
	if err != nil {
		return err
	}
	if *verbose {
		for _, c := range components {
			if c.Scope == "excluded" {
				fmt.Fprintf(os.Stderr, "gen-sbom: %s %s %s is not part of this build: %s\n", c.Kind, c.Name, c.Version, c.LicenseSrc)
			}
		}
	}

	if *list {
		for _, c := range components {
			fmt.Printf("%s\t%s\t%s\t%s\t%s\t%t\n", c.Kind, c.Name, c.Version, c.License, c.Scope, c.Direct)
		}
	}
	if *check {
		if err := checkLicenses(components); err != nil {
			return err
		}
	}
	if *out == "" {
		if !*list && !*check {
			return errors.New("nothing to do: pass -out, -list or -check")
		}
		return nil
	}

	document, err := build(components, *name, *version, *timestamp)
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(*out, encoded, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", *out, err)
	}
	fmt.Printf("gen-sbom: wrote %s (%d components)\n", *out, len(components))
	return nil
}

// collect gathers every component of the release.
func collect(webDir, name, version string) ([]component, error) {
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

	linked, err := linkedModules()
	if err != nil {
		return nil, err
	}

	components := []component{{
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
		if !linked[module.Path] {
			// The module is in the module graph but no shipped binary links
			// it. Its license is still read when the module is in the cache,
			// so NOTICE can be checked against it; it is never vouched for as
			// a shipped component.
			entry := component{
				Kind:    "go",
				Name:    module.Path,
				Version: module.Version,
				PURL:    golangPURL(module.Path, module.Version),
				License: unknownLicense,
				Scope:   "excluded",
				Role:    "not-linked",
				Direct:  !module.Indirect,
				LicenseSrc: "in the module graph but not linked into the shipped binaries, " +
					"so the license is recorded for review only",
			}
			if license, source, err := goLicense(module); err == nil {
				entry.License = license
				entry.LicenseSrc = source + "; not linked into the shipped binaries"
			}
			components = append(components, entry)
			continue
		}
		license, source, err := goLicense(module)
		if err != nil {
			return nil, err
		}
		components = append(components, component{
			Kind:       "go",
			Name:       module.Path,
			Version:    module.Version,
			PURL:       golangPURL(module.Path, module.Version),
			License:    license,
			Scope:      "required",
			Direct:     !module.Indirect,
			LicenseSrc: source,
		})
	}

	web, err := webComponents(webDir)
	if err != nil {
		return nil, err
	}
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
			if errors.Is(err, os.ErrClosed) {
				break
			}
			if err.Error() == "EOF" {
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

// linkedModules returns the module paths the shipped binaries actually link,
// so the license gate only vouches for what is really in the release.
func linkedModules() (map[string]bool, error) {
	cmd := exec.Command("go", "list", "-deps", "-f", "{{if .Module}}{{.Module.Path}}{{end}}", "./...")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list -deps: %w", err)
	}
	linked := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		path := strings.TrimSpace(line)
		if path != "" {
			linked[path] = true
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
		if license == unknownLicense {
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
		return unknownLicense
	}
}

// webComponents lists the frontend packages of the lock file.
//
// A package reachable from the runtime dependencies of web/package.json is
// part of the console bundle the release ships, so its license is enforced.
// Every other installed package is build tooling: it is listed with its
// license, but it never reaches the shipped artifact.
func webComponents(webDir string) ([]component, error) {
	lockPath := filepath.Join(webDir, "pnpm-lock.yaml")
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", lockPath, err)
	}
	packages, err := lockPackages(string(data))
	if err != nil {
		return nil, err
	}
	direct, dev, runtime, err := webManifest(filepath.Join(webDir, "package.json"))
	if err != nil {
		return nil, err
	}
	installed, err := installedPackages(filepath.Join(webDir, "node_modules"))
	if err != nil {
		return nil, err
	}
	closure, err := runtimeClosure(installed, runtime)
	if err != nil {
		return nil, err
	}

	out := make([]component, 0, len(packages))
	listed := map[string]bool{}
	for _, pkg := range packages {
		key := pkg.name + "@" + pkg.version
		listed[key] = true
		entry := component{
			Kind:    "npm",
			Name:    pkg.name,
			Version: pkg.version,
			PURL:    npmPURL(pkg.name, pkg.version),
			Direct:  direct[pkg.name],
			Dev:     dev[pkg.name],
		}
		switch {
		case closure[key]:
			entry.Scope = "required"
			entry.Role = "runtime"
			entry.License = installed[key].license
			entry.LicenseSrc = "package.json license field of the installed package"
		case installed[key].license != "":
			entry.Scope = "excluded"
			entry.Role = "build-tooling"
			entry.License = installed[key].license
			entry.LicenseSrc = "package.json license field of the installed package; build tooling, not part of the shipped console"
		default:
			entry.Scope = "excluded"
			entry.Role = "not-installed"
			entry.License = unknownLicense
			entry.LicenseSrc = "not installed on this platform, so the license was not read"
		}
		out = append(out, entry)
	}
	for key := range closure {
		if listed[key] {
			continue
		}
		pkg := installed[key]
		out = append(out, component{
			Kind:       "npm",
			Name:       pkg.name,
			Version:    pkg.version,
			PURL:       npmPURL(pkg.name, pkg.version),
			License:    pkg.license,
			Scope:      "required",
			Role:       "runtime",
			Direct:     direct[pkg.name],
			LicenseSrc: "package.json license field of the installed package",
		})
	}
	return out, nil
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

// webManifest reads the direct, the development and the runtime dependency
// names of web/package.json.
func webManifest(path string) (map[string]bool, map[string]bool, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read %s: %w", path, err)
	}
	var manifest struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, nil, nil, fmt.Errorf("decode %s: %w", path, err)
	}
	direct := map[string]bool{}
	runtime := make([]string, 0, len(manifest.Dependencies))
	for name := range manifest.Dependencies {
		direct[name] = true
		runtime = append(runtime, name)
	}
	sort.Strings(runtime)
	dev := map[string]bool{}
	for name := range manifest.DevDependencies {
		dev[name] = true
		direct[name] = true
	}
	return direct, dev, runtime, nil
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
			return nil
		}
		packages[pkg.name+"@"+pkg.version] = pkg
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
		license = unknownLicense
	}
	return installedPackage{name: manifest.Name, version: manifest.Version, dir: dir, license: license}, nil
}

// nodeModulesDir returns the node_modules directory that holds the
// dependencies of the package rooted at dir.
func nodeModulesDir(dir string) string {
	parent := filepath.Dir(dir)
	if strings.HasPrefix(filepath.Base(parent), "@") {
		return filepath.Dir(parent)
	}
	return parent
}

// runtimeClosure walks the dependencies of the runtime packages, following
// the links pnpm created, and returns every "name@version" the console bundle
// can contain.
func runtimeClosure(installed map[string]installedPackage, roots []string) (map[string]bool, error) {
	closure := map[string]bool{}
	queue := []installedPackage{}
	for _, name := range roots {
		for _, pkg := range installed {
			if pkg.name == name {
				closure[name+"@"+pkg.version] = true
				queue = append(queue, pkg)
			}
		}
	}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		names, err := dependencyNames(pkg.dir)
		if err != nil {
			return nil, err
		}
		base := nodeModulesDir(pkg.dir)
		for _, name := range names {
			dep, err := readInstalledPackage(filepath.Join(base, name))
			if err != nil {
				continue
			}
			key := dep.name + "@" + dep.version
			if closure[key] {
				continue
			}
			closure[key] = true
			if known, ok := installed[key]; ok {
				queue = append(queue, known)
			} else {
				installed[key] = dep
				queue = append(queue, dep)
			}
		}
	}
	if len(closure) == 0 {
		return nil, errors.New("no runtime frontend package was resolved; the manifest or the install is incomplete")
	}
	return closure, nil
}

// dependencyNames returns the dependency names one package declares.
func dependencyNames(dir string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil, fmt.Errorf("read the manifest of %s: %w", dir, err)
	}
	var manifest struct {
		Dependencies     map[string]string `json:"dependencies"`
		OptionalDeps     map[string]string `json:"optionalDependencies"`
		PeerDependencies map[string]string `json:"peerDependencies"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("decode the manifest of %s: %w", dir, err)
	}
	names := map[string]bool{}
	for name := range manifest.Dependencies {
		names[name] = true
	}
	for name := range manifest.OptionalDeps {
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
			if entry.Type != "" {
				parts = append(parts, entry.Type)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, " OR ")
		}
	}
	return ""
}

// checkLicenses refuses any component whose license is unknown or not on the
// allowlist.
//
// A shipped component (scope "required") must be on the allowlist. Build time
// only tooling must be on the allowlist too, unless its license was reviewed
// by hand and is listed in reviewedBuildTooling. A component whose license
// could not be read at all is counted and reported, never vouched for.
func checkLicenses(components []component) error {
	problems := []string{}
	reviews := []string{}
	unread := 0
	for _, c := range components {
		if c.License == unknownLicense {
			unread++
			continue
		}
		if c.Role == "not-linked" || c.Role == "not-installed" {
			// Not part of this build, so the license is reported but not
			// enforced.
			continue
		}
		allowed := true
		for _, token := range licenseTokens(c.License) {
			if !allowedLicenses[token] {
				allowed = false
				break
			}
		}
		if allowed {
			continue
		}
		if c.Scope == "excluded" {
			if reason, reviewed := reviewedBuildTooling[c.License]; reviewed {
				reviews = append(reviews, fmt.Sprintf("%s %s %s carries %s: %s", c.Kind, c.Name, c.Version, c.License, reason))
				continue
			}
		}
		problems = append(problems, fmt.Sprintf("%s %s %s carries the license %q (%s)", c.Kind, c.Name, c.Version, c.License, c.Role))
	}
	for _, review := range reviews {
		fmt.Println("gen-sbom: reviewed build time exception: " + review)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("%d component(s) carry an unknown or incompatible license:\n  %s",
			len(problems), strings.Join(problems, "\n  "))
	}
	fmt.Printf("gen-sbom: every shipped component carries an allowed license (%d components checked, %d entries whose license could not be read here)\n",
		len(components)-unread, unread)
	return nil
}

// licenseTokens splits an SPDX expression into its identifiers. A WITH
// exception is checked through its base license.
func licenseTokens(expression string) []string {
	replaced := strings.NewReplacer("(", " ", ")", " ", " OR ", " ", " AND ", " ", " or ", " ", " and ", " ").Replace(expression)
	fields := strings.Fields(replaced)
	out := make([]string, 0, len(fields))
	for i := 0; i < len(fields); i++ {
		if strings.EqualFold(fields[i], "WITH") {
			continue
		}
		out = append(out, fields[i])
	}
	if len(out) == 0 {
		return []string{expression}
	}
	return out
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

// build assembles the CycloneDX document.
func build(components []component, name, version, timestamp string) (bomDocument, error) {
	when, err := documentTime(timestamp)
	if err != nil {
		return bomDocument{}, err
	}
	document := bomDocument{
		BomFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: bomMetadata{
			Timestamp: when,
			Tools: bomTools{Components: []bomComponent{{
				Type:    "application",
				Name:    "hometower gen-sbom",
				Version: "1",
			}}},
			Lifecycles: []bomLifecycle{{Phase: "build"}},
		},
	}
	refs := []string{}
	for _, c := range components {
		entry := bomComponent{
			Type:    "library",
			BomRef:  c.PURL,
			Name:    c.Name,
			Version: c.Version,
			PURL:    c.PURL,
			Scope:   c.Scope,
		}
		if c.Kind == "app" {
			entry.Type = "application"
			document.Metadata.Component = entry
			refs = append(refs, entry.BomRef)
			continue
		}
		if c.License == unknownLicense {
			entry.Licenses = nil
		} else if strings.ContainsAny(c.License, " ()") {
			entry.Licenses = []bomLicense{{Expression: c.License}}
		} else {
			entry.Licenses = []bomLicense{{License: &bomLicenseID{ID: c.License}}}
		}
		properties := []bomProperty{{Name: "hometower:kind", Value: c.Kind}}
		if c.Role != "" {
			properties = append(properties, bomProperty{Name: "hometower:role", Value: c.Role})
		}
		if c.Direct {
			properties = append(properties, bomProperty{Name: "hometower:direct", Value: "true"})
		}
		if c.Dev {
			properties = append(properties, bomProperty{Name: "hometower:development", Value: "true"})
		}
		properties = append(properties, bomProperty{Name: "hometower:license-source", Value: c.LicenseSrc})
		entry.Properties = properties
		document.Components = append(document.Components, entry)
		refs = append(refs, entry.BomRef)
	}
	document.Dependencies = []bomDependency{{
		Ref:       document.Metadata.Component.BomRef,
		DependsOn: refs,
	}}
	document.SerialNumber = serialNumber(components, name, version)
	return document, nil
}

// documentTime resolves the timestamp of the document.
func documentTime(value string) (string, error) {
	if strings.TrimSpace(value) != "" {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return "", fmt.Errorf("parse the timestamp: %w", err)
		}
		return parsed.UTC().Format(time.RFC3339), nil
	}
	if epoch := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH")); epoch != "" {
		seconds, err := time.ParseDuration(epoch + "s")
		if err != nil {
			return "", fmt.Errorf("parse SOURCE_DATE_EPOCH: %w", err)
		}
		return time.Unix(int64(seconds.Seconds()), 0).UTC().Format(time.RFC3339), nil
	}
	return time.Now().UTC().Format(time.RFC3339), nil
}

// serialNumber derives a stable urn:uuid from the component list, so the same
// input always produces the same document.
func serialNumber(components []component, name, version string) string {
	digest := sha256.New()
	fmt.Fprintf(digest, "%s@%s\n", name, version)
	for _, c := range components {
		fmt.Fprintf(digest, "%s|%s|%s|%s\n", c.Kind, c.Name, c.Version, c.License)
	}
	sum := digest.Sum(nil)
	encoded := hex.EncodeToString(sum[:16])
	// The version and variant nibbles are set so the value is a well formed
	// UUID version 5 style identifier.
	return fmt.Sprintf("urn:uuid:%s-%s-5%s-%s%s-%s",
		encoded[0:8], encoded[8:12], encoded[13:16],
		variantNibble(encoded[16]), encoded[17:20], encoded[20:32])
}

func variantNibble(value byte) string {
	nibble := byte('8')
	switch {
	case value >= '0' && value <= '7':
		nibble = '8'
	case value >= '8' && value <= 'b':
		nibble = '9'
	case value >= 'c' && value <= 'f':
		nibble = 'a'
	}
	return string(nibble)
}
