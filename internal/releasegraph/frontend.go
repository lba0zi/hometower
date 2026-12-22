package releasegraph

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The lockfile is the build inventory. Only modules emitted by Vite are
// eligible for the shipped graph, regardless of their manifest dependency type.
func webComponents(webDir string) ([]Component, []string, error) {
	lock, err := os.ReadFile(filepath.Join(webDir, "pnpm-lock.yaml"))
	if err != nil {
		return nil, nil, err
	}
	packages, err := lockPackages(string(lock))
	if err != nil {
		return nil, nil, err
	}
	nodeModules := filepath.Join(webDir, "node_modules")
	installed, err := installedPackages(nodeModules)
	if err != nil {
		return nil, nil, err
	}
	direct, err := directPackages(webDir, installed)
	if err != nil {
		return nil, nil, err
	}
	shipped, edges, roots, err := readBundle(webDir, installed)
	if err != nil {
		return nil, nil, err
	}

	out := make([]Component, 0, len(packages))
	for _, pkg := range packages {
		key := pkg.name + "@" + pkg.version
		entry := Component{
			Kind: "npm", Name: pkg.name, Version: pkg.version, PURL: npmPURL(pkg.name, pkg.version),
			Direct: direct[key] != "", Dev: direct[key] == "development",
			Scope: "excluded", Role: "not-installed", License: UnknownLicense,
			LicenseSrc: "not installed on this platform",
		}
		if local, present := installed[key]; present {
			entry.Role = "build-tooling"
			entry.License = local.license
			entry.LicenseSrc = "installed package.json license field"
			delete(installed, key)
		}
		if dirs := shipped[key]; len(dirs) > 0 {
			entry.Scope = "required"
			entry.Role = "runtime"
			entry.Dirs = dirs
			entry.DependsOn = edges[key]
		}
		out = append(out, entry)
	}
	for key := range installed {
		if direct[key] != "" || len(shipped[key]) > 0 {
			return nil, nil, fmt.Errorf("installed npm component %s is absent from the lockfile; run a frozen install", key)
		}
	}
	return out, roots, nil
}

func directPackages(webDir string, installed map[string]installedPackage) (map[string]string, error) {
	data, err := os.ReadFile(filepath.Join(webDir, "package.json"))
	if err != nil {
		return nil, err
	}
	var pkg struct {
		Dependencies         map[string]string
		DevDependencies      map[string]string
		OptionalDependencies map[string]string
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, err
	}
	roles := map[string]string{}
	for name := range pkg.DevDependencies {
		roles[name] = "development"
	}
	for name := range pkg.Dependencies {
		roles[name] = "runtime"
	}
	for name := range pkg.OptionalDependencies {
		roles[name] = "optional"
	}
	direct := map[string]string{}
	for name, role := range roles {
		dir, err := filepath.EvalSymlinks(filepath.Join(webDir, "node_modules", name))
		if role == "optional" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("resolve direct npm dependency %s: %w", name, err)
		}
		p, err := readInstalledPackage(dir)
		if err != nil {
			return nil, err
		}
		key := p.name + "@" + p.version
		if old, ok := installed[key]; ok && old.license != p.license {
			return nil, fmt.Errorf("installed copies of %s report different licenses", key)
		}
		installed[key] = p
		if direct[key] == "" || direct[key] == "development" {
			direct[key] = role
		}
	}
	return direct, nil
}

func readBundle(webDir string, installed map[string]installedPackage) (map[string][]string, map[string][]string, []string, error) {
	data, err := os.ReadFile(filepath.Join(webDir, "node_modules", ".hometower-bundle-graph.json"))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read Vite bundle inventory (run the production web build): %w", err)
	}
	var manifest struct {
		Modules map[string][]string
		Roots   []string
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, nil, nil, err
	}
	if manifest.Modules == nil || manifest.Roots == nil {
		return nil, nil, nil, errors.New("invalid Vite bundle inventory")
	}
	dirs := map[string][]string{}
	ids := map[string]installedPackage{}
	byDir := map[string]installedPackage{}
	for id := range manifest.Modules {
		dir, err := bundlePackageDir(webDir, id)
		if err != nil {
			return nil, nil, nil, err
		}
		pkg, ok := byDir[dir]
		if !ok {
			pkg, err = readInstalledPackage(dir)
			if err != nil {
				return nil, nil, nil, err
			}
			key := pkg.name + "@" + pkg.version
			if old, exists := installed[key]; exists && old.license != pkg.license {
				return nil, nil, nil, fmt.Errorf("installed copies of %s report different licenses", key)
			}
			if _, exists := installed[key]; !exists {
				installed[key] = pkg
			}
			dirs[key] = append(dirs[key], dir)
			byDir[dir] = pkg
		}
		ids[id] = pkg
	}
	edges := map[string][]string{}
	references := func(source installedPackage, deps []string) ([]string, error) {
		refs := []string{}
		for _, dependency := range deps {
			target, ok := ids[dependency]
			if !ok {
				return nil, fmt.Errorf("bundle graph references an unrecorded module %q", dependency)
			}
			if source.name != target.name || source.version != target.version {
				refs = append(refs, npmPURL(target.name, target.version))
			}
		}
		return refs, nil
	}
	for id, deps := range manifest.Modules {
		pkg := ids[id]
		refs, err := references(pkg, deps)
		if err != nil {
			return nil, nil, nil, err
		}
		key := pkg.name + "@" + pkg.version
		edges[key] = append(edges[key], refs...)
	}
	roots, err := references(installedPackage{}, manifest.Roots)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, list := range dirs {
		sort.Strings(list)
	}
	return dirs, edges, roots, nil
}

func bundlePackageDir(webDir, id string) (string, error) {
	parts := strings.Split(id, "/")
	if !filepath.IsLocal(filepath.FromSlash(id)) || parts[0] != "node_modules" {
		return "", fmt.Errorf("bundle module %q is outside web/node_modules", id)
	}
	for i := len(parts) - 2; i >= 0; i-- {
		if parts[i] != "node_modules" {
			continue
		}
		end := i + 2
		if strings.HasPrefix(parts[i+1], "@") {
			end++
		}
		if end >= len(parts) {
			break
		}
		return filepath.EvalSymlinks(filepath.Join(webDir, filepath.FromSlash(strings.Join(parts[:end], "/"))))
	}
	return "", fmt.Errorf("cannot identify npm package for bundle module %q", id)
}
