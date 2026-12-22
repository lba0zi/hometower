package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstalledLicenseGate(t *testing.T) {
	for _, tc := range []struct {
		name, licenseField string
		ok                 bool
	}{
		{"allowed", `,"license":"MIT"`, true},
		{"allowed SPDX expression", `,"license":"MIT AND (ISC OR 0BSD)"`, true},
		{"missing", "", false},
		{"blank", `,"license":" "`, false},
		{"unknown", `,"license":"NOASSERTION"`, false},
		{"unparseable metadata", `,"license":{"unexpected":true}`, false},
		{"malformed expression", `,"license":"MIT OR (ISC"`, false},
		{"unapproved branch", `,"license":"MIT OR GPL-3.0-only"`, false},
		{"unreviewed exception", `,"license":"MIT WITH ISC"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := `{"name":"fixture","version":"1.0.0"` + tc.licenseField + `}`
			if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			pkg, err := readInstalledPackage(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range []component{
				{Kind: "npm", Name: pkg.name, License: pkg.license, Scope: "required", Role: "runtime"},
				{Kind: "npm", Name: pkg.name, License: pkg.license, Scope: "excluded", Role: "build-tooling"},
			} {
				if err := checkLicenses([]component{c}); (err == nil) != tc.ok {
					t.Errorf("checkLicenses(%s, %q) = %v, want success %v", c.Role, c.License, err, tc.ok)
				}
			}
		})
	}
}

func TestLicenseExclusionsRequireExplicitScopeAndRole(t *testing.T) {
	for _, tc := range []struct {
		scope, role string
		ok          bool
	}{
		{"excluded", "not-installed", true},
		{"excluded", "not-linked", true},
		{"excluded", "", false},
		{"required", "not-installed", false},
		{"required", "not-linked", false},
	} {
		c := component{Name: "fixture", Scope: tc.scope, Role: tc.role, License: unknownLicense}
		if err := checkLicenses([]component{c}); (err == nil) != tc.ok {
			t.Errorf("checkLicenses(%s, %s) = %v, want success %v", tc.scope, tc.role, err, tc.ok)
		}
	}
}

func TestNoticeLicenseChecks(t *testing.T) {
	const section = "## Third-party software\n"
	for _, tc := range []struct {
		name, license, scope, role, row string
		ok                              bool
	}{
		{"match", "MIT", "required", "runtime", "fixture MIT", true},
		{"missing entry", "MIT", "required", "runtime", "", false},
		{"partial name", "MIT", "required", "runtime", "fixture-other MIT", false},
		{"missing license", "MIT", "required", "runtime", "fixture", false},
		{"mismatch", "MIT", "required", "runtime", "fixture ISC", false},
		{"unknown NOTICE license", "MIT", "required", "runtime", "fixture NOASSERTION", false},
		{"unknown actual license", unknownLicense, "required", "runtime", "fixture NOASSERTION", false},
		{"excluded not installed", unknownLicense, "excluded", "not-installed", "fixture MIT", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := component{Kind: "npm", Name: "fixture", License: tc.license, Scope: tc.scope, Role: tc.role}
			if err := checkNotice(section+"    "+tc.row+"\n", []component{c}); (err == nil) != tc.ok {
				t.Errorf("checkNotice = %v, want success %v", err, tc.ok)
			}
		})
	}
}

func TestRuntimeClosureRequiresInstalledDependencies(t *testing.T) {
	const identity = `{"name":"fixture","version":"1.0.0","license":"MIT"`
	for _, tc := range []struct {
		name, metadata string
		ok             bool
	}{
		{"optional dependency may be absent", `,"optionalDependencies":{"absent":"1.0.0"}`, true},
		{"optional peer may be absent", `,"peerDependencies":{"absent":"1.0.0"},"peerDependenciesMeta":{"absent":{"optional":true}}`, true},
		{"runtime dependency must be installed", `,"dependencies":{"absent":"1.0.0"}`, false},
		{"required peer must be installed", `,"peerDependencies":{"absent":"1.0.0"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodeModules := t.TempDir()
			dir := filepath.Join(nodeModules, "fixture")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(identity+tc.metadata+`}`), 0o600); err != nil {
				t.Fatal(err)
			}
			closure, err := runtimeClosure(nodeModules, map[string]installedPackage{}, []string{"fixture"})
			if (err == nil) != tc.ok || (tc.ok && !closure["fixture@1.0.0"]) {
				t.Errorf("runtimeClosure = %v, %v, want success %v", closure, err, tc.ok)
			}
		})
	}
}
