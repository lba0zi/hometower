package releasegraph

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
			for _, c := range []Component{
				{Kind: "npm", Name: pkg.name, License: pkg.license, Scope: "required", Role: "runtime"},
				{Kind: "npm", Name: pkg.name, License: pkg.license, Scope: "excluded", Role: "build-tooling"},
			} {
				if err := CheckLicenses([]Component{c}); (err == nil) != tc.ok {
					t.Errorf("CheckLicenses(%s, %q) = %v, want success %v", c.Role, c.License, err, tc.ok)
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
		c := Component{Name: "fixture", Scope: tc.scope, Role: tc.role, License: UnknownLicense}
		if err := CheckLicenses([]Component{c}); (err == nil) != tc.ok {
			t.Errorf("CheckLicenses(%s, %s) = %v, want success %v", tc.scope, tc.role, err, tc.ok)
		}
	}
}
