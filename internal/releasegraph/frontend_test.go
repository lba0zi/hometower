package releasegraph

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundleGraphControlsLicensesAndNotices(t *testing.T) {
	for _, tc := range []struct {
		name, role, license string
		allowed             bool
	}{
		{"normal compound license", "dependencies", "MIT OR ISC", true},
		{"optional import", "optionalDependencies", "BlueOak-1.0.0", false},
		{"development import", "devDependencies", "BlueOak-1.0.0", false},
		{"allowed optional import", "optionalDependencies", "MIT", true},
		{"allowed development import", "devDependencies", "ISC", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			web := t.TempDir()
			module := "node_modules/minimatch/index.js"
			manifestText := `{"` + tc.role + `":{"minimatch":"11.0.20"},"optionalDependencies":{"missing-at-root":"1.0.0"}}`
			if tc.role == "optionalDependencies" {
				manifestText = `{"optionalDependencies":{"minimatch":"11.0.20","missing-at-root":"1.0.0"}}`
			}
			writeTestFile(t, filepath.Join(web, "package.json"), manifestText)
			writeTestFile(t, filepath.Join(web, "pnpm-lock.yaml"), "packages:\n  minimatch@11.0.20:\n  missing-at-root@1.0.0:\n  missing@1.0.0:\n")
			pkg := `{"name":"minimatch","version":"11.0.20","license":"` + tc.license + `","optionalDependencies":{"missing":"1.0.0"}}`
			writeTestFile(t, filepath.Join(web, "node_modules/.pnpm/minimatch@11.0.20/node_modules/minimatch/package.json"), pkg)
			writeTestFile(t, filepath.Join(web, "node_modules/minimatch/package.json"), pkg)
			writeTestFile(t, filepath.Join(web, "node_modules/minimatch/LICENSE"), "synthetic fixture license")
			manifest := filepath.Join(web, "node_modules/.hometower-bundle-graph.json")
			writeTestFile(t, manifest, `{"modules":{"`+module+`":["`+module+`"]},"roots":["`+module+`"]}`)
			components, roots, err := webComponents(web)
			if err != nil {
				t.Fatal(err)
			}
			c := components[0]
			if c.Scope != "required" || c.License.String() != tc.license || !c.Direct || c.Dev != (tc.role == "devDependencies") || len(c.DependsOn) != 0 {
				t.Fatalf("unexpected shipped component: %+v", c)
			}
			if len(roots) != 1 || roots[0] != c.PURL || components[1].Role != "not-installed" || components[2].Role != "not-installed" {
				t.Fatalf("unexpected dependencies: %v / %+v", roots, components[1:])
			}
			if err := CheckLicenses(components); (err == nil) != tc.allowed {
				t.Fatalf("license policy: %v", err)
			}
			if tc.allowed {
				output := filepath.Join(web, "notices")
				if err := WriteNotices(output, components); err != nil {
					t.Fatal(err)
				}
				b, err := os.ReadFile(output)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(b), "Frontend package minimatch 11.0.20\n") ||
					strings.Contains(string(b), "Frontend package missing") {
					t.Fatal("notices have the wrong frontend scope")
				}
			}
			// The exact reviewed exception applies once this package is absent from
			// the emitted graph, even when package.json listed a runtime dependency.
			writeTestFile(t, manifest, `{"modules":{},"roots":[]}`)
			excluded, _, err := webComponents(web)
			if err != nil {
				t.Fatal(err)
			}
			if excluded[0].Scope != "excluded" {
				t.Fatal("manifest-only dependency marked shipped")
			}
			if err := CheckLicenses(excluded); err != nil {
				t.Fatal(err)
			}
		})
	}
}
