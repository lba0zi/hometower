package main

import (
	"slices"
	"testing"

	"github.com/lba0zi/hometower/internal/releasegraph"
)

func TestNoticeChecksIdentityAndEntireExpression(t *testing.T) {
	const section = "## Third-party software\n"
	first := "    npm fixture 1.0.0 | MIT OR ISC\n"
	second := "    npm fixture 2.0.0 | MIT AND (ISC OR 0BSD)\n"
	components := []releasegraph.Component{
		{Kind: "npm", Name: "fixture", Version: "1.0.0", License: "MIT OR ISC", Scope: "required"},
		{Kind: "npm", Name: "fixture", Version: "2.0.0", License: "MIT AND (ISC OR 0BSD)", Scope: "required"},
	}
	for _, tc := range []struct {
		rows string
		ok   bool
	}{
		{first + second, true},
		{second, false},
		{first + second + first, false},
		{"    npm fixture 1.0.0 | MIT\n" + second, false},
		{"    npm fixture 1.0.1 | MIT OR ISC\n" + second, false},
		{"    go fixture 1.0.0 | MIT OR ISC\n" + second, false},
	} {
		if err := checkNotice(section+tc.rows, components, false); (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.rows, err)
		}
	}
	if err := checkNotice(section+"    fixture MIT\n", components, true); err == nil {
		t.Fatal("legacy NOTICE matched ambiguous versions")
	}
}

func TestSBOMKeepsShippedEdges(t *testing.T) {
	components := []releasegraph.Component{
		{Kind: "app", Name: "app", PURL: "app", Scope: "required", DependsOn: []string{"direct", "direct"}},
		{Kind: "npm", Name: "direct", PURL: "direct", License: "MIT", Scope: "required", DependsOn: []string{"indirect"}},
		{Kind: "npm", Name: "indirect", PURL: "indirect", License: "ISC", Scope: "required"},
		{Kind: "npm", Name: "tool", PURL: "tool", License: "MIT", Scope: "excluded"},
	}
	bom, err := build(components, "app", "1.0.0", "2000-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if len(bom.Components) != 3 || len(bom.Dependencies) != 3 {
		t.Fatalf("unexpected inventory and graph: %+v", bom)
	}
	for i, want := range [][]string{{"direct"}, {"indirect"}, {}} {
		if bom.Dependencies[i].Ref != components[i].PURL || !slices.Equal(bom.Dependencies[i].DependsOn, want) {
			t.Fatalf("%s dependency edges: %v", components[i].PURL, bom.Dependencies[i])
		}
	}
}
