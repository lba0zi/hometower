package audit

import (
	"strings"
	"testing"
)

func TestRound2SanitizeTextRedactsVolumesAndTrailingPersonalPathWords(t *testing.T) {
	backslash := string([]byte{92})
	homePath := strings.Join([]string{"", "home", "Ada Lovelace"}, "/")
	homePrefix := strings.Join([]string{"", "home", ""}, "/")
	volumesJournal := strings.Join([]string{"", "Volumes", "Ada Lovelace", "Private", "Journal"}, "/")
	dataPath := strings.Join([]string{"", "data", "Ada Lovelace"}, "/")
	mediaPath := strings.Join([]string{"", "media", "Ada Lovelace"}, "/")
	winPath := "C:" + backslash + "Users" + backslash + "O'Connor" + backslash + "Secret Docs"
	cases := map[string][]string{
		"Lab " + homePath:       {"Ada", "Lovelace", homePrefix},
		"Lab " + volumesJournal: {"Ada", "Lovelace", "Private", "Journal", "/Volumes/"},
		volumesJournal:          {"Ada", "Lovelace", "Private", "Journal", "/Volumes/"},
		"Lab " + dataPath:       {"Ada", "Lovelace", "/data/"},
		"Lab " + mediaPath:      {"Ada", "Lovelace", "/media/"},
		"Lab " + winPath:        {"Ada", "O'Connor", "Secret", "Users"},
	}
	for input, forbidden := range cases {
		got := SanitizeText(input)
		for _, marker := range forbidden {
			if strings.Contains(got, marker) {
				t.Fatalf("SanitizeText(%q) = %q still contains %q", input, got, marker)
			}
		}
		if got == "" {
			t.Fatalf("SanitizeText(%q) returned empty", input)
		}
	}
}

func TestRound3ContainsPathAndNeutralDiscoveryLabel(t *testing.T) {
	backslash := string([]byte{92})
	pathNames := []string{
		"Lab " + strings.Join([]string{"", "Volumes", "Ada Lovelace", "Private", "Journal"}, "/"),
		strings.Join([]string{"", "data", "Ada Lovelace"}, "/"),
		strings.Join([]string{"", "media", "Ada Lovelace"}, "/"),
		"Lab " + strings.Join([]string{"", "home", "someone"}, "/"),
		"Lab " + strings.Join([]string{"", "Users", "someone", "file"}, "/"),
		"Lab " + strings.Join([]string{"", "srv", "someone", "share"}, "/"),
		"C:" + backslash + "Users" + backslash + "O'Connor" + backslash + "Secret Docs",
		backslash + backslash + "nas" + backslash + "share" + backslash + "file",
		"~/notes/private",
	}
	for _, name := range pathNames {
		if !ContainsPath(name) {
			t.Fatalf("ContainsPath(%q) must be true", name)
		}
		if got := SanitizeDiscoveryLabel(name); got != NeutralDiscoveryLabel {
			t.Fatalf("SanitizeDiscoveryLabel(%q) = %q, want %q", name, got, NeutralDiscoveryLabel)
		}
	}
	for _, safe := range []string{"HomeNAS", "Workshop PC", "Living Room TV", "office-printer"} {
		if ContainsPath(safe) {
			t.Fatalf("ContainsPath(%q) must be false", safe)
		}
		if got := SanitizeDiscoveryLabel(safe); got != safe {
			t.Fatalf("SanitizeDiscoveryLabel(%q) = %q, want unchanged", safe, got)
		}
	}
}
