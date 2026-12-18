package audit

import (
	"strings"
	"testing"
)

func TestRound2SanitizeTextRedactsVolumesAndTrailingPersonalPathWords(t *testing.T) {
	backslash := string([]byte{92})
	homePath := strings.Join([]string{"", "home", "Ada Lovelace"}, "/")
	homePrefix := strings.Join([]string{"", "home", ""}, "/")
	cases := map[string][]string{
		"Lab " + homePath:           {"Ada", "Lovelace", homePrefix},
		"Lab /Volumes/Ada Lovelace": {"Lovelace", "/Volumes/"},
		"/Volumes/Ada":              {"/Volumes/Ad", "Ada"},
		"Lab " + "C:" + backslash + "Users" + backslash + "Ada Lovelace": {"Ada", "Lovelace", "Users"},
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
