package buildinfo

import (
	"strings"
	"testing"
)

func TestDefaultsDescribeADevelopmentBuild(t *testing.T) {
	if Version != "0.1.0-dev" || Commit != "unknown" || BuildDate != "unknown" || Stage != "v0.1.0-preview" {
		t.Fatalf("unexpected defaults: %q %q %q %q", Version, Commit, BuildDate, Stage)
	}
}

func TestDescribeCarriesEveryField(t *testing.T) {
	text := Describe("hometowerd")
	for _, want := range []string{"hometowerd", Version, Stage, Commit, BuildDate} {
		if !strings.Contains(text, want) {
			t.Fatalf("the build identity must contain %q, got %q", want, text)
		}
	}
	if strings.Count(text, "\n") != 4 {
		t.Fatalf("expected four lines, got %q", text)
	}
}
