package webui

import (
	"io/fs"
	"strings"
	"testing"
)

func TestAssetsAreEmbedded(t *testing.T) {
	sub, err := Assets()
	if err != nil {
		t.Fatalf("Assets: %v", err)
	}
	if _, err := fs.Stat(sub, "placeholder/index.html"); err != nil {
		t.Fatalf("the committed placeholder must always be embedded: %v", err)
	}
}

func TestPlaceholderIsUsable(t *testing.T) {
	page, err := Placeholder()
	if err != nil {
		t.Fatalf("Placeholder: %v", err)
	}
	if !strings.Contains(string(page), "placeholder") {
		t.Fatal("the placeholder page must say it is a placeholder")
	}
}

func TestBuiltMatchesIndexPresence(t *testing.T) {
	sub, err := Assets()
	if err != nil {
		t.Fatalf("Assets: %v", err)
	}
	_, statErr := fs.Stat(sub, "index.html")
	if Built() != (statErr == nil) {
		t.Fatal("Built must report whether index.html is embedded")
	}
}
