// Package webui embeds the built frontend.
//
// The committed placeholder under assets/placeholder keeps go build and
// go test working in a clean checkout where web/dist has never been built.
// make build copies the real Vite output next to it, and Built then reports
// true.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:assets
var assets embed.FS

// Assets returns the embedded asset tree rooted at the build output.
func Assets() (fs.FS, error) { return fs.Sub(assets, "assets") }

// Built reports whether a real frontend build is embedded.
func Built() bool {
	sub, err := Assets()
	if err != nil {
		return false
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return false
	}
	return true
}

// Placeholder returns the placeholder page used when no build is embedded.
func Placeholder() ([]byte, error) {
	sub, err := Assets()
	if err != nil {
		return nil, err
	}
	return fs.ReadFile(sub, "placeholder/index.html")
}
