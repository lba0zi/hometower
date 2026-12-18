// Package buildinfo carries the build identity of the HomeTower binaries.
//
// The four values below are plain variables on purpose: a release build
// overwrites them with -ldflags -X, so the same source tree produces a binary
// that reports the version, the commit and the build date it was actually
// built from. A plain "go build" or "go test" keeps the defaults, which say
// exactly that: a development build of an unreleased tree.
package buildinfo

import "strings"

// Build identity. The defaults describe a development build.
var (
	// Version is the semantic version of this build.
	Version = "0.1.0-dev"
	// Commit is the git commit the build was made from.
	Commit = "unknown"
	// BuildDate is the UTC build timestamp in RFC 3339 form.
	BuildDate = "unknown"
	// Stage identifies the release channel and tag of this build.
	Stage = "v0.1.0-preview"
)

// Describe returns the build identity of one binary, one field per line.
//
// It is what --version prints, so an operator can read the version, the
// commit, the build date and the preview stage without any other tool.
func Describe(program string) string {
	var b strings.Builder
	b.WriteString(program)
	b.WriteString(" ")
	b.WriteString(Version)
	b.WriteString("\n")
	b.WriteString("  stage:      ")
	b.WriteString(Stage)
	b.WriteString("\n")
	b.WriteString("  commit:     ")
	b.WriteString(Commit)
	b.WriteString("\n")
	b.WriteString("  build date: ")
	b.WriteString(BuildDate)
	b.WriteString("\n")
	return b.String()
}
