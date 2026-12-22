// Command verify-release prints the verified artifact paths, one per line.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/lba0zi/hometower/internal/releaseverify"
)

func main() {
	dir := flag.String("dist", "dist", "release artifact directory")
	version := flag.String("version", "", "expected version with leading v")
	commit := flag.String("commit", "", "expected full Git SHA in vcs.revision and the displayed Commit")
	flag.Parse()
	paths, err := releaseverify.Verify(*dir, *version, *commit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify-release:", err)
		os.Exit(1)
	}
	for _, path := range paths {
		fmt.Println(path)
	}
}
