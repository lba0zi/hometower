package main

import (
	"errors"
	"flag"
	"fmt"
	"github.com/lba0zi/hometower/internal/releasegraph"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gen-notices: "+err.Error())
		os.Exit(1)
	}
}

func run(argv []string) error {
	flags := flag.NewFlagSet("gen-notices", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	out := flags.String("out", filepath.Join("dist", "THIRD_PARTY_NOTICES.txt"), "write the third-party notices to this path")
	webDir := flags.String("web", "web", "frontend directory holding package.json and node_modules")
	if err := flags.Parse(argv); err != nil {
		return err
	}
	if strings.TrimSpace(*out) == "" {
		return errors.New("an output path is required")
	}

	components, err := releasegraph.Collect(*webDir, "hometower", "0.0.0-dev")
	if err != nil {
		return err
	}
	if err := releasegraph.CheckLicenses(components); err != nil {
		return err
	}
	return releasegraph.WriteNotices(*out, components)
}
