package main

import (
	"errors"
	"fmt"
	"strings"
)

func checkNotice(text string, components []component) error {
	_, thirdParty, found := strings.Cut(text, "## Third-party software\n")
	if !found {
		return errors.New("NOTICE has no third-party software section")
	}

	byName := make(map[string][]component)
	for _, c := range components {
		if c.Kind != "app" {
			byName[c.Name] = append(byName[c.Name], c)
		}
	}
	listed := make(map[string]bool)
	for _, line := range strings.Split(thirdParty, "\n") {
		if !strings.HasPrefix(line, "    ") || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		name := fields[0]
		if listed[name] {
			return fmt.Errorf("NOTICE repeats %s", name)
		}
		listed[name] = true
		matches := byName[name]
		if len(matches) == 0 {
			return fmt.Errorf("NOTICE names %s, which is not a dependency", name)
		}
		for _, c := range matches {
			if licenseExempt(c) && (c.License == unknownLicense || c.License == "") {
				continue
			}
			if len(fields) < 2 || fields[1] == unknownLicense {
				return fmt.Errorf("NOTICE has no verifiable license for %s", name)
			}
			if fields[1] != c.License {
				return fmt.Errorf("NOTICE states %s for %s, but dependency version %s reports %q",
					fields[1], name, c.Version, c.License)
			}
		}
	}

	for _, c := range components {
		required := (c.Kind == "go" && c.Direct) || (c.Kind == "npm" && c.Scope == "required")
		if required && !listed[c.Name] {
			return fmt.Errorf("NOTICE does not name the %s component %s", c.Kind, c.Name)
		}
	}
	return nil
}
