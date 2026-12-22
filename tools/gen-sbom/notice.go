package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/lba0zi/hometower/internal/releasegraph"
)

func checkNotice(text string, components []releasegraph.Component, legacy bool) error {
	_, section, found := strings.Cut(text, "## Third-party software\n")
	if !found {
		return errors.New("NOTICE has no third-party software section")
	}

	byID := map[string][]releasegraph.Component{}
	identity := func(c releasegraph.Component) string {
		if legacy {
			return c.Name
		}
		return c.Kind + " " + c.Name + " " + c.Version
	}
	for _, c := range components {
		if c.Kind != "app" {
			id := identity(c)
			byID[id] = append(byID[id], c)
		}
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "    ") || strings.TrimSpace(line) == "" {
			continue
		}
		row := strings.TrimSpace(line)
		id, expression, ok := strings.Cut(row, " | ")
		if legacy {
			fields := strings.Fields(row)
			if len(fields) < 2 {
				return fmt.Errorf("incomplete legacy NOTICE row for %s", fields[0])
			}
			id, expression, ok = fields[0], fields[1], true
		}
		expression = canonicalExpression(expression)
		if !ok || expression == "" || expression == releasegraph.UnknownLicense {
			return fmt.Errorf("NOTICE row for %s has no verifiable license expression", id)
		}
		if listed[id] {
			return fmt.Errorf("NOTICE repeats %s", id)
		}
		listed[id] = true
		matches := byID[id]
		if len(matches) != 1 {
			return fmt.Errorf("NOTICE row for %s must match exactly one component", id)
		}
		c := matches[0]
		if releasegraph.LicenseExempt(c) && c.License == releasegraph.UnknownLicense {
			continue
		}
		if expression != canonicalExpression(c.License) {
			return fmt.Errorf("NOTICE states %q for %s %s, but the dependency reports %q", expression, c.Name, c.Version, c.License)
		}
	}
	for _, c := range components {
		if c.Kind != "app" && c.Kind != "go-stdlib" && c.Scope == "required" && !listed[identity(c)] {
			return fmt.Errorf("NOTICE does not list %s %s %s", c.Kind, c.Name, c.Version)
		}
	}
	return nil
}

func canonicalExpression(expression string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(expression)), " ")
}
