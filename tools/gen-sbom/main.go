package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/releasegraph"
)

type bomDocument struct {
	BomFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     bomMetadata     `json:"metadata"`
	Components   []bomComponent  `json:"components"`
	Dependencies []bomDependency `json:"dependencies"`
}

type bomMetadata struct {
	Timestamp  string         `json:"timestamp"`
	Tools      bomTools       `json:"tools"`
	Component  bomComponent   `json:"component"`
	Lifecycles []bomLifecycle `json:"lifecycles,omitempty"`
}

type bomLifecycle struct {
	Phase string `json:"phase"`
}

type bomTools struct {
	Components []bomComponent `json:"components"`
}

type bomComponent struct {
	Type       string        `json:"type"`
	BomRef     string        `json:"bom-ref,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Scope      string        `json:"scope,omitempty"`
	Licenses   []bomLicense  `json:"licenses,omitempty"`
	Properties []bomProperty `json:"properties,omitempty"`
}

type bomLicense struct {
	License    *bomLicenseID `json:"license,omitempty"`
	Expression string        `json:"expression,omitempty"`
}

type bomLicenseID struct {
	ID string `json:"id"`
}

type bomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type bomDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gen-sbom: "+err.Error())
		os.Exit(1)
	}
}

func run(argv []string) error {
	flags := flag.NewFlagSet("gen-sbom", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	out := flags.String("out", "", "write the CycloneDX document to this path")
	webDir := flags.String("web", "web", "frontend directory holding pnpm-lock.yaml and node_modules")
	name := flags.String("name", "hometower", "name of the application component")
	version := flags.String("version", "0.0.0-dev", "version of the application component")
	timestamp := flags.String("timestamp", "", "RFC 3339 timestamp of the document; defaults to SOURCE_DATE_EPOCH or now")
	list := flags.Bool("list", false, "print every component as kind, name, version, license and scope, one per line")
	verbose := flags.Bool("verbose", false, "explain on standard error how the licenses were resolved")
	check := flags.Bool("check", false, "fail when an included component carries an unknown or incompatible license")
	notice := flags.String("notice", "", "cross-check a NOTICE file against the component licenses")
	noticesOut := flags.String("notices-out", "", "write the shipped license and copyright texts")
	legacyNotice := flags.Bool("legacy-notice", false, "accept historical NOTICE rows that uniquely resolve to pinned components")
	if err := flags.Parse(argv); err != nil {
		return err
	}

	components, err := releasegraph.Collect(*webDir, *name, *version)
	if err != nil {
		return err
	}
	if *verbose {
		for _, c := range components {
			if c.Scope == "excluded" {
				fmt.Fprintf(os.Stderr, "gen-sbom: %s %s %s is not part of this build: %s\n", c.Kind, c.Name, c.Version, c.LicenseSrc)
			}
		}
	}

	if *list {
		for _, c := range components {
			fmt.Printf("%s\t%s\t%s\t%s\t%s\t%t\n", c.Kind, c.Name, c.Version, c.License, c.Scope, c.Direct)
		}
	}
	if *check || *notice != "" || *noticesOut != "" {
		if err := releasegraph.CheckLicenses(components); err != nil {
			return err
		}
	}
	if *notice != "" {
		data, err := os.ReadFile(*notice)
		if err != nil {
			return err
		}
		if err := checkNotice(string(data), components, *legacyNotice); err != nil {
			return err
		}
		fmt.Println("gen-sbom: NOTICE matches the dependency data")
	}
	if *noticesOut != "" {
		if err := releasegraph.WriteNotices(*noticesOut, components); err != nil {
			return err
		}
	}
	if *out == "" {
		if !*list && !*check && *notice == "" && *noticesOut == "" {
			return errors.New("nothing to do: pass -out, -list, -check, -notice or -notices-out")
		}
		return nil
	}

	document, err := build(components, *name, *version, *timestamp)
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(*out, encoded, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", *out, err)
	}
	fmt.Printf("gen-sbom: wrote %s (%d components)\n", *out, len(components))
	return nil
}

// build assembles the CycloneDX document.
func build(components []releasegraph.Component, name, version, timestamp string) (bomDocument, error) {
	when, err := documentTime(timestamp)
	if err != nil {
		return bomDocument{}, err
	}
	document := bomDocument{
		BomFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: bomMetadata{
			Timestamp: when,
			Tools: bomTools{Components: []bomComponent{{
				Type:    "application",
				Name:    "hometower gen-sbom",
				Version: "1",
			}}},
			Lifecycles: []bomLifecycle{{Phase: "build"}},
		},
	}
	for _, c := range components {
		entry := bomComponent{
			Type:    "library",
			BomRef:  c.PURL,
			Name:    c.Name,
			Version: c.Version,
			PURL:    c.PURL,
			Scope:   c.Scope,
		}
		if c.Kind == "app" {
			entry.Type = "application"
			document.Metadata.Component = entry
			continue
		}
		if c.License == releasegraph.UnknownLicense {
			entry.Licenses = nil
		} else if strings.ContainsAny(c.License, " ()") {
			entry.Licenses = []bomLicense{{Expression: c.License}}
		} else {
			entry.Licenses = []bomLicense{{License: &bomLicenseID{ID: c.License}}}
		}
		properties := []bomProperty{{Name: "hometower:kind", Value: c.Kind}}
		if c.Role != "" {
			properties = append(properties, bomProperty{Name: "hometower:role", Value: c.Role})
		}
		if c.Direct {
			properties = append(properties, bomProperty{Name: "hometower:direct", Value: "true"})
		}
		if c.Dev {
			properties = append(properties, bomProperty{Name: "hometower:development", Value: "true"})
		}
		properties = append(properties, bomProperty{Name: "hometower:license-source", Value: c.LicenseSrc})
		entry.Properties = properties
		document.Components = append(document.Components, entry)
	}
	for _, c := range components {
		if c.Scope != "required" {
			continue
		}
		refs := append([]string{}, c.DependsOn...)
		slices.Sort(refs)
		document.Dependencies = append(document.Dependencies, bomDependency{Ref: c.PURL, DependsOn: slices.Compact(refs)})
	}

	document.SerialNumber = serialNumber(components, name, version)
	return document, nil
}

// documentTime resolves the timestamp of the document.
func documentTime(value string) (string, error) {
	if strings.TrimSpace(value) != "" {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return "", fmt.Errorf("parse the timestamp: %w", err)
		}
		return parsed.UTC().Format(time.RFC3339), nil
	}
	if epoch := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH")); epoch != "" {
		seconds, err := time.ParseDuration(epoch + "s")
		if err != nil {
			return "", fmt.Errorf("parse SOURCE_DATE_EPOCH: %w", err)
		}
		return time.Unix(int64(seconds.Seconds()), 0).UTC().Format(time.RFC3339), nil
	}
	return time.Now().UTC().Format(time.RFC3339), nil
}

// serialNumber derives a stable urn:uuid from the component list, so the same
// input always produces the same document.
func serialNumber(components []releasegraph.Component, name, version string) string {
	digest := sha256.New()
	fmt.Fprintf(digest, "%s@%s\n", name, version)
	for _, c := range components {
		fmt.Fprintf(digest, "%s|%s|%s|%s|%s\n", c.Kind, c.Name, c.Version, c.License, c.Scope)
		deps := slices.Clone(c.DependsOn)
		slices.Sort(deps)
		for _, dep := range slices.Compact(deps) {
			fmt.Fprintf(digest, "%s -> %s\n", c.PURL, dep)
		}
	}
	sum := digest.Sum(nil)
	encoded := hex.EncodeToString(sum[:16])
	// The version and variant nibbles are set so the value is a well formed
	// UUID version 5 style identifier.
	return fmt.Sprintf("urn:uuid:%s-%s-5%s-%s%s-%s",
		encoded[0:8], encoded[8:12], encoded[13:16],
		variantNibble(encoded[16]), encoded[17:20], encoded[20:32])
}

func variantNibble(value byte) string {
	nibble := byte('8')
	switch {
	case value >= '0' && value <= '7':
		nibble = '8'
	case value >= '8' && value <= 'b':
		nibble = '9'
	case value >= 'c' && value <= 'f':
		nibble = 'a'
	}
	return string(nibble)
}
