package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestWindowsMountAcceptsOnlyADriveLetter(t *testing.T) {
	for _, mount := range []string{"C:", "c:", "C:\\", "c:\\", "D:"} {
		if err := ValidMountFor(domain.OSFamilyWindows, mount); err != nil {
			t.Fatalf("%q must be a valid Windows mount: %v", mount, err)
		}
	}
}

func TestWindowsMountIsNormalizedToAnUpperCaseDrive(t *testing.T) {
	cases := map[string]string{
		"C:":   "C:",
		"c:":   "C:",
		"C:\\": "C:",
		"c:\\": "C:",
		"d:":   "D:",
	}
	for input, want := range cases {
		got, err := NormalizeMountFor(domain.OSFamilyWindows, input)
		if err != nil {
			t.Fatalf("%q must normalize: %v", input, err)
		}
		if got != want {
			t.Fatalf("%q must normalize to %q, got %q", input, want, got)
		}
	}
}

func TestWindowsMountRefusesEverythingElse(t *testing.T) {
	refused := []string{
		"",
		"C:\\Windows",
		"C:\\Program Files",
		"\\\\server\\share",
		"\\\\?\\C:\\",
		"C:\\..",
		"C:..",
		"C: ",
		" C:",
		"C:;",
		"C:\"",
		"C:'",
		"C:&",
		"C:|",
		"C:$(id)",
		"CC:",
		"1:",
		"C::",
		"/var",
		strings.Repeat("C:", 40),
		"C:\n",
	}
	for _, mount := range refused {
		if err := ValidMountFor(domain.OSFamilyWindows, mount); err == nil {
			t.Fatalf("%q must be refused as a Windows mount", mount)
		}
		if _, err := NormalizeMountFor(domain.OSFamilyWindows, mount); err == nil {
			t.Fatalf("%q must not normalize", mount)
		}
	}
}

func TestLinuxAndMacOSKeepThePosixRule(t *testing.T) {
	for _, family := range []domain.OSFamily{"", domain.OSFamilyLinux, domain.OSFamilyMacOS} {
		for _, mount := range []string{"/", "/var", "/System/Volumes/Data"} {
			if err := ValidMountFor(family, mount); err != nil {
				t.Fatalf("%s: %q must stay valid: %v", family, mount, err)
			}
			normalized, err := NormalizeMountFor(family, mount)
			if err != nil || normalized != mount {
				t.Fatalf("%s: %q must stay unchanged, got %q (%v)", family, mount, normalized, err)
			}
		}
		for _, mount := range []string{"C:", "C:\\Windows", "var", "/var/../etc"} {
			if err := ValidMountFor(family, mount); err == nil {
				t.Fatalf("%s: %q must stay refused", family, mount)
			}
		}
	}
}

func TestAndroidKeepsThePosixRuleAndAnUnknownFamilyHasNoRule(t *testing.T) {
	for _, mount := range []string{"/", "/data", "/storage/emulated", "/sdcard"} {
		if err := ValidMountFor(domain.OSFamilyAndroid, mount); err != nil {
			t.Fatalf("%q must be a valid Android mount: %v", mount, err)
		}
		normalized, err := NormalizeMountFor(domain.OSFamilyAndroid, mount)
		if err != nil || normalized != mount {
			t.Fatalf("%q must stay unchanged, got %q (%v)", mount, normalized, err)
		}
	}
	for _, mount := range []string{"C:", "data", "/data/../etc", "/data;"} {
		if err := ValidMountFor(domain.OSFamilyAndroid, mount); err == nil {
			t.Fatalf("%q must be refused as an Android mount", mount)
		}
	}
	err := ValidMountFor(domain.OSFamily("plan9"), "/")
	if !errors.Is(err, ErrUnsupportedOSFamily) {
		t.Fatalf("an unknown family must be refused with ErrUnsupportedOSFamily, got %v", err)
	}
	if err := ValidateMountsFor(domain.OSFamily("plan9"), []string{"/"}); !errors.Is(err, ErrUnsupportedOSFamily) {
		t.Fatalf("a whitelist of an unknown family must be refused, got %v", err)
	}
}

func TestMountWhitelistsAreValidatedAndNormalized(t *testing.T) {
	normalized, err := NormalizeMountsFor(domain.OSFamilyWindows, []string{"c:", "C:\\", "D:"})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	want := []string{"C:", "C:", "D:"}
	for index, value := range want {
		if normalized[index] != value {
			t.Fatalf("entry %d must be %q, got %q", index, value, normalized[index])
		}
	}

	if err := ValidateMountsFor(domain.OSFamilyWindows, []string{"C:", "C:\\Windows"}); err == nil {
		t.Fatal("one invalid entry must refuse the whole whitelist")
	}
	if _, err := NormalizeMountsFor(domain.OSFamilyWindows, make([]string, MaxMounts+1)); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("an oversized whitelist must be refused, got %v", err)
	}
	if err := ValidateMountsFor(domain.OSFamilyLinux, make([]string, MaxMounts+1)); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("an oversized Linux whitelist must stay refused, got %v", err)
	}
}
