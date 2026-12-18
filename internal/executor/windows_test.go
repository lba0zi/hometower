package executor

import (
	"errors"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestParseWindowsDiskUsageComputesTheUsedBytes(t *testing.T) {
	out := []byte("C:|NTFS|107374182400|53687091200\r\n" +
		"D:|ReFS|2147483648|1073741824\n")
	volumes, err := ParseWindowsDiskUsage(out)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(volumes) != 2 {
		t.Fatalf("every fixed disk must be reported, got %d", len(volumes))
	}

	first := volumes[0]
	if first.Mount != "C:" || first.Filesystem != "NTFS" {
		t.Fatalf("the device id and the filesystem must be kept: %+v", first)
	}
	if first.TotalBytes != 107374182400 || first.UsedBytes != 107374182400-53687091200 {
		t.Fatalf("the used bytes must be size minus free space: %+v", first)
	}
	if first.UsedPercent != 50 {
		t.Fatalf("the percentage must be computed, got %d", first.UsedPercent)
	}
	if volumes[1].UsedPercent != 50 {
		t.Fatalf("the second disk must be parsed too: %+v", volumes[1])
	}
}

func TestParseWindowsDiskUsageHandlesAZeroSizedDisk(t *testing.T) {
	volumes, err := ParseWindowsDiskUsage([]byte("X:|FAT32|0|0\n"))
	if err != nil {
		t.Fatalf("a zero sized disk is a valid answer: %v", err)
	}
	if volumes[0].UsedBytes != 0 || volumes[0].UsedPercent != 0 {
		t.Fatalf("a zero sized disk must report nothing used: %+v", volumes[0])
	}
}

func TestParseWindowsDiskUsageClampsThePercentage(t *testing.T) {
	volumes, err := ParseWindowsDiskUsage([]byte("C:|NTFS|100|250\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if volumes[0].UsedBytes != 0 || volumes[0].UsedPercent != 0 {
		t.Fatalf("a free space larger than the size must never report usage: %+v", volumes[0])
	}
}

func TestParseWindowsDiskUsageRefusesMalformedOutput(t *testing.T) {
	for _, out := range []string{
		"",
		"   \n\n",
		"C:|NTFS|100\n",
		"C:|NTFS|100|50|extra\n",
		"C:|NTFS|not-a-number|50\n",
		"C:|NTFS|100|not-a-number\n",
		"C:|NTFS|-1|50\n",
		"C:|NTFS|100|-1\n",
	} {
		if _, err := ParseWindowsDiskUsage([]byte(out)); !errors.Is(err, ErrUnparsableOutput) {
			t.Fatalf("%q must be refused, got %v", out, err)
		}
	}
}

func TestParseWindowsDiskUsageSanitizesTheLabels(t *testing.T) {
	longToken := strings.Repeat("a1B2", 12)
	personalPath := strings.Join([]string{"", "Users", "someone", ".ssh", "id_ed25519"}, "/")
	privateAddr := "203.0." + "113.7"

	volumes, err := ParseWindowsDiskUsage([]byte(longToken + personalPath + privateAddr + "|NTFS|100|50\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, forbidden := range []string{longToken, personalPath, privateAddr} {
		if strings.Contains(volumes[0].Mount, forbidden) {
			t.Fatalf("the mount label leaked %q: %q", forbidden, volumes[0].Mount)
		}
	}
	if len(volumes[0].Mount) > MaxDetailLen {
		t.Fatalf("the mount label must stay bounded, got %d characters", len(volumes[0].Mount))
	}
}

func TestParseWindowsServiceMapsTheStates(t *testing.T) {
	cases := map[string]string{
		"Running":       "active",
		"Stopped":       "inactive",
		"Start Pending": "activating",
		"Stop Pending":  "deactivating",
		"Paused":        "unknown",
		"":              "unknown",
	}
	for state, want := range cases {
		out := "Name=sshd\nState=" + state + "\nStartMode=Auto\nDisplayName=OpenSSH SSH Server\n"
		service, err := ParseWindowsService([]byte(out), "sshd")
		if err != nil {
			t.Fatalf("parse %q: %v", state, err)
		}
		if service.State != want {
			t.Fatalf("the state %q must map to %q, got %q", state, want, service.State)
		}
		if service.Name != "sshd" {
			t.Fatalf("the requested name must be kept, got %q", service.Name)
		}
		if !service.Enabled {
			t.Fatalf("an automatic start mode must be enabled, got %+v", service)
		}
		if service.Detail != "OpenSSH SSH Server" {
			t.Fatalf("the display name must be the detail, got %q", service.Detail)
		}
	}
}

func TestParseWindowsServiceReportsAMissingServiceAsUnknown(t *testing.T) {
	service, err := ParseWindowsService(nil, "sshd")
	if err != nil {
		t.Fatalf("an empty answer must parse: %v", err)
	}
	if service.State != "unknown" || service.Enabled || service.Detail != "" {
		t.Fatalf("a service that does not exist must be unknown: %+v", service)
	}
}

func TestParseWindowsServiceOnlyAutoIsEnabled(t *testing.T) {
	for _, mode := range []string{"Manual", "Disabled", "Boot", "System", ""} {
		service, err := ParseWindowsService([]byte("Name=sshd\nState=Running\nStartMode="+mode+"\n"), "sshd")
		if err != nil {
			t.Fatalf("parse %q: %v", mode, err)
		}
		if service.Enabled {
			t.Fatalf("the start mode %q must not be enabled: %+v", mode, service)
		}
	}
}

func TestParseWindowsServiceSanitizesTheDetail(t *testing.T) {
	longToken := strings.Repeat("a1B2", 12)
	privateAddr := "203.0." + "113.7"
	out := "Name=sshd\nState=Running\nStartMode=Auto\nDisplayName=" + longToken + privateAddr + "\n"

	service, err := ParseWindowsService([]byte(out), "sshd")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, forbidden := range []string{longToken, privateAddr} {
		if strings.Contains(service.Detail, forbidden) {
			t.Fatalf("the detail leaked %q: %q", forbidden, service.Detail)
		}
	}
	if len(service.Detail) > MaxDetailLen {
		t.Fatalf("the detail must stay bounded, got %d characters", len(service.Detail))
	}
}

func TestWindowsCommandsAreFixedAndValidated(t *testing.T) {
	if !strings.Contains(WindowsDiskUsageCommand, "Win32_LogicalDisk") ||
		!strings.Contains(WindowsDiskUsageCommand, "DriveType=3") {
		t.Fatalf("the disk command must query the fixed disks: %q", WindowsDiskUsageCommand)
	}
	if strings.Contains(WindowsDiskUsageCommand, "|") && !strings.Contains(WindowsDiskUsageCommand, "'|'") {
		t.Fatal("the separator must only appear inside a PowerShell string")
	}
	if !strings.HasPrefix(WindowsDiskUsageCommand, "powershell -NoProfile -NonInteractive -Command ") {
		t.Fatalf("the disk command must be a fixed PowerShell one liner: %q", WindowsDiskUsageCommand)
	}

	command, err := WindowsServiceCommandFor("sshd")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.HasPrefix(command, WindowsServiceCommandPrefix) || !strings.HasSuffix(command, WindowsServiceCommandSuffix) {
		t.Fatalf("the service command must be the fixed template: %q", command)
	}
	for _, name := range []string{"sshd'; whoami; '", "sshd\"", "sshd;", "ssh d", "", "../etc", "a/b"} {
		if _, err := WindowsServiceCommandFor(name); err == nil {
			t.Fatalf("%q must never become a Windows command", name)
		}
	}
}

func TestWindowsTargetSelectsTheWindowsCommands(t *testing.T) {
	if got := targetOSFamily(Target{OSFamily: domain.OSFamilyWindows}); got != domain.OSFamilyWindows {
		t.Fatalf("a stated Windows family must be kept, got %q", got)
	}
}
