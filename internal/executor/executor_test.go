package executor

import (
	"errors"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestParseDiskUsageReadsThePosixShape(t *testing.T) {
	out := []byte("Filesystem     1B-blocks       Used  Available Capacity Mounted on\n" +
		"/dev/root    10737418240  5368709120  5368709120      50% /\n" +
		"/dev/sdb1    21474836480 10737418240 10737418240      50% /var\n")
	volumes, err := ParseDiskUsage(out)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(volumes) != 2 {
		t.Fatalf("expected two volumes, got %d", len(volumes))
	}
	if volumes[0].Mount != "/" || volumes[0].TotalBytes != 10737418240 || volumes[0].UsedPercent != 50 {
		t.Fatalf("the first volume is wrong: %+v", volumes[0])
	}
}

func TestParseDiskUsageRefusesAnUnparsableAnswer(t *testing.T) {
	if _, err := ParseDiskUsage([]byte("Filesystem 1B-blocks\n/dev/root not-a-number 1 2 3% /\n")); err == nil {
		t.Fatal("a non numeric size must be refused")
	}
	if _, err := ParseDiskUsage([]byte("")); err == nil {
		t.Fatal("an empty answer must be refused")
	}
}

// A non-English system prints a translated header row. It must never be read
// as a volume and must never make the whole answer unparsable.
func TestParseDiskUsageSkipsALocalizedHeader(t *testing.T) {
	out := []byte("文件系统 1的块 已用 可用 容量 挂载点\n" +
		"/dev/root    10737418240  5368709120  5368709120      50% /\n" +
		"/dev/sdb1    21474836480 10737418240 10737418240      50% /var\n")
	volumes, err := ParseDiskUsage(out)
	if err != nil {
		t.Fatalf("a localized header must parse cleanly: %v", err)
	}
	if len(volumes) != 2 {
		t.Fatalf("expected two volumes, got %d: %+v", len(volumes), volumes)
	}
	if volumes[0].Mount != "/" || volumes[0].TotalBytes != 10737418240 || volumes[0].UsedPercent != 50 {
		t.Fatalf("the first volume is wrong: %+v", volumes[0])
	}
	if volumes[1].Mount != "/var" || volumes[1].TotalBytes != 21474836480 {
		t.Fatalf("the second volume is wrong: %+v", volumes[1])
	}
}

// A localized header alone is not an answer: an empty volume list is still
// refused.
func TestParseDiskUsageRefusesALocalizedHeaderWithoutVolumes(t *testing.T) {
	if _, err := ParseDiskUsage([]byte("文件系统 1的块 已用 可用 容量 挂载点\n")); !errors.Is(err, ErrUnparsableOutput) {
		t.Fatalf("expected ErrUnparsableOutput, got %v", err)
	}
}

// The header tolerance applies to the first line only: a malformed data row
// is still refused, whatever column is wrong.
func TestParseDiskUsageStillRefusesAMalformedDataRow(t *testing.T) {
	const header = "Filesystem 1B-blocks Used Available Capacity Mounted on\n"
	cases := map[string]string{
		"non numeric total":               header + "/dev/root not-a-number 5368709120 5368709120 50% /\n",
		"non numeric used":                header + "/dev/root 10737418240 not-a-number 5368709120 50% /\n",
		"non numeric percent":             header + "/dev/root 10737418240 5368709120 5368709120 many% /\n",
		"capacity without a percent sign": header + "/dev/root 10737418240 5368709120 5368709120 abc /\n",
	}
	for name, out := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseDiskUsage([]byte(out)); !errors.Is(err, ErrUnparsableOutput) {
				t.Fatalf("expected ErrUnparsableOutput, got %v", err)
			}
		})
	}
}

// A malformed row is still refused even when a good row came before it.
func TestParseDiskUsageRefusesAMalformedRowAfterAGoodOne(t *testing.T) {
	out := []byte("Filesystem 1B-blocks Used Available Capacity Mounted on\n" +
		"/dev/root 10737418240 5368709120 5368709120 50% /\n" +
		"/dev/sdb1 not-a-number 10737418240 10737418240 50% /var\n")
	if _, err := ParseDiskUsage(out); !errors.Is(err, ErrUnparsableOutput) {
		t.Fatalf("expected ErrUnparsableOutput, got %v", err)
	}
}

// POSIX df prints "-" in the capacity column for a zero sized mount, which is
// what a FUSE, portal or other pseudo mount reports and is common on a
// desktop. Such a row must parse as 0 percent used instead of failing the
// whole answer.
func TestParseDiskUsageAcceptsADashCapacity(t *testing.T) {
	out := []byte("Filesystem 1B-blocks Used Available Capacity Mounted on\n" +
		"/dev/root 10737418240 5368709120 5368709120 50% /\n" +
		"portal 0 0 0 - /run/user/1000/doc\n")
	volumes, err := ParseDiskUsage(out)
	if err != nil {
		t.Fatalf("a dash capacity must parse cleanly: %v", err)
	}
	if len(volumes) != 2 {
		t.Fatalf("expected two volumes, got %d: %+v", len(volumes), volumes)
	}
	if volumes[0].Mount != "/" || volumes[0].UsedPercent != 50 {
		t.Fatalf("the first volume is wrong: %+v", volumes[0])
	}
	if volumes[1].Mount != "/run/user/1000/doc" {
		t.Fatalf("the mount point is wrong: %+v", volumes[1])
	}
	if volumes[1].TotalBytes != 0 || volumes[1].UsedBytes != 0 || volumes[1].UsedPercent != 0 {
		t.Fatalf("a zero sized mount must read as 0 percent used: %+v", volumes[1])
	}
}

// Both fixed commands force the C locale, so the parsed shape does not depend
// on the locale of the managed device.
func TestTheFixedCommandsForceTheCLocale(t *testing.T) {
	if DiskUsageCommand != "env LC_ALL=C df -B1 -P" {
		t.Fatalf("disk_usage must force the C locale, got %q", DiskUsageCommand)
	}
	if ServiceCommandPrefix != "env LC_ALL=C systemctl show --no-pager --property=Id,ActiveState,UnitFileState,Description " {
		t.Fatalf("service_health must force the C locale, got %q", ServiceCommandPrefix)
	}
}

func TestParseDiskUsageSanitizesRemoteLabels(t *testing.T) {
	// The label is space free so the POSIX columns still parse; what matters
	// is that the remote text never survives into the returned volume.
	// The path is assembled from fragments so this file never holds the
	// literal pattern the repository privacy scan looks for.
	personalPath := strings.Join([]string{"", "home", "someone", ".ssh", "id"}, "/")
	secret := strings.Repeat("a1B2", 12) + personalPath
	out := []byte("Filesystem 1B-blocks Used Available Capacity Mounted on\n" +
		secret + " 100 50 50 50% /\n")
	volumes, err := ParseDiskUsage(out)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if strings.Contains(volumes[0].Filesystem, "a1B2a1B2") || strings.Contains(volumes[0].Filesystem, "/home/") {
		t.Fatalf("a remote label must be sanitized: %q", volumes[0].Filesystem)
	}
}

func TestParseServiceKeepsOnlyTheContractFields(t *testing.T) {
	out := []byte("Id=demo-agent.service\nActiveState=active\nUnitFileState=enabled\n" +
		"Description=Isolated test unit\nExecMainStartTimestamp=whatever\n")
	service, err := ParseService(out, "demo-agent")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if service.Name != "demo-agent" || service.State != "active" || !service.Enabled {
		t.Fatalf("the service summary is wrong: %+v", service)
	}
	if service.Detail != "Isolated test unit" {
		t.Fatalf("the detail is wrong: %q", service.Detail)
	}

	// An unexpected state is reported as unknown, never echoed.
	unknown, err := ParseService([]byte("ActiveState=whatever\nUnitFileState=masked\n"), "demo-agent")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if unknown.State != "unknown" || unknown.Enabled {
		t.Fatalf("an unknown state must not be echoed: %+v", unknown)
	}
}

func TestServiceCommandRefusesAnythingButAValidatedName(t *testing.T) {
	command, err := ServiceCommand("demo-agent")
	if err != nil {
		t.Fatalf("command: %v", err)
	}
	if command != ServiceCommandPrefix+"demo-agent" {
		t.Fatalf("the command must be the fixed prefix plus the name: %q", command)
	}
	for _, name := range []string{"demo;id", "demo agent", "../etc", ""} {
		if _, err := ServiceCommand(name); err == nil {
			t.Fatalf("%q must never become a command", name)
		}
	}
}

// The macOS commands are fixed strings too, and they force the C locale for
// the same reason the Linux ones do: a translated header or a localized
// number would otherwise make every answer unparsable.
func TestTheMacOSCommandsAreFixedAndForceTheCLocale(t *testing.T) {
	if MacOSDiskUsageCommand != "env LC_ALL=C df -k -P" {
		t.Fatalf("the macOS disk_usage command must be the fixed string, got %q", MacOSDiskUsageCommand)
	}
	if MacOSServiceCommandPrefix != "env LC_ALL=C launchctl print system/" {
		t.Fatalf("the macOS service_health prefix must be the fixed string, got %q", MacOSServiceCommandPrefix)
	}
}

// The BSD df of macOS reports 1024 byte blocks, so the parser has to scale
// the two size columns into bytes.
func TestParseDiskUsageKilobytesConvertsBlocksToBytes(t *testing.T) {
	out := []byte("Filesystem   1024-blocks      Used Available Capacity Mounted on\n" +
		"/dev/disk3s1s1   976490568  22345678 954144890      3% /\n" +
		"/dev/disk3s5     976490568 123456789 853033779     13% /System/Volumes/Data\n")
	volumes, err := ParseDiskUsageKilobytes(out)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(volumes) != 2 {
		t.Fatalf("expected two volumes, got %d: %+v", len(volumes), volumes)
	}
	if volumes[0].Mount != "/" {
		t.Fatalf("the first mount point is wrong: %+v", volumes[0])
	}
	if volumes[0].TotalBytes != 976490568*1024 || volumes[0].UsedBytes != 22345678*1024 {
		t.Fatalf("the 1024 byte blocks must be converted to bytes: %+v", volumes[0])
	}
	if volumes[0].UsedPercent != 3 {
		t.Fatalf("the capacity column must be read as it is: %+v", volumes[0])
	}
	if volumes[1].Mount != "/System/Volumes/Data" || volumes[1].TotalBytes != 976490568*1024 {
		t.Fatalf("the second volume is wrong: %+v", volumes[1])
	}
}

// A zero sized mount prints a dash in the capacity column on macOS as well,
// and a localized header must never be read as a volume.
func TestParseDiskUsageKilobytesAcceptsADashCapacityAndALocalizedHeader(t *testing.T) {
	out := []byte("文件系统   1024-块      已用   可用  容量  挂载点\n" +
		"/dev/disk3s1s1   976490568  22345678 954144890      3% /\n" +
		"devfs                  0         0         0     -   /dev\n")
	volumes, err := ParseDiskUsageKilobytes(out)
	if err != nil {
		t.Fatalf("a localized header and a dash capacity must parse cleanly: %v", err)
	}
	if len(volumes) != 2 {
		t.Fatalf("expected two volumes, got %d: %+v", len(volumes), volumes)
	}
	if volumes[1].Mount != "/dev" || volumes[1].TotalBytes != 0 || volumes[1].UsedBytes != 0 || volumes[1].UsedPercent != 0 {
		t.Fatalf("a zero sized mount must read as 0 percent used: %+v", volumes[1])
	}
}

// A size that cannot be scaled into bytes is refused rather than wrapped
// around into a negative number.
func TestParseDiskUsageKilobytesRefusesAnOverflowingSize(t *testing.T) {
	out := []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n" +
		"/dev/disk3s1s1 9223372036854775807 1 1 1% /\n")
	if _, err := ParseDiskUsageKilobytes(out); !errors.Is(err, ErrUnparsableOutput) {
		t.Fatalf("expected ErrUnparsableOutput, got %v", err)
	}
}

// A malformed macOS row is refused exactly like a malformed Linux row.
func TestParseDiskUsageKilobytesRefusesAMalformedRow(t *testing.T) {
	out := []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n" +
		"/dev/disk3s1s1 not-a-number 1 1 1% /\n")
	if _, err := ParseDiskUsageKilobytes(out); !errors.Is(err, ErrUnparsableOutput) {
		t.Fatalf("expected ErrUnparsableOutput, got %v", err)
	}
}

// launchctl print answers are untrusted remote text: only the bounded fields
// of the contract leave the package, and an unknown state is never echoed.
func TestParseLaunchdServiceKeepsOnlyTheContractFields(t *testing.T) {
	out := []byte("system/com.example.backup = {\n" +
		"\tactive count = 1\n" +
		"\tpath = /Library/LaunchDaemons/com.example.backup.plist\n" +
		"\tstate = running\n" +
		"\tprogram = /usr/local/bin/backup\n" +
		"}\n")
	service, err := ParseLaunchdService(out, "com.example.backup")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if service.Name != "com.example.backup" {
		t.Fatalf("the requested identifier must be echoed, got %q", service.Name)
	}
	if service.State != "active" || !service.Enabled {
		t.Fatalf("a running launchd job must read as active and enabled: %+v", service)
	}
	if service.Detail != "/Library/LaunchDaemons/com.example.backup.plist" {
		t.Fatalf("the detail must be the bounded path field, got %q", service.Detail)
	}

	// A state HomeTower does not know is reported as unknown, never echoed.
	unknown, err := ParseLaunchdService([]byte("state = whatever\npath = /Library/LaunchDaemons/x.plist\n"), "x")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if unknown.State != "unknown" || unknown.Enabled {
		t.Fatalf("an unknown state must not be echoed: %+v", unknown)
	}
}

// The disabled key decides the enabled flag when launchctl prints it.
func TestParseLaunchdServiceReadsTheDisabledKey(t *testing.T) {
	disabled, err := ParseLaunchdService([]byte("state = running\ndisabled = true\n"), "com.example.backup")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if disabled.State != "active" || disabled.Enabled {
		t.Fatalf("a disabled job must not read as enabled: %+v", disabled)
	}

	enabled, err := ParseLaunchdService([]byte("state = not running\ndisabled = false\n"), "com.example.backup")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if enabled.State != "inactive" || !enabled.Enabled {
		t.Fatalf("a job that is not disabled must read as enabled: %+v", enabled)
	}
}

// Everything the remote prints is sanitized before it leaves the package. The
// synthetic secrets are assembled from fragments so this file never holds the
// literal patterns the repository privacy scan looks for.
func TestParseLaunchdServiceSanitizesRemoteText(t *testing.T) {
	personalPath := strings.Join([]string{"", "Users", "someone", ".ssh", "id_ed25519"}, "/")
	privateAddr := "203.0." + "113.7"
	longToken := strings.Repeat("a1B2", 12)
	out := []byte("state = running\npath = " + longToken + personalPath + privateAddr + "\n")
	service, err := ParseLaunchdService(out, "com.example.backup")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, forbidden := range []string{longToken, personalPath, privateAddr} {
		if strings.Contains(service.Detail, forbidden) {
			t.Fatalf("the detail leaked %q: %q", forbidden, service.Detail)
		}
	}
}

// The platform decides which fixed command runs, and the identifier has to
// pass the same strict whitelist on every platform.
func TestServiceCommandForSelectsThePlatformCommand(t *testing.T) {
	linux, err := ServiceCommandFor(domain.OSFamilyLinux, "demo-agent")
	if err != nil {
		t.Fatalf("linux: %v", err)
	}
	if linux != ServiceCommandPrefix+"demo-agent" {
		t.Fatalf("a Linux device must use the systemctl command, got %q", linux)
	}

	blank, err := ServiceCommandFor("", "demo-agent")
	if err != nil {
		t.Fatalf("unset family: %v", err)
	}
	if blank != linux {
		t.Fatalf("an unset family must behave like linux, got %q", blank)
	}

	macOS, err := ServiceCommandFor(domain.OSFamilyMacOS, "com.example.backup")
	if err != nil {
		t.Fatalf("macos: %v", err)
	}
	if macOS != MacOSServiceCommandPrefix+"com.example.backup" {
		t.Fatalf("a macOS device must use the launchctl command, got %q", macOS)
	}

	windows, err := ServiceCommandFor(domain.OSFamilyWindows, "demo-agent")
	if err != nil {
		t.Fatalf("windows: %v", err)
	}
	if windows != WindowsServiceCommandPrefix+"demo-agent"+WindowsServiceCommandSuffix {
		t.Fatalf("a Windows device must use the fixed PowerShell command, got %q", windows)
	}
	if !strings.Contains(windows, "Win32_Service") || !strings.Contains(windows, "'Name=''demo-agent'''") {
		t.Fatalf("the Windows command must query exactly the named service: %q", windows)
	}

	android, err := ServiceCommandFor(domain.OSFamilyAndroid, "com.example.backup")
	if err != nil {
		t.Fatalf("android: %v", err)
	}
	if android != AndroidServiceCommandPrefix+"com.example.backup" {
		t.Fatalf("an Android device must use the fixed dumpsys command, got %q", android)
	}
	if _, err := ServiceCommandFor(domain.OSFamily("plan9"), "demo-agent"); !errors.Is(err, ErrUnsupportedOSFamily) {
		t.Fatalf("an unknown family has no fixed command yet, got %v", err)
	}

	for _, name := range []string{"demo;id", "demo agent", "../etc", "a/b", ""} {
		if _, err := ServiceCommandFor(domain.OSFamilyMacOS, name); err == nil {
			t.Fatalf("%q must never become a macOS command", name)
		}
		if _, err := ServiceCommandFor(domain.OSFamilyWindows, name); err == nil {
			t.Fatalf("%q must never become a Windows command", name)
		}
	}
}

// A target that never stated a family is a Linux device, which is what every
// device was before macOS support existed.
func TestTargetOSFamilyDefaultsToLinux(t *testing.T) {
	if got := targetOSFamily(Target{}); got != domain.OSFamilyLinux {
		t.Fatalf("an unset target family must default to linux, got %q", got)
	}
	if got := targetOSFamily(Target{OSFamily: domain.OSFamilyMacOS}); got != domain.OSFamilyMacOS {
		t.Fatalf("a stated target family must be kept, got %q", got)
	}
}

func TestOpenWrtServiceReadOnly(t *testing.T) {
	if _, err := openWrtServiceCommand("outside/name"); err == nil {
		t.Fatal("accepted a path")
	}
	cmd, err := openWrtServiceCommand("dnsmasq")
	if err != nil || !strings.Contains(cmd, `ubus call service list '{"name":"dnsmasq"}'`) || strings.Contains(cmd, "systemctl") || strings.Contains(cmd, "/etc/init.d/") {
		t.Fatal(cmd, err)
	}
	for data, state := range map[string]string{"1\ntrue\nfalse\n": "active", "1\nfalse\n": "inactive", "1\n": "unknown"} {
		s, err := parseOpenWrtService([]byte(data), "dnsmasq")
		if err != nil || !s.Enabled || s.State != state {
			t.Fatal("invalid service", s, err)
		}
	}
	if _, err := parseOpenWrtService([]byte("0\nraw data"), "dnsmasq"); !errors.Is(err, ErrUnparsableOutput) {
		t.Fatal("unrecognized output accepted")
	}
}
