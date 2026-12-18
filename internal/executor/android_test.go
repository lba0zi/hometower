package executor

import (
	"errors"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestParseDiskUsageKilobytesReadsToyboxOutput(t *testing.T) {
	out := []byte("Filesystem     1K-blocks    Used Available Use% Mounted on\n" +
		"/dev/block/dm-6  104857600 52428800  52428800  50% /data\n" +
		"/storage            1048576   104858    943718  10% /storage/emulated\n" +
		"tmpfs                     0        0         0   -  /dev\n")
	volumes, err := ParseDiskUsageKilobytes(out)
	if err != nil {
		t.Fatalf("parse Toybox df -k: %v", err)
	}
	if len(volumes) != 3 {
		t.Fatalf("expected three volumes, got %d: %+v", len(volumes), volumes)
	}
	if volumes[0].Mount != "/data" || volumes[0].TotalBytes != 104857600*1024 || volumes[0].UsedBytes != 52428800*1024 {
		t.Fatalf("the /data volume must be converted to bytes: %+v", volumes[0])
	}
	if volumes[0].UsedPercent != 50 {
		t.Fatalf("unexpected used percent: %+v", volumes[0])
	}
	if volumes[1].Mount != "/storage/emulated" || volumes[2].Mount != "/dev" {
		t.Fatalf("unexpected mounts: %+v", volumes)
	}
	if volumes[2].TotalBytes != 0 || volumes[2].UsedPercent != 0 {
		t.Fatalf("a dash capacity must read as zero: %+v", volumes[2])
	}
}

func TestParseDiskUsageKilobytesReadsLocalizedToyboxHeader(t *testing.T) {
	out := []byte("文件系统 1K-块 已用 可用 使用% 挂载点\n" +
		"/dev/block/dm-6 104857600 52428800 52428800 50% /data\n")
	volumes, err := ParseDiskUsageKilobytes(out)
	if err != nil {
		t.Fatalf("a localized header must parse cleanly: %v", err)
	}
	if len(volumes) != 1 || volumes[0].Mount != "/data" {
		t.Fatalf("unexpected volumes: %+v", volumes)
	}
}

func TestAndroidServiceParsesEveryState(t *testing.T) {
	active := []byte("ACTIVITY MANAGER SERVICES (dumpsys activity services)\n" +
		"  * ServiceRecord{8f6e1a3 u0 com.example.backup/.BackupService}\n" +
		"    packageName=com.example.backup\n" +
		"    app=ProcessRecord{2b1c4d5 4321:com.example.backup/u0a123}\n")
	service, err := ParseAndroidService(active, "com.example.backup")
	if err != nil {
		t.Fatalf("parse active: %v", err)
	}
	if service.Name != "com.example.backup" || service.State != "active" || !service.Enabled {
		t.Fatalf("a running ServiceRecord must be active: %+v", service)
	}

	foreground := []byte("  * ServiceRecord{1 u0 com.example.backup/.BackupService}\n    isForeground=true\n")
	if got, _ := ParseAndroidService(foreground, "com.example.backup"); got.State != "active" || !got.Enabled {
		t.Fatalf("isForeground=true must be active: %+v", got)
	}
	createdFromFg := []byte("  * ServiceRecord{1 u0 com.example.backup/.BackupService}\n    createdFromFg=true\n")
	if got, _ := ParseAndroidService(createdFromFg, "com.example.backup"); got.State != "active" || !got.Enabled {
		t.Fatalf("createdFromFg must be active: %+v", got)
	}

	inactive := []byte("  * ServiceRecord{1 u0 com.example.backup/.BackupService}\n    packageName=com.example.backup\n")
	if got, _ := ParseAndroidService(inactive, "com.example.backup"); got.State != "inactive" || got.Enabled {
		t.Fatalf("a record without a process must be inactive: %+v", got)
	}
	empty := []byte("ACTIVITY MANAGER SERVICES (dumpsys activity services)\n  (nothing)\n")
	if got, _ := ParseAndroidService(empty, "com.example.backup"); got.State != "inactive" || got.Enabled {
		t.Fatalf("(nothing) must be inactive: %+v", got)
	}

	other := []byte("  * ServiceRecord{1 u0 com.other/.OtherService}\n    app=ProcessRecord{2 1:com.other/u0a1}\n")
	if got, _ := ParseAndroidService(other, "com.example.backup"); got.State != "unknown" || got.Enabled {
		t.Fatalf("an unmatched record must be unknown: %+v", got)
	}
	errorOutput := []byte("Error: service com.example.backup not found\n")
	if got, _ := ParseAndroidService(errorOutput, "com.example.backup"); got.State != "unknown" || got.Enabled {
		t.Fatalf("error output must be unknown: %+v", got)
	}
	if got, _ := ParseAndroidService(nil, "com.example.backup"); got.State != "unknown" {
		t.Fatalf("empty output must be unknown: %+v", got)
	}
}

func TestParseAndroidServiceSanitizesAndBoundsDetail(t *testing.T) {
	longToken := strings.Repeat("a1B2", 12)
	personalPath := strings.Join([]string{"", "home", "someone", ".ssh", "id_ed25519"}, "/")
	privateAddr := "203.0." + "113.7"
	out := []byte("  * ServiceRecord{1 u0 " + longToken + personalPath + privateAddr + "}\n    isForeground=true\n")
	service, err := ParseAndroidService(out, "com.example.backup")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, forbidden := range []string{longToken, personalPath, privateAddr} {
		if strings.Contains(service.Detail, forbidden) {
			t.Fatalf("the detail leaked %q: %q", forbidden, service.Detail)
		}
	}
	if len(service.Detail) > MaxDetailLen {
		t.Fatalf("the detail must stay bounded, got %d", len(service.Detail))
	}
	if service.Name != "com.example.backup" {
		t.Fatalf("the requested name must be kept, got %q", service.Name)
	}
}

func TestAndroidCommandsAreFixedAndValidated(t *testing.T) {
	if AndroidDiskUsageCommand != "df -k" {
		t.Fatalf("the Android disk command must be df -k, got %q", AndroidDiskUsageCommand)
	}
	if AndroidServiceCommandPrefix != "dumpsys activity services " {
		t.Fatalf("the Android service prefix is wrong: %q", AndroidServiceCommandPrefix)
	}
	if AndroidProbeCommand != "getprop ro.build.version.release && getprop ro.product.model" {
		t.Fatalf("the Android probe must be the fixed read-only command: %q", AndroidProbeCommand)
	}
	command, err := ServiceCommandFor(domain.OSFamilyAndroid, "com.example.backup")
	if err != nil {
		t.Fatalf("render Android service command: %v", err)
	}
	if command != AndroidServiceCommandPrefix+"com.example.backup" {
		t.Fatalf("unexpected Android service command: %q", command)
	}
	for _, name := range []string{"com.example.backup;id", "com.example backup", "../etc", "com.example/Service", ""} {
		if _, err := ServiceCommandFor(domain.OSFamilyAndroid, name); err == nil {
			t.Fatalf("%q must never become an Android command", name)
		}
	}
	if _, err := ServiceCommandFor(domain.OSFamily("plan9"), "com.example.backup"); !errors.Is(err, ErrUnsupportedOSFamily) {
		t.Fatalf("an unknown family must be refused, got %v", err)
	}
}

func TestAndroidTargetSelectsProtocolAndFamily(t *testing.T) {
	if got := targetOSFamily(Target{OSFamily: domain.OSFamilyAndroid}); got != domain.OSFamilyAndroid {
		t.Fatalf("an Android target family must be kept, got %q", got)
	}
	target := Target{Protocol: domain.ProtocolADBTLS}
	if got := targetProtocol(target); got != domain.ProtocolADBTLS {
		t.Fatalf("an ADB TLS target must keep its protocol, got %q", got)
	}
	if got := targetProtocol(Target{}); got != domain.ProtocolSSH {
		t.Fatalf("an unset protocol must default to ssh, got %q", got)
	}
}
