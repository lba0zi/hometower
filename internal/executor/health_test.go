package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

const sampleHealth = `time0 100.50
cpu0 100 5 10 900 0 1 1 0
net0 2 1000 1000 1
time1 101.75
cpu1 120 5 15 970 5 1 1 0
cores 4
net1 2 2250 1250 1
net1 3 1 2 2
MemTotal: 2048
MemAvailable: 1024
SwapTotal: 0
SwapFree: 0
load 0.12 0.15 0.10
cpuTemp 45250
thermal 50000
route4 5 1
udp 2 1
udp6 1 0
tcp 0 0
done
root 500 200 300
untrusted SYNTHETIC_PRIVATE_TEXT
`

func TestHealthSample(t *testing.T) {
	h, err := parseHealth([]byte(sampleHealth), true)
	if err != nil || h.CPUBusyPercent != 25 || h.SampleSeconds != 1.25 || h.CPUCount != 4 || *h.CPUTempC != 45.25 || *h.MaxZoneTempC != 50 || h.LoadAverage[1] != 0.15 ||
		*h.IPv4DefaultRoutes != 1 || *h.MemoryAvailableKiB != 1024 || *h.SwapFreeKiB != 0 || *h.DNSUDP != 3 || *h.DNSTCP != 0 || *h.DHCPUDP != 1 || h.Root.AvailableKiB != 300 {
		t.Fatalf("health: %+v %v", h, err)
	}
	if len(h.Interfaces) != 2 || *h.Interfaces[0].RXBytesPerSecond != 1000 || *h.Interfaces[0].TXBytesPerSecond != 200 || !*h.Interfaces[0].Up || h.Interfaces[1].Up != nil || h.Interfaces[1].TXBytesPerSecond != nil {
		t.Fatalf("interfaces: %+v", h.Interfaces)
	}
	encoded, _ := json.Marshal(h)
	if strings.Contains(string(encoded), "SYNTHETIC") {
		t.Fatal("unknown data exposed")
	}
	partial := strings.NewReplacer("net1 2 2250", "net1 2 5", "cpuTemp 45250", "cpuTemp NaN", "MemAvailable: 1024", "MemAvailable: 9999", "route4 5 1", "route4 0 1").Replace(sampleHealth)
	h, err = parseHealth([]byte(partial), false)
	if err != nil || h.Root != nil || h.Interfaces[0].RXBytesPerSecond != nil || h.CPUTempC != nil || h.MemoryAvailableKiB != nil || h.IPv4Routes != nil {
		t.Fatalf("optional readings were invented: %+v", h)
	}
}

func TestHealthOptionalBattery(t *testing.T) {
	for _, s := range []string{"battery 2 1", "battery 1 101", "battery 0 -1", "battery 1 unknown"} {
		h, err := parseHealth([]byte(sampleHealth+s+"\n"), false)
		if err != nil || h.BatteryPercent != nil {
			t.Fatal("invalid capacity reported", s)
		}
	}
	h, err := parseHealth([]byte(sampleHealth+"battery 0 70\nbattery 1 8\nbattery 1 21\nbattery 0 4\n"), false)
	if err != nil || h.OnBattery == nil || !*h.OnBattery || *h.BatteryPercent != 8 {
		t.Fatal("battery", err)
	}
}

func TestHealthInvalidSamples(t *testing.T) {
	for _, pair := range [][2]string{{"time1 101.75", "time1 100.50"}, {"cpu1 120", "cpu1 80"}, {"0.12", "NaN"}, {"0.12", "Inf"}, {"cpu0 100", "cpu0 9999999999999999999999"}, {"cores 4", "cores 4\ncores 5"}, {"done", ""}, {"MemTotal: 2048", "MemTotal: 0"}} {
		if _, err := parseHealth([]byte(strings.Replace(sampleHealth, pair[0], pair[1], 1)), true); !errors.Is(err, errHealth) {
			t.Errorf("accepted %v", pair)
		}
	}
	if _, err := parseHealth([]byte(strings.Repeat(" ", DefaultMaxOutput)+sampleHealth), false); err == nil {
		t.Fatal("oversize accepted")
	}
	for _, target := range []Target{{OSFamily: domain.OSFamilyWindows}, {Protocol: domain.ProtocolADBTLS}} {
		if _, err := New(Options{}).SystemHealth(context.Background(), target, Hooks{}, false); !errors.Is(err, ErrUnsupportedOSFamily) {
			t.Fatal(err)
		}
	}
	if strings.Contains(SystemHealthCommand(false), "df ") || !strings.Contains(SystemHealthCommand(true), "df -kP /") {
		t.Fatal("root inspection did not follow the gate")
	}
}

func TestHealthLinuxProbe(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux procfs required")
	}
	// Run the actual fixed probe locally. Never print host data on failure.
	out, err := exec.Command("sh", "-c", SystemHealthCommand(false)).Output()
	if err != nil {
		t.Fatal(err)
	}
	h, err := parseHealth(out, false)
	if err != nil || h.CPUCount < 1 || h.SampleSeconds < 0.5 || h.MemoryTotalKiB <= 0 || h.Root != nil {
		t.Fatalf("fixed Linux probe did not produce a complete sample: %v", err)
	}
}

func TestDiskRatesForOwner(t *testing.T) {
	h, err := parseHealth([]byte("io0 8:0 100 200\nio1 8:0 110 230\nio1 8:16 0 0\n"+sampleHealth), false)
	if err != nil || h.DiskReadKiB == nil || *h.DiskReadKiB != 4 || *h.DiskWriteKiB != 12 {
		t.Fatal(err, h)
	}
	out, _ := json.Marshal(h)
	if strings.Contains(strings.ToLower(string(out)), "disk") {
		t.Fatal("owner data leaked")
	}
	h, err = parseHealth([]byte("io0 8:0 100 200\nio1 8:0 50 230\n"+sampleHealth), false)
	if err != nil || h.DiskReadKiB != nil {
		t.Fatal("device reset must not show as zero")
	}
}
