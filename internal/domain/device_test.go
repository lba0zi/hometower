package domain

import "testing"

func TestAdoptionStateValid(t *testing.T) {
	for _, s := range []AdoptionState{AdoptionPendingVerify, AdoptionPairable, AdoptionManaged, AdoptionRevoked, AdoptionUnsupported} {
		if !s.Valid() {
			t.Fatalf("expected %q to be valid", s)
		}
	}
	if AdoptionState("adopted").Valid() {
		t.Fatal("unknown state must be invalid")
	}
}

func TestOnlyManagedIsExecutable(t *testing.T) {
	executable := map[AdoptionState]bool{
		AdoptionPendingVerify: false,
		AdoptionPairable:      false,
		AdoptionManaged:       true,
		AdoptionRevoked:       false,
		AdoptionUnsupported:   false,
	}
	for state, want := range executable {
		if got := state.Executable(); got != want {
			t.Fatalf("%s.Executable() = %v, want %v", state, got, want)
		}
	}
}

func TestReachabilityValid(t *testing.T) {
	for _, r := range []Reachability{ReachabilityOnline, ReachabilityOffline, ReachabilityUnknown} {
		if !r.Valid() {
			t.Fatalf("expected %q to be valid", r)
		}
	}
	if Reachability("flapping").Valid() {
		t.Fatal("unknown reachability must be invalid")
	}
}

func TestActionsAreReadOnlyAndKnown(t *testing.T) {
	if len(Actions()) != 4 {
		t.Fatalf("expected exactly 4 fixed tool contracts, got %d", len(Actions()))
	}
	for _, a := range Actions() {
		if !a.Known() || !a.ReadOnly() {
			t.Fatalf("action %q must be known and read-only", a)
		}
	}
	if Action("reboot").Known() {
		t.Fatal("mutating action must not be known")
	}
	if !ActionServiceHealth.RequiresApproval() {
		t.Fatal("service_health must require an approval")
	}
	for _, a := range []Action{ActionDevicesList, ActionDeviceProfile, ActionDiskUsage} {
		if a.RequiresApproval() {
			t.Fatalf("%s must not require an approval", a)
		}
	}
}

func TestDeviceCloneIsDeep(t *testing.T) {
	d := Device{ID: "dev-1", Volumes: []Volume{{Mount: "/"}}, Services: []Service{{Name: "demo"}}}
	c := d.Clone()
	c.Volumes[0].Mount = "/changed"
	c.Services[0].Name = "changed"
	if d.Volumes[0].Mount != "/" || d.Services[0].Name != "demo" {
		t.Fatal("Clone must not share slices with the original")
	}
}

func TestNormalizeDeviceTargetAcceptsAndroidOnlyOverADB(t *testing.T) {
	for _, protocol := range []string{"adb-tls", "adb-tcp"} {
		family, transport, err := NormalizeDeviceTarget("android", protocol)
		if err != nil || family != OSFamilyAndroid || string(transport) != protocol {
			t.Fatalf("android over %s must be accepted, got %s %s (%v)", protocol, family, transport, err)
		}
	}
	for _, pair := range []struct{ family, protocol string }{
		{"android", "ssh"},
		{"linux", "adb-tls"},
		{"windows", "adb-tcp"},
		{"plan9", "ssh"},
	} {
		if _, _, err := NormalizeDeviceTarget(pair.family, pair.protocol); err == nil {
			t.Fatalf("%s over %q must be refused", pair.family, pair.protocol)
		}
	}
}

func TestDeviceLookups(t *testing.T) {
	d := Device{Volumes: []Volume{{Mount: "/"}}, Services: []Service{{Name: "demo-agent"}}}
	if _, ok := d.VolumeByMount("/"); !ok {
		t.Fatal("expected to find root volume")
	}
	if _, ok := d.VolumeByMount("/missing"); ok {
		t.Fatal("unexpected volume")
	}
	if _, ok := d.ServiceByName("demo-agent"); !ok {
		t.Fatal("expected to find demo-agent")
	}
	if _, ok := d.ServiceByName("missing"); ok {
		t.Fatal("unexpected service")
	}
}
