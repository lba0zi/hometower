package domain

import "testing"

func TestClientIdentities(t *testing.T) {
	if len(KnownClients()) != 2 {
		t.Fatalf("expected two preset demo clients, got %d", len(KnownClients()))
	}
	if !ClientA.Known() || !ClientB.Known() {
		t.Fatal("preset clients must be known")
	}
	if ClientID("client-c").Known() {
		t.Fatal("unknown client must not be known")
	}
	if ClientID("").Code() != "unknown-client" {
		t.Fatal("empty client must be labelled unknown-client")
	}
	if ClientA.Code() != "client-a" {
		t.Fatalf("unexpected code %q", ClientA.Code())
	}
}

func TestGrantAllows(t *testing.T) {
	g := Grant{Client: ClientA, DeviceID: "dev-1", Actions: []Action{ActionDiskUsage, ActionDeviceProfile}}
	if !g.Allows(ActionDiskUsage) {
		t.Fatal("expected disk_usage to be allowed")
	}
	if g.Allows(ActionServiceHealth) {
		t.Fatal("service_health must not be allowed without a grant entry")
	}
	revoked := g.Clone()
	revoked.Revoked = true
	if revoked.Allows(ActionDiskUsage) {
		t.Fatal("revoked grant must allow nothing")
	}
}

func TestGrantCloneIsDeep(t *testing.T) {
	g := Grant{Actions: []Action{ActionDiskUsage}}
	c := g.Clone()
	c.Actions[0] = ActionServiceHealth
	if g.Actions[0] != ActionDiskUsage {
		t.Fatal("Clone must not share the action slice")
	}
}
