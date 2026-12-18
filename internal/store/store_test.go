package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

func sampleDevice() domain.OnboardDevice {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	return domain.OnboardDevice{
		ID:                   "dev-1",
		Code:                 "node-1",
		Alias:                "workshop",
		Address:              "127.0.0.1",
		Port:                 2222,
		Username:             "hometower",
		Platform:             "Linux",
		Adoption:             domain.AdoptionPairable,
		Reachability:         domain.ReachabilityUnknown,
		HostKeyAlgorithm:     "ssh-ed25519",
		HostKeyFingerprint:   "SHA256:example",
		HostKeyConfirmedAt:   now,
		KeyRef:               "hometower:device:dev-1",
		PublicKey:            "ssh-ed25519 AAAAExamplePublicKey",
		KeyComment:           "hometower-device-dev-1",
		RemoteCleanupPending: false,
		CleanupNote:          "",
		Source:               "manual",
		CreatedAt:            now,
		UpdatedAt:            now,
	}
}

func openTemp(t *testing.T) *Store {
	t.Helper()
	ledger, err := OpenInDir(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	return ledger
}

func TestOpenCreatesTheLedgerAndMigrates(t *testing.T) {
	ledger := openTemp(t)
	version, err := ledger.SchemaVersion()
	if err != nil {
		t.Fatalf("schema version: %v", err)
	}
	if version != SchemaVersion {
		t.Fatalf("expected schema version %d, got %d", SchemaVersion, version)
	}
	info, err := os.Stat(ledger.Path())
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("the ledger must not be world readable, got %v", info.Mode().Perm())
	}
}

func TestDeviceRoundTripAndPersistence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	ledger, err := OpenInDir(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	device := sampleDevice()
	device.CleanupNote = "manual removal required"
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened, err := OpenInDir(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()

	stored, err := reopened.Device("dev-1")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if stored.HostKeyFingerprint != device.HostKeyFingerprint || stored.HostKeyAlgorithm != device.HostKeyAlgorithm {
		t.Fatalf("the confirmed host key binding must survive a restart: %+v", stored)
	}
	if stored.CleanupNote != device.CleanupNote || stored.KeyRef != device.KeyRef {
		t.Fatalf("unexpected record: %+v", stored)
	}
	if !stored.HostKeyConfirmedAt.Equal(device.HostKeyConfirmedAt) {
		t.Fatalf("the confirmation time must survive: %v", stored.HostKeyConfirmedAt)
	}
	if _, err := reopened.Device("missing"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestLedgerNeverHoldsPrivateKeyMaterial(t *testing.T) {
	ledger := openTemp(t)
	device := sampleDevice()
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := ledger.AppendAudit(domain.AuditEvent{
		ID: "aud-1", Time: time.Now().UTC(), ClientCode: "operator",
		Action: "device_verify", Decision: domain.AuditDecisionAutoAllowed,
		ResultCode: domain.ResultOK, PolicyVersion: "m1-local-1",
	}); err != nil {
		t.Fatalf("audit: %v", err)
	}

	raw, err := ledger.LedgerBytes()
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	// The markers are assembled from fragments so this test file never
	// contains the literal text the privacy scan looks for.
	markers := []string{
		"BEGIN " + "OPENSSH " + "PRIVATE " + "KEY",
		"BEGIN " + "RSA " + "PRIVATE " + "KEY",
		"BEGIN " + "PRIVATE " + "KEY",
	}
	for _, marker := range markers {
		if strings.Contains(string(raw), marker) {
			t.Fatalf("the ledger must never hold private key material (%s)", marker)
		}
	}
	if !strings.Contains(string(raw), device.PublicKey) {
		t.Fatal("the public key is expected in the ledger")
	}
}

func TestLeadsAuditAndApprovalsRoundTrip(t *testing.T) {
	ledger := openTemp(t)
	lead := domain.DiscoveryLead{
		ID: "lead-1", Hostname: "node.local", Address: "127.0.0.1", Port: 22,
		ServiceType: "_ssh._tcp", Source: "mdns", State: domain.LeadPending,
		DiscoveredAt: time.Now().UTC(),
	}
	if err := ledger.SaveLead(lead); err != nil {
		t.Fatalf("save lead: %v", err)
	}
	stored, err := ledger.Lead("lead-1")
	if err != nil || stored.State != domain.LeadPending || stored.Port != 22 {
		t.Fatalf("unexpected lead: %+v %v", stored, err)
	}

	now := time.Now().UTC()
	if err := ledger.AppendAudit(domain.AuditEvent{
		ID: "aud-1", Time: now, ClientCode: "operator", DeviceCode: "node-1",
		Action: "device_revoke", Decision: domain.AuditDecisionBlocked,
		ResultCode: domain.ResultOK, PolicyVersion: "m1-local-1",
		Note: "revoked; remote cleanup pending",
	}); err != nil {
		t.Fatalf("audit: %v", err)
	}
	events, err := ledger.AuditEvents(10)
	if err != nil || len(events) != 1 || events[0].Action != "device_revoke" {
		t.Fatalf("unexpected events: %+v %v", events, err)
	}

	approval := domain.Approval{
		RequestID: "req-1", Client: domain.ClientA, DeviceID: "dev-1",
		Action: domain.ActionServiceHealth, NormalizedArgs: "{}",
		PolicyVersion: "m1-local-1", CreatedAt: now, ExpiresAt: now.Add(time.Minute),
		SingleUse: true, Decision: domain.DecisionPending,
	}
	if err := ledger.SaveApproval(approval); err != nil {
		t.Fatalf("save approval: %v", err)
	}
	if err := approval.Cancel(now); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if err := ledger.SaveApproval(approval); err != nil {
		t.Fatalf("update approval: %v", err)
	}
	approvals, err := ledger.Approvals()
	if err != nil || len(approvals) != 1 || !approvals[0].Canceled() {
		t.Fatalf("unexpected approvals: %+v %v", approvals, err)
	}
}

func TestUpgradeBacksUpTheLedgerAndRestoreBringsItBack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	path := filepath.Join(dir, FileName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// Build a ledger that is still at schema version 1.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	for _, statement := range migrations[0].Statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("v1 statement: %v", err)
		}
	}
	if _, err := db.Exec("PRAGMA user_version = 1"); err != nil {
		t.Fatalf("set version: %v", err)
	}
	if _, err := db.Exec("INSERT INTO devices (id, code, alias, address, port, username, adoption, reachability, created_at, updated_at) VALUES ('dev-old','node-old','old','127.0.0.1',22,'hometower','pending_verify','unknown','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	ledger, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()

	version, err := ledger.SchemaVersion()
	if err != nil || version != SchemaVersion {
		t.Fatalf("the ledger must be migrated, got %d %v", version, err)
	}
	backups, err := ledger.Backups()
	if err != nil || len(backups) != 1 {
		t.Fatalf("an upgrade must leave exactly one backup, got %v %v", backups, err)
	}
	if _, err := ledger.Device("dev-old"); err != nil {
		t.Fatalf("the old record must survive the migration: %v", err)
	}

	if err := ledger.RestoreFrom(backups[0]); err != nil {
		t.Fatalf("restore: %v", err)
	}
	restored, err := ledger.SchemaVersion()
	if err != nil || restored != 1 {
		t.Fatalf("a restore must bring back the old schema version, got %d %v", restored, err)
	}
	var alias string
	if err := ledger.db.QueryRow("SELECT alias FROM devices WHERE id = 'dev-old'").Scan(&alias); err != nil {
		t.Fatalf("the restored ledger must hold the old row: %v", err)
	}
	if alias != "old" {
		t.Fatalf("unexpected restored row %q", alias)
	}
}

func TestResolveDataDirPrecedence(t *testing.T) {
	explicit, err := ResolveDataDir(filepath.Join(t.TempDir(), "chosen"))
	if err != nil || !strings.HasSuffix(explicit, "chosen") {
		t.Fatalf("the flag must win, got %q %v", explicit, err)
	}

	switch runtime.GOOS {
	case "windows":
		local := filepath.Join(t.TempDir(), "local")
		t.Setenv("LOCALAPPDATA", local)
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "xdg"))
		fromLocal, err := ResolveDataDir("")
		if err != nil || !strings.HasSuffix(fromLocal, filepath.Join("local", "hometower")) {
			t.Fatalf("LOCALAPPDATA must be the Windows default, got %q %v", fromLocal, err)
		}
	case "darwin":
		t.Setenv("XDG_DATA_HOME", "")
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatalf("home directory: %v", err)
		}
		fromHome, err := ResolveDataDir("")
		wantHome := filepath.Join(home, "Library", "Application Support", "hometower")
		if err != nil || fromHome != wantHome {
			t.Fatalf("the macOS default user data directory must be used, got %q %v", fromHome, err)
		}

		xdg := filepath.Join(t.TempDir(), "xdg")
		t.Setenv("XDG_DATA_HOME", xdg)
		fromEnv, err := ResolveDataDir("")
		if err != nil || !strings.HasSuffix(fromEnv, filepath.Join("xdg", "hometower")) {
			t.Fatalf("XDG_DATA_HOME must override the macOS default, got %q %v", fromEnv, err)
		}
	default:
		t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "xdg"))
		fromEnv, err := ResolveDataDir("")
		if err != nil || !strings.HasSuffix(fromEnv, filepath.Join("xdg", "hometower")) {
			t.Fatalf("XDG_DATA_HOME must be used, got %q %v", fromEnv, err)
		}

		t.Setenv("XDG_DATA_HOME", "")
		fromHome, err := ResolveDataDir("")
		if err != nil || !strings.HasSuffix(fromHome, filepath.Join(".local", "share", "hometower")) {
			t.Fatalf("the default user data directory must be used, got %q %v", fromHome, err)
		}
	}
}

func TestEnrichedLeadFieldsRoundTrip(t *testing.T) {
	ledger := openTemp(t)
	lead := domain.DiscoveryLead{
		ID: "lead-rich", DeviceName: "Workshop PC", Hostname: "workshop.local",
		Address: "192.0.2.10", Port: 2222, ServiceType: "_ssh._tcp.local.", Source: "mdns",
		Vendor: "Microsoft", MACPrefix: "00:0D:3A", DeviceKind: "computer",
		OSHint: domain.OSFamilyWindows, ProtocolHint: domain.ProtocolSSH,
		Services: []string{"SSH", "Workstation"}, Sources: []string{"mdns", "arp", "netbios"},
		State: domain.LeadPending, DiscoveredAt: time.Now().UTC(),
	}
	if err := ledger.SaveLead(lead); err != nil {
		t.Fatalf("save lead: %v", err)
	}
	stored, err := ledger.Lead("lead-rich")
	if err != nil {
		t.Fatalf("read lead: %v", err)
	}
	if stored.DeviceName != lead.DeviceName || stored.Vendor != lead.Vendor ||
		stored.MACPrefix != lead.MACPrefix || stored.DeviceKind != lead.DeviceKind ||
		stored.OSHint != domain.OSFamilyWindows || stored.ProtocolHint != domain.ProtocolSSH {
		t.Fatalf("enriched fields did not round trip: %+v", stored)
	}
	if len(stored.Services) != 2 || stored.Services[1] != "Workstation" {
		t.Fatalf("services did not round trip: %+v", stored.Services)
	}
	if len(stored.Sources) != 3 || stored.Sources[2] != "netbios" {
		t.Fatalf("sources did not round trip: %+v", stored.Sources)
	}
}

func TestLeadsDeriveRandomizedSortByPriority(t *testing.T) {
	ledger := openTemp(t)
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	leads := []domain.DiscoveryLead{
		{ID: "random", MACPrefix: "E6:60:F4", State: domain.LeadPending, DiscoveredAt: now},
		{ID: "unknown", MACPrefix: "00:DE:AD", State: domain.LeadPending, DiscoveredAt: now},
		{ID: "vendor", Vendor: "Raspberry Pi", MACPrefix: "B8:27:EB", State: domain.LeadPending, DiscoveredAt: now},
		{ID: "named", DeviceName: "Alpha", Hostname: "alpha.local", State: domain.LeadPending, DiscoveredAt: now},
		{ID: "ssh", DeviceName: "Zeta SSH", ProtocolHint: domain.ProtocolSSH, Services: []string{"SSH"}, State: domain.LeadPending, DiscoveredAt: now},
	}
	for _, lead := range leads {
		if err := ledger.SaveLead(lead); err != nil {
			t.Fatalf("save lead %s: %v", lead.ID, err)
		}
	}
	stored, err := ledger.Leads()
	if err != nil {
		t.Fatalf("list leads: %v", err)
	}
	if len(stored) != len(leads) {
		t.Fatalf("expected %d leads, got %d", len(leads), len(stored))
	}
	order := make([]string, len(stored))
	for i, lead := range stored {
		order[i] = lead.ID
	}
	want := []string{"ssh", "named", "vendor", "unknown", "random"}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("smart sort order = %v, want %v", order, want)
		}
	}
	for _, lead := range stored {
		switch lead.ID {
		case "random":
			if !lead.RandomizedMAC {
				t.Fatalf("randomizedMac must be derived from the MAC prefix: %+v", lead)
			}
		case "unknown":
			if lead.RandomizedMAC {
				t.Fatalf("non-random MAC must not be flagged: %+v", lead)
			}
		}
	}
}
