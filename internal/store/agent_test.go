package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

func sampleApproval(requestID, client, deviceID, policyVersion string, decision domain.Decision) domain.Approval {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	return domain.Approval{
		RequestID:      requestID,
		Client:         domain.ClientID(client),
		DeviceID:       deviceID,
		Action:         domain.ActionServiceHealth,
		NormalizedArgs: `{"device_id":"` + deviceID + `","service":"demo-agent"}`,
		PolicyVersion:  policyVersion,
		CreatedAt:      now,
		ExpiresAt:      now.Add(10 * time.Minute),
		SingleUse:      true,
		Decision:       decision,
	}
}

func TestSchemaV4UpgradesAnExistingLedgerWithABackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)

	first, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := first.SaveDevice(sampleDevice()); err != nil {
		t.Fatalf("save device: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Rewind the file to the shipped schema 3 so the upgrade path runs for
	// real. Every later column has to go as well, otherwise the file is not
	// the schema 3 that ever shipped.
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	for _, statement := range []string{
		"DROP TABLE IF EXISTS clients",
		"DROP TABLE IF EXISTS grants",
		"DROP TABLE IF EXISTS device_policies",
		"DROP TRIGGER reset_resources", "DROP TRIGGER delete_resources", "DROP TRIGGER IF EXISTS reset_volumes", "DROP TRIGGER IF EXISTS delete_volumes", "DROP TABLE resource_history",
		"DROP TRIGGER reset_inspection", "DROP TRIGGER delete_inspection", "DROP TABLE inspections",
		"DROP TABLE IF EXISTS policy_state",
		"DROP TABLE IF EXISTS audit_probe",
		"ALTER TABLE devices DROP COLUMN os_family",
		"ALTER TABLE devices DROP COLUMN protocol",
		"ALTER TABLE devices DROP COLUMN group_name",
		"ALTER TABLE devices DROP COLUMN paused",
		"ALTER TABLE devices DROP COLUMN paused_at",
		"ALTER TABLE devices DROP COLUMN last_failure",
		"ALTER TABLE devices DROP COLUMN ssh_profile",
		"ALTER TABLE leads DROP COLUMN device_name",
		"ALTER TABLE leads DROP COLUMN vendor",
		"ALTER TABLE leads DROP COLUMN mac_prefix",
		"ALTER TABLE leads DROP COLUMN device_kind",
		"ALTER TABLE leads DROP COLUMN os_hint",
		"ALTER TABLE leads DROP COLUMN protocol_hint",
		"ALTER TABLE leads DROP COLUMN services",
		"ALTER TABLE leads DROP COLUMN sources",
		"ALTER TABLE leads DROP COLUMN alias",
		"ALTER TABLE leads DROP COLUMN group_name",
		"ALTER TABLE leads DROP COLUMN kind_override",
		"ALTER TABLE leads DROP COLUMN os_override",
		"ALTER TABLE leads DROP COLUMN evidence",
		"ALTER TABLE leads DROP COLUMN last_discovered_at",
		"DROP TABLE registered_files", "DROP TABLE change_requests", "PRAGMA user_version = 3",
	} {
		if _, err := raw.Exec(statement); err != nil {
			t.Fatalf("rewind %q: %v", statement, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	upgraded, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer upgraded.Close()
	version, err := upgraded.SchemaVersion()
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if version != SchemaVersion {
		t.Fatalf("expected schema %d, got %d", SchemaVersion, version)
	}
	backups, err := upgraded.Backups()
	if err != nil {
		t.Fatalf("backups: %v", err)
	}
	if len(backups) == 0 {
		t.Fatal("an upgrade must leave a restorable backup")
	}
	for _, backup := range backups {
		info, err := os.Stat(backup)
		if err != nil {
			t.Fatalf("stat backup: %v", err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("the backup must stay 0600, got %v", info.Mode().Perm())
		}
	}
	// The old data survived the upgrade.
	if _, err := upgraded.Device("dev-1"); err != nil {
		t.Fatalf("the device must survive the upgrade: %v", err)
	}
}

func TestSaveClientRefusesAnythingButATokenHash(t *testing.T) {
	ledger, err := OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()

	if err := ledger.SaveClient(domain.Client{ID: "cli-1", Code: "client-1", TokenHash: "a-plaintext-token"}); err == nil {
		t.Fatal("a value that is not a SHA-256 hex digest must never be stored")
	}
	hash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := ledger.SaveClient(domain.Client{ID: "cli-1", Code: "client-1", TokenHash: hash}); err != nil {
		t.Fatalf("a hash must be accepted: %v", err)
	}
	client, err := ledger.ClientByTokenHash(hash)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if client.ID != "cli-1" {
		t.Fatalf("unexpected client: %+v", client)
	}
}

func TestConsumeApprovalIsSingleUseAndPolicyBound(t *testing.T) {
	ledger, err := OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()

	version, err := ledger.PolicyVersion()
	if err != nil {
		t.Fatalf("policy version: %v", err)
	}
	approval := sampleApproval("req-1", "cli-1", "dev-1", version, domain.DecisionApproved)
	if err := ledger.SaveApproval(approval); err != nil {
		t.Fatalf("save: %v", err)
	}
	now := approval.CreatedAt.Add(time.Minute)

	// A different policy version can never consume it.
	consumed, err := ledger.ConsumeApproval("req-1", "m2-local-999", now)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if consumed {
		t.Fatal("an approval of another policy must never be consumed")
	}

	consumed, err = ledger.ConsumeApproval("req-1", version, now)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if !consumed {
		t.Fatal("the first consumption must succeed")
	}
	consumed, err = ledger.ConsumeApproval("req-1", version, now)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if consumed {
		t.Fatal("a single use approval must never be consumed twice")
	}

	// A pending or a canceled record is never consumable.
	pending := sampleApproval("req-2", "cli-1", "dev-1", version, domain.DecisionPending)
	if err := ledger.SaveApproval(pending); err != nil {
		t.Fatalf("save: %v", err)
	}
	if consumed, err := ledger.ConsumeApproval("req-2", version, now); err != nil || consumed {
		t.Fatalf("a pending approval must not be consumable, got %v %v", consumed, err)
	}
}

func TestCancelOpenApprovalsHonoursTheFilter(t *testing.T) {
	ledger, err := OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()

	for _, approval := range []domain.Approval{
		sampleApproval("req-a", "cli-1", "dev-1", "m2-local-1", domain.DecisionPending),
		sampleApproval("req-b", "cli-2", "dev-1", "m2-local-1", domain.DecisionApproved),
		sampleApproval("req-c", "cli-1", "dev-2", "m2-local-1", domain.DecisionPending),
	} {
		if err := ledger.SaveApproval(approval); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	voided, err := ledger.CancelOpenApprovals("", "cli-1", time.Now().UTC())
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if voided != 2 {
		t.Fatalf("expected two voided records, got %d", voided)
	}
	kept, err := ledger.ApprovalByID("req-b")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if kept.Decision != domain.DecisionApproved {
		t.Fatalf("another client must be untouched: %+v", kept)
	}
}

func TestAuditWritableDetectsAnInjectedFault(t *testing.T) {
	ledger, err := OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()

	if !ledger.AuditWritable() {
		t.Fatal("a healthy ledger must report a writable audit")
	}
	ledger.SetAuditFault(errors.New("read only ledger"))
	if ledger.AuditWritable() {
		t.Fatal("an injected fault must make the audit unwritable")
	}
	if err := ledger.AppendAudit(domain.AuditEvent{ID: "aud-1", Action: "disk_usage"}); err == nil {
		t.Fatal("an append must fail while the fault is injected")
	}
	ledger.SetAuditFault(nil)
	if !ledger.AuditWritable() {
		t.Fatal("clearing the fault must restore the audit")
	}
}

func TestPolicyVersionOnlyMovesForward(t *testing.T) {
	ledger, err := OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()

	first, err := ledger.PolicyVersion()
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	second, err := ledger.BumpPolicyVersion()
	if err != nil {
		t.Fatalf("bump: %v", err)
	}
	if first == second {
		t.Fatalf("a bump must change the version, got %q twice", first)
	}
	third, err := ledger.BumpPolicyVersion()
	if err != nil {
		t.Fatalf("bump: %v", err)
	}
	if third == second {
		t.Fatal("the policy version must keep moving forward")
	}
}
