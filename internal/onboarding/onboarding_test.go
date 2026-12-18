package onboarding

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshkey"
	"github.com/lba0zi/hometower/internal/store"
)

func newTestManager(t *testing.T) (*Manager, *keyring.Memory, *store.Store) {
	t.Helper()
	ledger, err := store.OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	credentials := keyring.NewMemory()
	manager, err := New(Config{Store: ledger, Keyring: credentials})
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	return manager, credentials, ledger
}

// managedDevice registers a device and puts it straight into managed, which is
// the only state an approval request may target.
func managedDevice(t *testing.T, manager *Manager, ledger *store.Store) domain.OnboardDevice {
	t.Helper()
	device, err := manager.AddDevice(AddRequest{Alias: "workshop", Address: "127.0.0.1", Port: 2222, Username: "hometower"})
	if err != nil {
		t.Fatalf("add device: %v", err)
	}
	device.Adoption = domain.AdoptionManaged
	device.HostKeyAlgorithm = "ssh-ed25519"
	device.HostKeyFingerprint = "SHA256:test"
	device.HostKeyConfirmedAt = time.Now().UTC()
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save device: %v", err)
	}
	return device
}

// serviceHealthArgs is the argument set the loopback API builds for a
// service_health request.
func serviceHealthArgs(deviceID string) map[string]any {
	return map[string]any{"device_id": deviceID, "service": "demo-agent"}
}

func TestCreateApprovalValidatesTheClientAndTheAction(t *testing.T) {
	manager, _, ledger := newTestManager(t)
	device := managedDevice(t, manager, ledger)

	if _, err := manager.CreateApproval("client-z", device.ID, domain.ActionServiceHealth, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("an unknown client must be refused, got %v", err)
	}
	if _, err := manager.CreateApproval(domain.ClientA, device.ID, domain.ActionDeviceProfile, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("an action that needs no approval must be refused, got %v", err)
	}
	if _, err := manager.CreateApproval(domain.ClientA, device.ID, domain.Action("rm -rf"), nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("an unknown action must be refused, got %v", err)
	}

	approval, err := manager.CreateApproval(domain.ClientA, device.ID, domain.ActionServiceHealth, serviceHealthArgs(device.ID))
	if err != nil {
		t.Fatalf("create approval: %v", err)
	}
	if approval.Decision != domain.DecisionPending || !approval.SingleUse {
		t.Fatalf("a new approval must be pending and single use: %+v", approval)
	}
}

func TestDecideRecordsAnAuditEventAndRefusesASecondDecision(t *testing.T) {
	manager, _, ledger := newTestManager(t)
	device := managedDevice(t, manager, ledger)

	approved, err := manager.CreateApproval(domain.ClientA, device.ID, domain.ActionServiceHealth, serviceHealthArgs(device.ID))
	if err != nil {
		t.Fatalf("create approval: %v", err)
	}
	if _, err := manager.Approve(approved.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := manager.Approve(approved.RequestID); !errors.Is(err, domain.ErrApprovalNotPending) {
		t.Fatalf("a second decision must be refused, got %v", err)
	}

	denied, err := manager.CreateApproval(domain.ClientB, device.ID, domain.ActionServiceHealth, serviceHealthArgs(device.ID))
	if err != nil {
		t.Fatalf("create second approval: %v", err)
	}
	result, err := manager.Deny(denied.RequestID)
	if err != nil {
		t.Fatalf("deny: %v", err)
	}
	if result.Decision != domain.DecisionDenied {
		t.Fatalf("the denial must be recorded, got %q", result.Decision)
	}

	events, err := manager.AuditEvents(100)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	decisions := 0
	for _, event := range events {
		if event.Action == "approval_decide" {
			decisions++
		}
	}
	if decisions != 3 {
		t.Fatalf("expected three approval_decide events (approve, refused, deny), got %d", decisions)
	}
}

func TestUpdateAddressVoidsEveryUnusedApproval(t *testing.T) {
	manager, _, ledger := newTestManager(t)
	device := managedDevice(t, manager, ledger)

	pending, err := manager.CreateApproval(domain.ClientA, device.ID, domain.ActionServiceHealth, serviceHealthArgs(device.ID))
	if err != nil {
		t.Fatalf("create pending approval: %v", err)
	}
	approved, err := manager.CreateApproval(domain.ClientB, device.ID, domain.ActionServiceHealth, serviceHealthArgs(device.ID))
	if err != nil {
		t.Fatalf("create second approval: %v", err)
	}
	if _, err := manager.Approve(approved.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}

	// A documentation address (TEST-NET-1), so no real network is implied.
	updated, err := manager.UpdateAddress(device.ID, "192.0.2.9", 2222)
	if err != nil {
		t.Fatalf("update address: %v", err)
	}
	if updated.Bound() {
		t.Fatal("a changed endpoint must drop the host key binding")
	}
	if updated.Adoption != domain.AdoptionPendingVerify {
		t.Fatalf("the device must fall back to pending_verify, got %q", updated.Adoption)
	}

	approvals, err := manager.Approvals()
	if err != nil {
		t.Fatalf("approvals: %v", err)
	}
	for _, approval := range approvals {
		if approval.RequestID != pending.RequestID && approval.RequestID != approved.RequestID {
			continue
		}
		if !approval.Canceled() {
			t.Fatalf("approval %s must be voided by the address change, got %q", approval.RequestID, approval.Decision)
		}
	}
}

func TestMarkUnsupportedRequiresAReasonAndRefusesARevokedDevice(t *testing.T) {
	manager, _, ledger := newTestManager(t)
	device := managedDevice(t, manager, ledger)

	if _, err := manager.MarkUnsupported(device.ID, "   "); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("an empty reason must be refused, got %v", err)
	}
	marked, err := manager.MarkUnsupported(device.ID, "no OpenSSH server")
	if err != nil {
		t.Fatalf("mark unsupported: %v", err)
	}
	if marked.Adoption != domain.AdoptionUnsupported || marked.UnsupportedReason != "no OpenSSH server" {
		t.Fatalf("unexpected record %+v", marked)
	}

	revoked := marked
	revoked.Adoption = domain.AdoptionRevoked
	if err := ledger.SaveDevice(revoked); err != nil {
		t.Fatalf("save revoked: %v", err)
	}
	if _, err := manager.MarkUnsupported(device.ID, "changed my mind"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("a revoked device must not be marked unsupported, got %v", err)
	}
}

// A locked keyring must never be mistaken for a deleted credential: the
// confirmation is refused and the device stays remote cleanup pending.
func TestManualCleanupIsRefusedWhenTheCredentialCannotBeDeleted(t *testing.T) {
	manager, credentials, ledger := newTestManager(t)
	device := managedDevice(t, manager, ledger)

	ref := keyring.DeviceRef(device.ID)
	if err := credentials.Put(context.Background(), ref, []byte("private key material")); err != nil {
		t.Fatalf("store credential: %v", err)
	}
	device.KeyRef = ref
	device.Adoption = domain.AdoptionRevoked
	device.RemoteCleanupPending = true
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save revoked device: %v", err)
	}

	credentials.SetLocked(true)
	_, err := manager.ConfirmManualCleanup(context.Background(), device.ID, "removed by hand")
	if !errors.Is(err, ErrCredentialDeleteFailed) {
		t.Fatalf("a locked keyring must refuse the confirmation, got %v", err)
	}
	if !errors.Is(err, keyring.ErrKeyringLocked) {
		t.Fatalf("the keyring error must stay visible, got %v", err)
	}

	after, err := manager.Device(device.ID)
	if err != nil {
		t.Fatalf("read device: %v", err)
	}
	if !after.RemoteCleanupPending {
		t.Fatal("the cleanup must stay pending when the credential could not be deleted")
	}
	if after.CleanupVerification != domain.CleanupVerificationNone {
		t.Fatalf("no verification source may be recorded yet, got %q", after.CleanupVerification)
	}
	if len(credentials.Refs()) != 1 {
		t.Fatal("the credential must still be in the keyring")
	}

	credentials.SetLocked(false)
	result, err := manager.ConfirmManualCleanup(context.Background(), device.ID, "removed by hand")
	if err != nil {
		t.Fatalf("confirm manual cleanup: %v", err)
	}
	if result.Device.RemoteCleanupPending {
		t.Fatal("the cleanup must be cleared once the credential is gone")
	}
	if result.CleanupVerification != domain.CleanupVerificationOperator {
		t.Fatalf("a manual confirmation must be recorded as operator_declared, got %q", result.CleanupVerification)
	}
	if len(credentials.Refs()) != 0 {
		t.Fatal("the credential must be deleted")
	}
}

// The removal command an operator runs by hand must replace the account file
// atomically and must also work when it removes the only line of the file.
func TestWizardRemovalCommandIsAtomicAndHandlesTheLastLine(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no POSIX shell available")
	}
	manager, _, ledger := newTestManager(t)

	pair, err := sshkey.Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	device := managedDevice(t, manager, ledger)
	device.PublicKey = sshkey.PublicKeyLine(pair.Public)
	device.KeyComment = sshkey.Comment(device.ID)
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save device: %v", err)
	}

	wizard, err := manager.Wizard(device.ID)
	if err != nil {
		t.Fatalf("wizard: %v", err)
	}
	if !strings.Contains(wizard.RemovalCommand, "umask 077") || !strings.Contains(wizard.RemovalCommand, "chmod 600") {
		t.Fatalf("the removal command must tighten the permissions: %s", wizard.RemovalCommand)
	}
	if !strings.Contains(wizard.RemovalCommand, "mktemp") || !strings.Contains(wizard.RemovalCommand, "mv ") {
		t.Fatalf("the removal command must write a temporary file and rename it: %s", wizard.RemovalCommand)
	}

	other, err := sshkey.Generate()
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	otherLine := sshkey.PublicKeyLine(other.Public) + " someone-else"

	cases := []struct {
		name    string
		content string
		want    string
	}{
		{name: "only the device key", content: wizard.AuthorizedKeyLine + "\n", want: ""},
		{name: "device key and another key", content: otherLine + "\n" + wizard.AuthorizedKeyLine + "\n", want: otherLine + "\n"},
		{name: "device key is absent", content: otherLine + "\n", want: otherLine + "\n"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			home := t.TempDir()
			sshDir := filepath.Join(home, ".ssh")
			if err := os.MkdirAll(sshDir, 0o700); err != nil {
				t.Fatalf("create .ssh: %v", err)
			}
			path := filepath.Join(sshDir, "authorized_keys")
			if err := os.WriteFile(path, []byte(testCase.content), 0o600); err != nil {
				t.Fatalf("seed account file: %v", err)
			}

			command := exec.Command("sh", "-c", wizard.RemovalCommand)
			command.Env = append(os.Environ(), "HOME="+home)
			if out, err := command.CombinedOutput(); err != nil {
				t.Fatalf("removal command failed: %v: %s", err, out)
			}

			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read account file: %v", err)
			}
			if string(got) != testCase.want {
				t.Fatalf("unexpected account file %q, want %q", got, testCase.want)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat account file: %v", err)
			}
			if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
				t.Fatalf("the account file must stay 0600, got %v", info.Mode().Perm())
			}
			entries, err := os.ReadDir(sshDir)
			if err != nil {
				t.Fatalf("read .ssh: %v", err)
			}
			for _, entry := range entries {
				if entry.Name() != "authorized_keys" {
					t.Fatalf("the temporary file %s must not survive the replace", entry.Name())
				}
			}
		})
	}
}

func TestAdoptLeadUsesRichDeviceHintsAndFriendlyName(t *testing.T) {
	manager, _, _ := newTestManager(t)
	static := discovery.NewStatic(discovery.Lead{
		DeviceName:   "Workshop PC",
		Hostname:     "workshop.local",
		Address:      "192.0.2.10",
		Port:         2222,
		ServiceType:  discovery.DefaultQuery,
		Source:       "mdns",
		Vendor:       "Microsoft",
		MACPrefix:    "00:0D:3A",
		DeviceKind:   "computer",
		OSHint:       domain.OSFamilyWindows,
		ProtocolHint: domain.ProtocolSSH,
		Services:     []string{"SSH"},
		Sources:      []string{"mdns", "arp", "netbios"},
	})
	manager.discovery = discovery.NewService(static)
	manager.SetDiscovery(true)
	leads, err := manager.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(leads) != 1 {
		t.Fatalf("expected one lead, got %+v", leads)
	}
	lead := leads[0]
	if lead.DeviceName != "Workshop PC" || lead.Vendor != "Microsoft" ||
		lead.OSHint != domain.OSFamilyWindows || lead.ProtocolHint != domain.ProtocolSSH {
		t.Fatalf("lead enrichment was not stored: %+v", lead)
	}
	device, err := manager.AdoptLead(lead.ID, "hometower")
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	if device.Alias != "Workshop PC" || device.OSFamily != domain.OSFamilyWindows ||
		device.Protocol != domain.ProtocolSSH || device.Port != 2222 || device.Username != "hometower" {
		t.Fatalf("adopted device did not use the rich hints: %+v", device)
	}
	if device.Adoption != domain.AdoptionPendingVerify {
		t.Fatalf("an adopted lead must still start in pending_verify: %+v", device)
	}
}

func TestAdoptLeadNeverCopiesRawAddressOrPersonalTextIntoAlias(t *testing.T) {
	manager, _, ledger := newTestManager(t)
	cases := []domain.DiscoveryLead{
		{
			ID: "lead-empty-name", Address: "192.0.2.77", Port: 22,
			Source: "mdns", ProtocolHint: domain.ProtocolSSH, State: domain.LeadPending,
		},
		{
			ID: "lead-old-fallback", DeviceName: "局域网设备 (192.0.2.78)", Address: "192.0.2.78", Port: 22,
			Source: "mdns", ProtocolHint: domain.ProtocolSSH, State: domain.LeadPending,
		},
		{
			ID: "lead-address-name", DeviceName: "192.0.2.79", Address: "192.0.2.79", Port: 22,
			Source: "mdns", ProtocolHint: domain.ProtocolSSH, State: domain.LeadPending,
		},
	}
	for _, lead := range cases {
		if err := ledger.SaveLead(lead); err != nil {
			t.Fatalf("save lead %s: %v", lead.ID, err)
		}
		device, err := manager.AdoptLead(lead.ID, "hometower")
		if err != nil {
			t.Fatalf("adopt %s: %v", lead.ID, err)
		}
		if device.Alias == "" || strings.Contains(device.Alias, lead.Address) ||
			strings.Contains(device.Alias, "192.0.2.") {
			t.Fatalf("adopted alias for %s must not carry the address: %q", lead.ID, device.Alias)
		}
	}
}
