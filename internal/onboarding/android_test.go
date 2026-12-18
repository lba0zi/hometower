package onboarding

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/adbclient"
	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
)

func TestResolvePlatformAcceptsAndroidOverADBOnly(t *testing.T) {
	for _, protocol := range []string{"adb-tls", "adb-tcp"} {
		family, transport, err := resolvePlatform("android", protocol)
		if err != nil {
			t.Fatalf("android over %s must be accepted: %v", protocol, err)
		}
		if family != domain.OSFamilyAndroid || string(transport) != protocol {
			t.Fatalf("unexpected platform: %s %s", family, transport)
		}
	}
	for _, testCase := range []struct{ family, protocol string }{
		{"android", "ssh"},
		{"android", ""},
		{"linux", "adb-tls"},
		{"linux", "adb-tcp"},
		{"macos", "adb-tls"},
		{"windows", "adb-tcp"},
		{"windows", "adb-tls"},
		{"plan9", "adb-tls"},
	} {
		if _, _, err := resolvePlatform(testCase.family, testCase.protocol); err == nil {
			t.Fatalf("%s over %q must be refused", testCase.family, testCase.protocol)
		}
	}
}

func TestAddDeviceAndroidDefaultsAndPortRules(t *testing.T) {
	manager, _, _ := newTestManager(t)

	tcp, err := manager.AddDevice(AddRequest{
		Alias: "projector", Address: "127.0.0.1", OSFamily: "android", Protocol: "adb-tcp",
	})
	if err != nil {
		t.Fatalf("add adb-tcp device: %v", err)
	}
	if tcp.Username != "adb" || tcp.Port != 5555 || tcp.OSFamily != domain.OSFamilyAndroid || tcp.Protocol != domain.ProtocolADBTCP {
		t.Fatalf("adb-tcp must default username adb and port 5555: %+v", tcp)
	}

	tls, err := manager.AddDevice(AddRequest{
		Alias: "phone", Address: "127.0.0.1", Port: 37001, OSFamily: "android", Protocol: "adb-tls",
	})
	if err != nil {
		t.Fatalf("add adb-tls device: %v", err)
	}
	if tls.Username != "adb" || tls.Port != 37001 || tls.Protocol != domain.ProtocolADBTLS {
		t.Fatalf("adb-tls must keep the explicit port and default username adb: %+v", tls)
	}

	if _, err := manager.AddDevice(AddRequest{
		Alias: "phone", Address: "127.0.0.1", OSFamily: "android", Protocol: "adb-tls",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("adb-tls without an explicit port must be refused, got %v", err)
	}
	if _, err := manager.AddDevice(AddRequest{
		Alias: "phone", Address: "127.0.0.1", Port: 22, Username: "hometower", OSFamily: "android", Protocol: "ssh",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("android over ssh must be refused, got %v", err)
	}
}

func TestAdoptAndroidLeadPreselectsAndroidADBTLS(t *testing.T) {
	manager, credentials, ledger := newTestManager(t)
	_ = credentials
	_ = ledger
	static := discovery.NewStatic(discovery.Lead{
		Hostname:    "phone.local",
		Address:     "127.0.0.1",
		Port:        37001,
		ServiceType: discovery.ADBTLSService,
		Source:      "mdns",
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
	device, err := manager.AdoptLead(leads[0].ID, "")
	if err != nil {
		t.Fatalf("adopt Android lead: %v", err)
	}
	if device.OSFamily != domain.OSFamilyAndroid || device.Protocol != domain.ProtocolADBTLS {
		t.Fatalf("an Android lead must pre-select android over adb-tls: %+v", device)
	}
	if device.Username != "adb" || device.Port != 37001 {
		t.Fatalf("unexpected Android device fields: %+v", device)
	}
}

func confirmAndroidDevice(t *testing.T, manager *Manager, ledger interface {
	SaveDevice(domain.OnboardDevice) error
}, credentials *keyring.Memory, protocol domain.DeviceProtocol) domain.OnboardDevice {
	t.Helper()
	port := 5555
	if protocol == domain.ProtocolADBTLS {
		port = 37001
	}
	device, err := manager.AddDevice(AddRequest{
		Alias: "android-node", Address: "127.0.0.1", Port: port,
		OSFamily: "android", Protocol: protocol.String(),
	})
	if err != nil {
		t.Fatalf("add Android device: %v", err)
	}
	algorithm := adbclient.TLSHostKeyAlgorithm
	fingerprint := "SHA256:test-fingerprint"
	if protocol == domain.ProtocolADBTCP {
		algorithm = adbclient.TCPHostKeyAlgorithm
		fingerprint = adbclient.TCPHostKeyFingerprint
	}
	device.ObservedAlgorithm = algorithm
	device.ObservedFingerprint = fingerprint
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save observed device: %v", err)
	}
	if _, err := manager.ConfirmHostKey(context.Background(), device.ID, algorithm, fingerprint); err != nil {
		t.Fatalf("confirm Android host key: %v", err)
	}
	confirmed, err := manager.Device(device.ID)
	if err != nil {
		t.Fatalf("read confirmed device: %v", err)
	}
	return confirmed
}

func TestAndroidWizardAndIsolatedKeyStorage(t *testing.T) {
	manager, credentials, ledger := newTestManager(t)
	device := confirmAndroidDevice(t, manager, ledger, credentials, domain.ProtocolADBTLS)

	if device.KeyRef != keyring.DeviceRef(device.ID) {
		t.Fatalf("the Android key must be stored under the device ref, got %q", device.KeyRef)
	}
	if !strings.Contains(device.PublicKey, " hometower:"+device.ID) {
		t.Fatalf("the stored public key must use the AOSP format: %q", device.PublicKey)
	}
	refs := credentials.Refs()
	if len(refs) != 1 || refs[0] != keyring.DeviceRef(device.ID) {
		t.Fatalf("exactly one isolated key must be stored, got %v", refs)
	}
	secret, err := credentials.Get(context.Background(), device.KeyRef)
	if err != nil {
		t.Fatalf("read device key: %v", err)
	}
	identity, err := adbclient.ParseIdentity(device.ID, secret)
	if err != nil {
		t.Fatalf("the stored secret must be a PKCS#8 ADB identity: %v", err)
	}
	if identity.PublicKeyLine != device.PublicKey {
		t.Fatalf("the derived public key must match the ledger metadata")
	}

	wizard, err := manager.Wizard(device.ID)
	if err != nil {
		t.Fatalf("wizard: %v", err)
	}
	if wizard.OSFamily != "android" || wizard.Protocol != "adb-tls" {
		t.Fatalf("the guide must state the platform: %+v", wizard)
	}
	for _, needle := range []string{"Android 11", "Developer Options", "Wireless Debugging", "Revoke USB debugging authorizations"} {
		if !strings.Contains(wizard.SetupHint, needle) {
			t.Fatalf("the adb-tls setup hint must mention %q: %q", needle, wizard.SetupHint)
		}
	}
	if len(wizard.VerifySteps) == 0 {
		t.Fatal("the Android wizard must carry verification steps")
	}
	if strings.Contains(wizard.InstallCommand, "~/.ssh") {
		t.Fatalf("the Android guide must not depend on an SSH account file: %q", wizard.InstallCommand)
	}
}

func TestAndroidTCPWizardWarnsAboutPlaintextLAN(t *testing.T) {
	manager, credentials, ledger := newTestManager(t)
	device := confirmAndroidDevice(t, manager, ledger, credentials, domain.ProtocolADBTCP)
	wizard, err := manager.Wizard(device.ID)
	if err != nil {
		t.Fatalf("wizard: %v", err)
	}
	if wizard.Protocol != "adb-tcp" {
		t.Fatalf("the guide must state adb-tcp: %+v", wizard)
	}
	for _, needle := range []string{"unencrypted plaintext LAN channel", "Android TV", "Allow USB debugging", "Revoke USB debugging authorizations"} {
		if !strings.Contains(wizard.SetupHint, needle) {
			t.Fatalf("the adb-tcp setup hint must mention %q: %q", needle, wizard.SetupHint)
		}
	}
}

func TestAndroidRevokeDeletesKeyAndRequiresManualConfirmation(t *testing.T) {
	manager, credentials, ledger := newTestManager(t)
	device := confirmAndroidDevice(t, manager, ledger, credentials, domain.ProtocolADBTLS)

	// Put the device in managed so approvals can be opened against it.
	device.Adoption = domain.AdoptionManaged
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("mark managed: %v", err)
	}
	pending, err := manager.CreateApproval(domain.ClientA, device.ID, domain.ActionServiceHealth,
		map[string]any{"device_id": device.ID, "service": "com.example.backup"})
	if err != nil {
		t.Fatalf("create pending approval: %v", err)
	}
	approved, err := manager.CreateApproval(domain.ClientB, device.ID, domain.ActionServiceHealth,
		map[string]any{"device_id": device.ID, "service": "com.example.backup"})
	if err != nil {
		t.Fatalf("create approved approval: %v", err)
	}
	if _, err := manager.Approve(approved.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}

	result, err := manager.Revoke(context.Background(), device.ID)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !result.RemoteCleanupPending || result.Cleaned {
		t.Fatalf("an Android revocation must stay pending for manual device-side cleanup: %+v", result)
	}
	if result.CleanupVerification != domain.CleanupVerificationNone {
		t.Fatalf("an Android revocation may never claim a verification: %q", result.CleanupVerification)
	}
	if result.VoidedApprovals != 2 {
		t.Fatalf("every pending and approved approval must be voided, got %d", result.VoidedApprovals)
	}
	if !strings.Contains(result.Device.CleanupNote, "Android does not allow") {
		t.Fatalf("the cleanup note must explain the limitation: %q", result.Device.CleanupNote)
	}
	if refs := credentials.Refs(); len(refs) != 0 {
		t.Fatalf("the per-device ADB key must be deleted from the keyring, got %v", refs)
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
			t.Fatalf("approval %s must be canceled by revocation", approval.RequestID)
		}
	}

	// Reviewing the cleanup cannot confirm it remotely and keeps it pending.
	reviewed, err := manager.ReviewCleanup(context.Background(), device.ID)
	if err != nil {
		t.Fatalf("review cleanup: %v", err)
	}
	if !reviewed.RemoteCleanupPending || reviewed.Cleaned {
		t.Fatalf("Android cleanup cannot be verified remotely: %+v", reviewed)
	}

	// Only an explicit operator claim clears it, and it is operator_declared.
	confirmed, err := manager.ConfirmManualCleanup(context.Background(), device.ID, "revoked in Developer Options")
	if err != nil {
		t.Fatalf("confirm manual cleanup: %v", err)
	}
	if confirmed.RemoteCleanupPending || !confirmed.Cleaned {
		t.Fatalf("manual confirmation must clear the pending state: %+v", confirmed)
	}
	if confirmed.CleanupVerification != domain.CleanupVerificationOperator {
		t.Fatalf("manual confirmation must be operator_declared, got %q", confirmed.CleanupVerification)
	}
}

func TestAndroidProbeCommandAndPlatformLabel(t *testing.T) {
	device := domain.OnboardDevice{OSFamily: domain.OSFamilyAndroid}
	if got := probeCommandFor(device); got != executor.AndroidProbeCommand {
		t.Fatalf("an Android device must use the fixed getprop probe, got %q", got)
	}
	label := androidPlatform([]byte("14\r\nPixel 8\r\n"))
	if label != "Android 14 (Pixel 8)" {
		t.Fatalf("unexpected Android platform label: %q", label)
	}
	long := androidPlatform([]byte(strings.Repeat("x", 400) + "\n" + strings.Repeat("y", 400) + "\n"))
	if len(long) > 120 {
		t.Fatalf("the Android platform label must stay bounded, got %d", len(long))
	}
	if strings.Contains(long, "127.0.0.1") || strings.Contains(long, "/home/") {
		t.Fatalf("the Android platform label leaked a personal value: %q", long)
	}
}
