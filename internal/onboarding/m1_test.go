package onboarding

import (
	"errors"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
)

func TestFailureGuidanceIsSpecificPerPlatform(t *testing.T) {
	cases := []struct {
		name   string
		device domain.OnboardDevice
		code   string
		want   string
	}{
		{
			name:   "linux unreachable",
			device: domain.OnboardDevice{OSFamily: domain.OSFamilyLinux, Protocol: domain.ProtocolSSH},
			code:   "ssh_unreachable",
			want:   "SSH server",
		},
		{
			name:   "macOS unreachable",
			device: domain.OnboardDevice{OSFamily: domain.OSFamilyMacOS, Protocol: domain.ProtocolSSH},
			code:   "ssh_unreachable",
			want:   "Remote Login",
		},
		{
			name:   "windows unreachable",
			device: domain.OnboardDevice{OSFamily: domain.OSFamilyWindows, Protocol: domain.ProtocolSSH},
			code:   "ssh_unreachable",
			want:   "OpenSSH Server",
		},
		{
			name:   "windows key rejected",
			device: domain.OnboardDevice{OSFamily: domain.OSFamilyWindows, Protocol: domain.ProtocolSSH},
			code:   "ssh_key_rejected",
			want:   "authorized_keys",
		},
		{
			name:   "linux permission",
			device: domain.OnboardDevice{OSFamily: domain.OSFamilyLinux, Protocol: domain.ProtocolSSH},
			code:   "account_permission_insufficient",
			want:   "login shell",
		},
		{
			name:   "android unreachable",
			device: domain.OnboardDevice{OSFamily: domain.OSFamilyAndroid, Protocol: domain.ProtocolADBTLS},
			code:   "ssh_unreachable",
			want:   "Wireless Debugging",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			step := failureNextStep(tc.code, tc.device)
			if !strings.Contains(step, tc.want) {
				t.Fatalf("next step %q must mention %q", step, tc.want)
			}
			failure := newFailure("connection", tc.code, "safe message", tc.device, true)
			if failure.Code != tc.code || !failure.Retryable || failure.Outcome == "" || failure.Stage != "connection" {
				t.Fatalf("unexpected failure shape: %+v", failure)
			}
		})
	}
}

func TestClassifyConnectFailureUsesStableCodes(t *testing.T) {
	device := domain.OnboardDevice{OSFamily: domain.OSFamilyLinux, Protocol: domain.ProtocolSSH}
	cases := []struct {
		name    string
		err     error
		command bool
		code    string
	}{
		{"dial refused", errors.New("sshclient: dial 127.0.0.1:22: connect: connection refused"), false, "ssh_unreachable"},
		{"timeout", errors.New("sshclient: connect failed: i/o timeout"), false, "connection_timeout"},
		{"auth", errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none publickey]"), false, "ssh_key_rejected"},
		{"command", errors.New("sshclient: command failed: permission denied"), true, "account_permission_insufficient"},
		{"keyring", keyring.ErrKeyringLocked, false, "keyring_locked"},
		{"missing key", keyring.ErrSecretNotFound, false, "credential_missing"},
		{"host key", ErrHostKeyMismatch, false, "host_key_mismatch"},
		{"paused", ErrDevicePaused, false, "device_paused"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			failure := classifyConnectFailure("connection", device, tc.err, tc.command)
			if failure.Code != tc.code {
				t.Fatalf("expected code %q, got %q (%+v)", tc.code, failure.Code, failure)
			}
			if failure.Message == "" || failure.NextStep == "" || !domain.OperationOutcome(failure.Outcome).Valid() {
				t.Fatalf("failure must be complete and use a known outcome: %+v", failure)
			}
		})
	}
}

func TestLegacyPasswordFailureDisplayIsReadOnly(t *testing.T) {
	m, _, ledger := newTestManager(t)
	d := managedDevice(t, m, ledger)
	d.Username = "root"
	d.SSHProfile = domain.SSHProfileOpenWrt
	d.Protocol = domain.ProtocolSSH
	d.OSFamily = domain.OSFamilyLinux
	d.LastFailure = newFailure("credentials", "ssh_key_rejected", "legacy message", d, true)
	if err := ledger.SaveDevice(d); err != nil {
		t.Fatal(err)
	}
	detail, err := m.DeviceDetail(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	wizard, err := m.Wizard(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []*domain.OperationFailure{detail.Device.LastFailure, detail.Wizard.Failure, wizard.Failure} {
		if f == nil || f.Code != "ssh_password_rejected" || !strings.Contains(f.NextStep, "root") || f.Outcome != domain.OutcomeDenied {
			t.Fatalf("legacy password display: %+v", f)
		}
	}
	original, err := ledger.Device(d.ID)
	if err != nil || original.LastFailure.Code != "ssh_key_rejected" {
		t.Fatal("history was rewritten", err)
	}
	original.LastFailure.Stage = "connection"
	if displayedFailure(original).Code != "ssh_key_rejected" {
		t.Fatal("the key verification failed, not password login")
	}
}

func TestCorrectionValidationAndPauseLifecycle(t *testing.T) {
	manager, _, ledger := newTestManager(t)
	device := managedDevice(t, manager, ledger)

	paused, err := manager.PauseAccess(device.ID, "planned maintenance")
	if err != nil {
		t.Fatalf("pause: %v", err)
	}
	if !paused.Paused || paused.PausedAt.IsZero() {
		t.Fatalf("pause must be recorded: %+v", paused)
	}
	if _, err := manager.Verify(t.Context(), device.ID); !errors.Is(err, ErrDevicePaused) {
		t.Fatalf("verify must refuse a paused device, got %v", err)
	}
	resumed, err := manager.ResumeAccess(device.ID)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if resumed.Paused {
		t.Fatal("resume must clear the pause flag")
	}

	if _, err := manager.RemoveDevice(device.ID); !errors.Is(err, ErrNotRemovable) {
		t.Fatalf("an active device must not be removable, got %v", err)
	}
	device.Adoption = domain.AdoptionRevoked
	device.RemoteCleanupPending = true
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save revoked device: %v", err)
	}
	if _, err := manager.RemoveDevice(device.ID); !errors.Is(err, ErrNotRemovable) {
		t.Fatalf("pending remote cleanup must block removal, got %v", err)
	}
	device.RemoteCleanupPending = false
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save cleaned device: %v", err)
	}
	if _, err := manager.RemoveDevice(device.ID); err != nil {
		t.Fatalf("cleaned revoked device must be removable: %v", err)
	}
	if _, err := manager.Device(device.ID); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("removed device must be gone, got %v", err)
	}
}
