package onboarding

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/store"
)

func TestRootPasswordOptInAndGuardrails(t *testing.T) {
	m, s, w := routerFixture(t, true)
	ctx := context.Background()
	ring := m.keyring.(*keyring.Memory)
	check := func(want string) {
		t.Helper()
		guide, err := m.Wizard(w.DeviceID)
		if err != nil || guide.RootPasswordState != want {
			t.Fatalf("state %q, %v", guide.RootPasswordState, err)
		}
	}
	check("")
	for _, tc := range []struct{ mode, pin, pass string }{
		{"saved", w.HostKeyFingerprint, ""},
		{"remember", "", "fixture-only"},
		{"saved", w.HostKeyFingerprint, "fixture-only"},
		{"remember", "other", "fixture-only"},
		{"invalid", w.HostKeyFingerprint, "fixture-only"},
		{"remember", w.HostKeyFingerprint, "incorrect"},
	} {
		pw := []byte(tc.pass)
		_, err := m.InstallLocalKey(ctx, w.DeviceID, pw, tc.mode, tc.pin)
		if err == nil || !bytes.Equal(pw, make([]byte, len(pw))) || s.AtomicWrites() != 0 || len(ring.Refs()) != 1 {
			t.Fatal("invalid request or credential was accepted", tc.mode)
		}
		check("")
	}
	if _, err := m.InstallKeyWithPassword(ctx, w.DeviceID, []byte("fixture-only")); err != nil {
		t.Fatal(err)
	}
	if len(ring.Refs()) != 1 {
		t.Fatal("default retained a credential")
	}
	check("")
	pw := []byte("fixture-only")
	result, err := m.InstallLocalKey(ctx, w.DeviceID, pw, PasswordRemember, w.HostKeyFingerprint)
	if err != nil || !result.Online || result.RootPasswordState != store.RootSaved || len(ring.Refs()) != 2 || !bytes.Equal(pw, make([]byte, len(pw))) {
		t.Fatal("opt in failed", err)
	}
	check(store.RootSaved)
	calls := s.ExecCount()
	for _, pin := range []string{"", "other"} {
		if _, err := m.InstallLocalKey(ctx, w.DeviceID, nil, PasswordSaved, pin); err == nil {
			t.Fatal("stale confirmation")
		}
	}
	d := result.Device
	d.Port++
	if _, err = m.savedRootPassword(ctx, d); err == nil {
		t.Fatal("reused across endpoints")
	}
	d = result.Device
	d.HostKeyFingerprint = "other"
	if _, err = m.savedRootPassword(ctx, d); err == nil {
		t.Fatal("reused across bindings")
	}
	if _, err = m.PauseAccess(w.DeviceID, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err = m.InstallLocalKey(ctx, w.DeviceID, nil, PasswordSaved, w.HostKeyFingerprint); !errors.Is(err, ErrDevicePaused) {
		t.Fatal("paused", err)
	}
	if _, err = m.ResumeAccess(w.DeviceID); err != nil {
		t.Fatal(err)
	}
	ring.SetLocked(true)
	if _, err = m.InstallLocalKey(ctx, w.DeviceID, nil, PasswordSaved, w.HostKeyFingerprint); err == nil {
		t.Fatal("locked")
	}
	ring.SetLocked(false)
	ring.SetDeleteError(errors.New("fault"))
	if err = m.ForgetRootPassword(ctx, w.DeviceID); err == nil {
		t.Fatal("lost cleanup error")
	}
	check(store.RootCleanup)
	if _, err = m.InstallLocalKey(ctx, w.DeviceID, nil, PasswordSaved, w.HostKeyFingerprint); err == nil {
		t.Fatal("reused during pending deletion")
	}
	if s.ExecCount() != calls {
		t.Fatal("unexpected SSH execution")
	}
	ring.SetDeleteError(nil)
	if err = m.ForgetRootPassword(ctx, w.DeviceID); err != nil {
		t.Fatal(err)
	}
	check("")
	if len(ring.Refs()) != 1 {
		t.Fatal("forget should remove only the password")
	}
	if _, err = m.Reconnect(ctx, w.DeviceID); err != nil {
		t.Fatal(err)
	}
}

type failRootPut struct {
	keyring.Store
	id string
}

func (f failRootPut) Put(ctx context.Context, ref string, value []byte) error {
	if ref == rootRef(f.id) {
		return errors.New("injected keyring error")
	}
	return f.Store.Put(ctx, ref, value)
}

func TestRootPasswordFailedSaveAndAddressChange(t *testing.T) {
	m, s, w := routerFixture(t, true)
	ctx := context.Background()
	ring := m.keyring.(*keyring.Memory)
	m.keyring = failRootPut{ring, w.DeviceID}
	do := func() VerifyResult {
		t.Helper()
		result, err := m.InstallLocalKey(ctx, w.DeviceID, []byte("fixture-only"), PasswordRemember, w.HostKeyFingerprint)
		if err != nil || !result.Online || s.AtomicWrites() != 1 {
			t.Fatal(err)
		}
		return result
	}
	if do().RootPasswordState != "not_saved" || len(ring.Refs()) != 1 {
		t.Fatal("did not separate save failure from successful install")
	}
	m.keyring = ring
	if do().RootPasswordState != store.RootSaved {
		t.Fatal("not saved")
	}
	if _, err := m.UpdateAddress(w.DeviceID, w.Address, w.Port+1); err != nil {
		t.Fatal(err)
	}
	if len(ring.Refs()) != 1 {
		t.Fatal("address change retained password")
	}
}

func TestRootPasswordRevokeWithLockedKeyring(t *testing.T) {
	m, _, w := routerFixture(t, true)
	ctx := context.Background()
	ring := m.keyring.(*keyring.Memory)
	if _, err := m.InstallLocalKey(ctx, w.DeviceID, []byte("fixture-only"), PasswordRemember, w.HostKeyFingerprint); err != nil {
		t.Fatal(err)
	}
	ring.SetLocked(true)
	if _, err := m.Revoke(ctx, w.DeviceID); err == nil {
		t.Fatal("cleanup failure not reported")
	}
	d, err := m.DeviceDetail(w.DeviceID)
	if err != nil || d.Wizard.RootPasswordState != store.RootCleanup || d.Device.Adoption != "revoked" {
		t.Fatal("did not revoke on keyring failure", err)
	}
	ring.SetLocked(false)
	if err = m.ForgetRootPassword(ctx, w.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, err = ring.Get(ctx, rootRef(w.DeviceID)); !errors.Is(err, keyring.ErrSecretNotFound) {
		t.Fatal("password retained")
	}
}
