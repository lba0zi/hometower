package store

import (
	"errors"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestGroupRollback(t *testing.T) {
	s := openTemp(t)
	a, b := sampleDevice(), sampleDevice()
	b.ID, b.Code, b.Group = "other", "node-2", "older"
	for _, d := range []domain.OnboardDevice{a, b} {
		if err := s.SaveDevice(d); err != nil {
			t.Fatal(err)
		}
	}
	events := []domain.AuditEvent{{ID: "e1", DeviceCode: a.Code, Action: "device_metadata"}, {ID: "e2", DeviceCode: b.Code, Action: "device_metadata"}}
	stale := b
	stale.Group = "newer"
	if err := s.MoveGroup([]domain.OnboardDevice{a, stale}, "lab", events); !errors.Is(err, ErrGroupChanged) {
		t.Fatal(err)
	}
	s.SetAuditFault(errors.New("offline"))
	if err := s.MoveGroup([]domain.OnboardDevice{a, b}, "lab", events); !errors.Is(err, ErrAuditWrite) {
		t.Fatal(err)
	}
	s.SetAuditFault(nil)
	rows, err := s.AuditEvents(10)
	if err != nil || len(rows) != 0 {
		t.Fatal("audit rollback", err, len(rows))
	}
	for _, d := range []domain.OnboardDevice{a, b} {
		got, err := s.Device(d.ID)
		if err != nil || got.Group != d.Group || got.Alias != d.Alias || got.KeyRef != d.KeyRef {
			t.Fatal("partial update", err)
		}
	}
}
