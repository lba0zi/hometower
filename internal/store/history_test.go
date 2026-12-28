package store

import (
	"github.com/lba0zi/hometower/internal/domain"
	"testing"
	"time"
)

func TestResourceRetentionAndIdentity(t *testing.T) {
	s := openTemp(t)
	d := sampleDevice()
	d.Adoption = domain.AdoptionManaged
	save := func() {
		t.Helper()
		if err := s.SaveDevice(d); err != nil {
			t.Fatal(err)
		}
	}
	save()
	at := time.Unix(1800000000, 0)
	for i, v := range []float64{0, 90, 30} {
		if err := s.RecordResources(d.ID, at.Add(time.Duration(i)*time.Second), map[string]float64{"cpu": v}); err != nil {
			t.Fatal(err)
		}
	}
	read := func() []ResourcePoint {
		t.Helper()
		m, err := s.Resources(d.ID, at.Add(time.Minute), 60, 5)
		if err != nil {
			t.Fatal(err)
		}
		return m["cpu"]
	}
	d.Alias = "new"
	save()
	if v := read(); len(v) != 1 || v[0].Min != 0 || v[0].Max != 90 || v[0].Last != 30 || v[0].Mean != 40 || v[0].Count != 3 {
		t.Fatal(v)
	}
	if err := s.PruneResources(at.Add(31 * 24 * time.Hour)); err != nil || len(read()) != 0 {
		t.Fatal("expiry", err)
	}
	if err := s.RecordResources(d.ID, at, map[string]float64{"cpu": 12}); err != nil {
		t.Fatal(err)
	}
	d.KeyRef = "replacement"
	save()
	if len(read()) != 0 {
		t.Fatal("rebound device inherited samples")
	}
}
