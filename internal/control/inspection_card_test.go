package control

import (
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestInspectionCardProjectsOnlyReportedValues(t *testing.T) {
	free, battery := int64(400), int64(0)
	health := domain.SystemHealth{MemoryTotalKiB: 1000, MemoryAvailableKiB: &free, BatteryPercent: &battery}
	v := &InspectionView{
		Settings: domain.InspectionSettings{Mode: "eco", Disk: true, Services: []string{"one", "two"}},
		Observations: []Observation{
			{Action: domain.ActionSystemHealth, ResultCode: domain.ResultOK, SampledAtUnixMS: 8000,
				Data: map[string]any{"health": health}},
			{Action: domain.ActionDiskUsage, ResultCode: domain.ResultOK, SampledAtUnixMS: 4000, Cached: true,
				Data: map[string]any{"volumes": []map[string]any{
					{"mount": "/", "totalBytes": int64(38), "usedPercent": 100},
					{"mount": "custom-mount-1", "totalBytes": int64(50000), "usedPercent": 39},
					{"mount": "/var", "totalBytes": int64(50000), "usedPercent": 39},
					{"mount": "/var/home", "totalBytes": int64(50000), "usedPercent": 39},
				}}},
			{Action: domain.ActionServiceHealth, Service: "one", ResultCode: domain.ResultOK, SampledAtUnixMS: 6000,
				Data: map[string]any{"service": map[string]any{"state": "inactive"}}},
			{Action: domain.ActionServiceHealth, Service: "two", ResultCode: domain.ResultError},
		},
	}
	card := projectInspectionCard(v)
	if card.System == nil || card.System.CPUBusyPercent != 0 || *card.System.MemoryUsedPercent != 60 || *card.System.BatteryPercent != 0 || card.System.CPUTempC != nil {
		t.Fatal("system values missing or invented")
	}
	if card.Disk == nil || card.Disk.Mount != "/var" || card.Disk.UsedPercent != 39 || !card.Disk.Cached || card.Disk.SampledAtUnixMS != 4000 {
		t.Fatal("disk must use its own sample and one largest volume")
	}
	if card.ServiceCount != 2 || len(card.Services) != 1 || card.Services[0].State != "inactive" || card.LastError != domain.ResultError {
		t.Fatal("missing service read must not become a successful sample")
	}
	*card.System.BatteryPercent = 99
	if battery != 0 {
		t.Fatal("projected value aliases the original observation")
	}
	health.MemoryAvailableKiB = nil
	v.Observations[0].Data["health"] = health
	if projectInspectionCard(v).System.MemoryUsedPercent != nil {
		t.Fatal("missing available memory is not zero")
	}
	v.Stopped = true
	if got := projectInspectionCard(v); !got.Stopped || got.Disk != nil || got.System != nil || len(got.Services) != 0 {
		t.Fatal("stopped card revealed samples")
	}
}
