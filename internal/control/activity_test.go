package control

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestCurrentActivityOnlyShowsAttachedCalls(t *testing.T) {
	m, _ := newGate(t)
	check := func(want string) {
		t.Helper()
		data, err := json.Marshal(m.CurrentActivity())
		if err != nil || string(data) != want {
			t.Fatalf("activity got %s, %v, want %s", data, err, want)
		}
	}
	start := func(client string) *plan {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.startLocked(context.Background(), &plan{
			client: domain.Client{ID: client},
			device: domain.OnboardDevice{ID: "unit", Address: "private-device"},
			action: domain.ActionServiceHealth, service: "private-service", scheduled: client == "",
		})
	}
	check("[]")
	job := start("agent")
	check("[]") // queue or cache hit
	m.attach(job.running, io.NopCloser(strings.NewReader("")))
	check(`[{"deviceId":"unit","clientId":"agent","action":"service_health"}]`)
	m.CurrentActivity()[0].ClientID = "other"
	check(`[{"deviceId":"unit","clientId":"agent","action":"service_health"}]`)
	m.finish(job)
	check("[]")
	scheduled := start("")
	m.attach(scheduled.running, io.NopCloser(strings.NewReader("")))
	check(`[{"deviceId":"unit","action":"service_health","scheduled":true}]`)
	m.mu.Lock()
	m.stop = true
	m.mu.Unlock()
	check("[]")
	m.finish(scheduled)
}
