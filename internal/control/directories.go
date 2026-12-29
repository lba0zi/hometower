package control

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"slices"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/transfer"
)

type DirectoryRequest struct {
	Action   string `json:"action"`
	Version  string `json:"version"`
	ID       string `json:"id"`
	Path     string `json:"path"`
	Writable bool   `json:"writable"`
}

func (m *Manager) directoryPath(d domain.OnboardDevice) string {
	return m.store.Path() + ".directories-" + deviceScope(d)
}
func (m *Manager) directories(d domain.OnboardDevice) ([]transfer.Root, error) {
	file := m.directoryPath(d)
	st, err := os.Lstat(file)
	if os.IsNotExist(err) {
		return []transfer.Root{}, nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > 128<<10 {
		return nil, ErrPolicyChanged
	}
	raw, err := os.ReadFile(file)
	var roots []transfer.Root
	if err != nil || json.Unmarshal(raw, &roots) != nil || len(roots) > 16 {
		return nil, ErrPolicyChanged
	}
	for i, r := range roots {
		if r.ID == "" || !transfer.ValidRoot(r.Path) {
			return nil, ErrPolicyChanged
		}
		for _, prior := range roots[:i] {
			if r.ID == prior.ID || transfer.Overlap(r.Path, prior.Path) {
				return nil, ErrPolicyChanged
			}
		}
	}
	return roots, nil
}
func (m *Manager) fileRoot(d domain.OnboardDevice, id string) (transfer.Root, bool) {
	if id == "" {
		return transfer.Root{}, true
	}
	roots, err := m.directories(d)
	if err == nil {
		for _, r := range roots {
			if r.ID == id {
				return r, true
			}
		}
	}
	return transfer.Root{}, false
}

// Directory changes are local-only. Serialize against the device's file
// operations, including writes that already consumed their confirmation.
func (m *Manager) Directories(ctx context.Context, id string, q DirectoryRequest) ([]transfer.Root, error) {
	var key string
	if q.Action == "add" {
		if q.ID != "" || !transfer.ValidRoot(q.Path) {
			return nil, ErrInvalidInput
		}
		d, err := m.store.Device(id)
		if err != nil || !serviceAllowed(d) {
			return nil, ErrPolicyChanged
		}
		key = deviceScope(d)
		result, err := m.files(ctx, id, transfer.Request{Action: "list", Version: q.Version}, q.Path, key, nil)
		if err != nil {
			return nil, err
		}
		if result.Outcome != "ok" {
			return nil, ErrInvalidInput
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.store.Device(id)
	if err != nil || !serviceAllowed(d) || m.stop {
		return nil, ErrPolicyChanged
	}
	settings, err := m.store.Inspection(id)
	policy, e := m.store.PolicyVersion()
	if err != nil || e != nil || q.Version != settings.Revision+":"+policy {
		return nil, ErrPolicyChanged
	}
	roots, err := m.directories(d)
	if err != nil {
		return nil, err
	}
	if q.Action == "list" {
		return roots, nil
	}
	lane := m.laneLocked(d)
	select {
	case lane.token <- struct{}{}:
		defer func() { <-lane.token }()
	default:
		return nil, ErrPolicyChanged
	}
	var root transfer.Root
	switch q.Action {
	case "add":
		if key != deviceScope(d) || len(roots) >= 16 {
			return nil, ErrInvalidInput
		}
		for _, r := range roots {
			if transfer.Overlap(q.Path, r.Path) {
				return nil, ErrInvalidInput
			}
		}
		root = transfer.Root{ID: rand.Text(), Path: q.Path, Writable: q.Writable}
		roots = append(roots, root)
	case "remove":
		i := slices.IndexFunc(roots, func(r transfer.Root) bool { return r.ID == q.ID })
		if i < 0 {
			return nil, ErrPolicyChanged
		}
		root = roots[i]
		roots = slices.Delete(roots, i, i+1)
	default:
		return nil, ErrInvalidInput
	}
	mode := "read"
	if root.Writable {
		mode = "write"
	}
	if err = m.writeRegistry(m.directoryPath(d), roots, d.Code, "directory_"+q.Action, mode+" "+root.ID); err != nil {
		return nil, err
	}
	lane.files = fileTicket{}
	return roots, nil
}
