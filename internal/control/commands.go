package control

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

type RegisteredCommand struct {
	ID       string `json:"id"`
	Text     string `json:"text"`
	Revision string `json:"revision"`
}
type CommandRequest struct {
	Action   string `json:"action"`
	Confirm  string `json:"confirm"`
	Version  string `json:"version"`
	ID       string `json:"id"`
	Text     string `json:"text"`
	Revision string `json:"revision"`
	Token    string `json:"token"`
}
type commandReview struct {
	token, binding, version string
	expires                 time.Time
}

// Only simple, literal argv. The owner still needs to trust the program and
// its arguments. This syntax restriction is not a sandbox.
var literalCommand = regexp.MustCompile(`^[a-zA-Z0-9_/][a-zA-Z0-9_./+-]*( [a-zA-Z0-9_./+:,@%=-]+)*$`)

func (c RegisteredCommand) valid() bool {
	return domain.ValidCommandID(c.ID) && c.Revision != "" && len(c.Text) <= 512 && literalCommand.MatchString(c.Text)
}
func deviceScope(d domain.OnboardDevice) string {
	return domain.ContentSHA256(fmt.Sprintf("%q:%#v", d.ID, bindingOf(d)))
}
func (c RegisteredCommand) binding(d domain.OnboardDevice) string {
	b, _ := json.Marshal(map[string]string{"device_id": d.ID, "command_id": c.ID, "revision": c.Revision, "digest": domain.ContentSHA256(deviceScope(d) + c.Text)})
	return string(b)
}
func (m *Manager) commandPath(d domain.OnboardDevice) string {
	return m.store.Path() + ".commands-" + deviceScope(d)
}

// All registry access is serialized by Manager.mu. Re-enrollment never
// inherits commands from a different key or endpoint.
func (m *Manager) readCommands(d domain.OnboardDevice) ([]RegisteredCommand, error) {
	path := m.commandPath(d)
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return []RegisteredCommand{}, nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > 65536 {
		return nil, ErrPolicyChanged
	}
	raw, err := os.ReadFile(path)
	var rows []RegisteredCommand
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) > 32 {
		return nil, ErrPolicyChanged
	}
	seen := map[string]bool{}
	for _, c := range rows {
		if !c.valid() || seen[c.ID] {
			return nil, ErrPolicyChanged
		}
		seen[c.ID] = true
	}
	return rows, nil
}
func (m *Manager) lookupCommand(d domain.OnboardDevice, id string) (RegisteredCommand, bool) {
	if serviceAllowed(d) && domain.ValidCommandID(id) {
		rows, err := m.readCommands(d)
		if err == nil {
			for _, c := range rows {
				if c.ID == id {
					return c, true
				}
			}
		}
	}
	return RegisteredCommand{}, false
}
func (m *Manager) saveCommands(d domain.OnboardDevice, rows []RegisteredCommand, q CommandRequest) error {
	return m.writeRegistry(m.commandPath(d), rows, d.Code, "command_"+q.Action, "authorized registry change "+q.ID)
}
func (m *Manager) writeRegistry(path string, rows any, code, action, note string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".registry-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(rows)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = m.recordAction(action, code, "operator", domain.AuditDecisionApproved, domain.ResultOK, note); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Power requests never enter the registered command catalog or the MCP path.
func powerCommand(id string) (RegisteredCommand, bool) {
	if id != "reboot" && id != "poweroff" {
		return RegisteredCommand{}, false
	}
	return RegisteredCommand{ID: "power-" + id, Text: "/sbin/" + id, Revision: "builtin"}, true
}

func (m *Manager) Commands(ctx context.Context, id string, q CommandRequest) (any, error) {
	m.mu.Lock()
	locked := true
	defer func() {
		if locked {
			m.mu.Unlock()
		}
	}()
	d, err := m.store.Device(id)
	if err != nil || !serviceAllowed(d) || m.stop {
		return nil, ErrPolicyChanged
	}
	s, err := m.store.Inspection(id)
	version, e := m.store.PolicyVersion()
	if err != nil || e != nil || q.Version != s.Revision+":"+version {
		return nil, ErrPolicyChanged
	}
	power := q.Action == "power-preview" || q.Action == "power-run"
	if power {
		c, ok := powerCommand(q.ID)
		if !ok || q.Text != "" || q.Revision != "" {
			return nil, ErrInvalidInput
		}
		if q.Action == "power-run" && q.Confirm != q.ID+" "+d.Code {
			return nil, ErrInvalidInput
		}
		return m.ownerCommandLocked(ctx, d, q, c, version, true, &locked)
	}
	rows, err := m.readCommands(d)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(rows, func(c RegisteredCommand) bool { return c.ID == q.ID })
	switch q.Action {
	case "list":
		return map[string]any{"commands": rows}, nil
	case "add":
		c := RegisteredCommand{q.ID, q.Text, rand.Text()}
		if !c.valid() || i >= 0 || len(rows) >= 32 {
			return nil, ErrInvalidInput
		}
		rows = append(rows, c)
	case "remove", "preview", "run":
		if i < 0 || q.Revision != rows[i].Revision {
			return nil, ErrPolicyChanged
		}
		c := rows[i]
		if q.Action != "remove" {
			return m.ownerCommandLocked(ctx, d, q, c, version, false, &locked)
		}
		rows = slices.Delete(rows, i, i+1)
	default:
		return nil, ErrInvalidInput
	}
	if err = m.saveCommands(d, rows, q); err != nil {
		return nil, err
	}
	return map[string]any{"commands": rows}, nil
}

// Keep at most one outstanding review per device so a batch can be
// reviewed together. Each dispatch still consumes its own authorization.
func (m *Manager) ownerCommandLocked(ctx context.Context, d domain.OnboardDevice, q CommandRequest, c RegisteredCommand, version string, power bool, locked *bool) (any, error) {
	binding := fmt.Sprintf("%t:%s", power, c.binding(d))
	if q.Action == "preview" || q.Action == "power-preview" {
		if m.commandReviews == nil {
			m.commandReviews = make(map[string]commandReview)
		}
		r := commandReview{rand.Text(), binding, q.Version, m.clock().Add(time.Minute)}
		m.commandReviews[d.ID] = r
		return map[string]any{"token": r.token, "command": c, "target": commandTarget(d), "code": d.Code}, nil
	}
	r := m.commandReviews[d.ID]
	if r.token == "" || r.token != q.Token || r.version != q.Version || r.binding != binding || !m.clock().Before(r.expires) {
		return nil, ErrPolicyChanged
	}
	delete(m.commandReviews, d.ID)
	p := m.startLocked(ctx, &plan{owner: true, device: d, action: domain.ActionCommandRun, policy: version, command: c, power: power})
	*locked = false
	return m.dispatchLocked(domain.CallResult{Action: p.action, Client: "operator", RequestID: p.running.id}, d.Code, p, time.Now(), m.clock()), nil
}

func commandTarget(d domain.OnboardDevice) string {
	return fmt.Sprintf("%s@%s:%d", d.Username, d.Address, d.Port)
}
func (m *Manager) describeCommand(a *domain.Approval) bool {
	var args map[string]string
	if json.Unmarshal([]byte(a.NormalizedArgs), &args) != nil {
		return false
	}
	d, err := m.store.Device(a.DeviceID)
	if err != nil {
		return false
	}
	c, ok := m.lookupCommand(d, args["command_id"])
	if !ok || c.binding(d) != a.NormalizedArgs {
		return false
	}
	a.CommandPreview = c.Text
	a.CommandTarget = commandTarget(d)
	return true
}

// Only enrich the local operator's view. Never store plaintext in receipts.
func (m *Manager) DescribeCommands(rows []domain.Approval) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range rows {
		if rows[i].Action == domain.ActionCommandRun && rows[i].Decision == domain.DecisionPending {
			m.describeCommand(&rows[i])
		}
	}
}
func (m *Manager) commandCurrent(p *plan) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stop || p.ctx.Err() != nil || !m.store.AuditWritable() {
		return false
	}
	v, err := m.store.PolicyVersion()
	if err != nil || v != p.policy {
		return false
	}
	d, err := m.store.Device(p.device.ID)
	if err != nil || bindingOf(d) != bindingOf(p.device) {
		return false
	}
	if p.power {
		fixed, valid := powerCommand(strings.TrimPrefix(p.command.ID, "power-"))
		return valid && p.owner && serviceAllowed(d) && fixed == p.command
	}
	c, ok := m.lookupCommand(d, p.command.ID)
	if !ok || c != p.command {
		return false
	}
	if p.owner {
		return m.inputCurrentLocked(p)
	}
	client, err := m.store.Client(p.client.ID)
	if err != nil || client.Revoked || client.Paused {
		return false
	}
	g, err := m.store.Grant(client.ID, d.ID)
	return err == nil && g.Allows(domain.ActionCommandRun)
}
func (m *Manager) executeCommand(p *plan, t executor.Target, res domain.CallResult) domain.CallResult {
	ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	defer cancel()
	if !m.commandCurrent(p) {
		return inspectionRefused(res)
	}
	conn, err := sshclient.Dial(ctx, sshclient.Config{Address: t.Address, Port: t.Port, Username: t.Username, Signer: t.Signer, Expected: &t.Expected, Timeout: m.exec.Timeout()})
	if err != nil {
		return m.failExec(res, err, "command connection failed")
	}
	defer conn.Close()
	m.attach(p.running, conn)
	if !m.commandCurrent(p) || t.SSHProfile == domain.SSHProfileOpenWrt && !conn.IsDropbear() {
		return inspectionRefused(res)
	}
	out, err := conn.RunLimited(ctx, p.command.Text, nil, 8192)
	var exit *ssh.ExitError
	if !m.commandCurrent(p) || ctx.Err() != nil || err != nil && !errors.As(err, &exit) {
		res.ResultCode = domain.ResultStatusUnknown
		res.Decision = domain.AuditDecisionInterrupted
		res.Message = "command outcome unknown; do not retry automatically"
		return res
	}
	status := 0
	res.OK = true
	res.ResultCode = domain.ResultOK
	res.Decision = domain.AuditDecisionApproved
	if exit != nil {
		status = exit.ExitStatus()
		res.OK = false
		res.ResultCode = domain.ResultError
		res.Decision = domain.AuditDecisionFailed
	}
	text := audit.SanitizeText(strings.Map(func(r rune) rune {
		if r != '\n' && !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, string(out)))
	res.Message = fmt.Sprintf("command %s exited %d", p.command.ID, status)
	res.Data = map[string]any{"output": strings.ToValidUTF8(text, "?"), "exitCode": status, "truncated": strings.HasSuffix(text, "…")}
	return res
}
