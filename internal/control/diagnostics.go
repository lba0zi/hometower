package control

import (
	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
)

func (m *Manager) diagnose(p *plan, target executor.Target, h executor.Hooks, res domain.CallResult) domain.CallResult {
	data := map[string]any{}
	switch p.action {
	case domain.ActionLogs:
		logs, err := m.exec.ReadLogs(p.ctx, target, h)
		if err != nil {
			return m.failExec(res, err, "log inspection failed")
		}
		data["logs"] = logs
	case domain.ActionDirectory:
		return m.listAgentRoot(p, target, h, res)
	case domain.ActionHardware:
		hw, err := m.exec.Hardware(p.ctx, target, h)
		if err != nil {
			return m.failExec(res, err, "hardware inspection failed")
		}
		for _, key := range []string{"arch", "cpu", "cores", "ram", "swap"} {
			if len(hw[key]) == 1 {
				data[key] = audit.SanitizeText(hw[key][0])
			}
		}
	case domain.ActionProcesses:
		procs, err := m.exec.ReadProcesses(p.ctx, target, h)
		if err != nil {
			return m.failExec(res, err, "process inspection failed")
		}
		rows := []map[string]any{}
		for _, proc := range procs {
			row := map[string]any{"pid": proc.PID, "name": audit.SanitizeText(proc.Name), "rss": proc.RSS, "state": proc.State}
			if handle := m.processHandle(p, proc); handle != "" {
				row["processHandle"] = handle
			}
			rows = append(rows, row)
		}
		data["processes"] = rows
	}
	res.OK = true
	res.Decision = domain.AuditDecisionAutoAllowed
	res.ResultCode = domain.ResultOK
	res.Data = data
	return res
}
