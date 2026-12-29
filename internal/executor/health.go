package executor

import (
	"context"
	_ "embed"
	"errors"
	"math"
	"strconv"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
)

//go:embed health.sh
var healthProbe string

// SystemHealthCommand has two fixed forms. Only the gate can enable df.
func SystemHealthCommand(root bool) string {
	cmd := strings.ReplaceAll(healthProbe, "\r\n", "\n")
	if root {
		return cmd + `df -kP / | awk 'NR==2 && $NF=="/" {print "root",$(NF-4),$(NF-3),$(NF-2)}'`
	}
	return cmd
}

func (e *Executor) SystemHealth(ctx context.Context, target Target, hooks Hooks, root bool) (domain.SystemHealth, error) {
	if targetProtocol(target) != domain.ProtocolSSH || targetOSFamily(target) != domain.OSFamilyLinux {
		return domain.SystemHealth{}, ErrUnsupportedOSFamily
	}
	out, err := e.run(ctx, target, SystemHealthCommand(root), hooks)
	if err != nil {
		return domain.SystemHealth{}, err
	}
	return parseHealth(out, root)
}

var errHealth = errors.New("invalid or incomplete system health sample")

// Fields are bounded before addition/subtraction. A malformed probe must
// never manufacture a successful zero or put remote output in an error.
func counters(fields []string, n int) ([]int64, bool) {
	if len(fields) != n {
		return nil, false
	}
	v := make([]int64, n)
	for i, f := range fields {
		x, err := strconv.ParseUint(f, 10, 60)
		if err != nil {
			return nil, false
		}
		v[i] = int64(x)
	}
	return v, true
}

func decimals(fields []string, n int) ([]float64, bool) {
	if len(fields) != n {
		return nil, false
	}
	v := make([]float64, n)
	for i, f := range fields {
		x, err := strconv.ParseFloat(f, 64)
		if err != nil || math.IsNaN(x) || x < 0 || x > 1e10 {
			return nil, false
		}
		v[i] = x
	}
	return v, true
}

func round2(x float64) float64 { return math.Round(x*100) / 100 }

func parseHealth(out []byte, root bool) (domain.SystemHealth, error) {
	var h domain.SystemHealth
	if len(out) > DefaultMaxOutput {
		return h, errHealth
	}
	rows := map[string][]string{}
	links := [2]map[int64][]int64{{}, {}}
	var order []int64
	drives := [2]map[string][]int64{{}, {}}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		k, values := f[0], f[1:]
		switch k {
		case "battery":
			if len(values) != 2 || (values[0] != "1" && values[0] != "0") {
				continue
			}
			// Prefer discharging packs. A missing reading is not a zero.
			discharging := values[0] == "1"
			if h.OnBattery != nil && *h.OnBattery && !discharging {
				continue
			}
			if h.OnBattery == nil || *h.OnBattery != discharging {
				h.BatteryPercent = nil
			}
			h.OnBattery = &discharging
			if v, ok := counters(values[1:], 1); ok && v[0] <= 100 && (h.BatteryPercent == nil || v[0] < *h.BatteryPercent) {
				h.BatteryPercent = &v[0]
			}
		case "cpuTemp", "thermal":
			if len(values) != 1 {
				continue
			}
			temp, err := strconv.ParseInt(values[0], 10, 32)
			if err != nil || temp < -60000 || temp > 200000 {
				continue
			}
			c := float64(temp) / 1000
			if h.MaxZoneTempC == nil || c > *h.MaxZoneTempC {
				h.MaxZoneTempC = &c
			}
			if k == "cpuTemp" && (h.CPUTempC == nil || c > *h.CPUTempC) {
				h.CPUTempC = &c
			}
		case "io0", "io1":
			if len(values) != 3 {
				continue
			}
			major, minor, ok := strings.Cut(values[0], ":")
			if !ok {
				continue
			}
			if _, ok = counters([]string{major, minor}, 2); !ok {
				continue
			}
			batch := drives[k[2]-'0']
			if v, valid := counters(values[1:], 2); valid && len(batch) < 64 {
				batch[values[0]] = v
			}
		case "net0", "net1":
			v, ok := counters(values, 4)
			if !ok || v[0] < 1 || v[0] > math.MaxInt32 || v[3] > 2 {
				continue
			}
			sample := links[k[3]-'0']
			if _, duplicate := sample[v[0]]; duplicate {
				return domain.SystemHealth{}, errHealth
			}
			if len(sample) >= 256 {
				continue
			}
			sample[v[0]] = v
			if k == "net1" {
				order = append(order, v[0])
			}
		default:
			if _, duplicate := rows[k]; duplicate {
				return domain.SystemHealth{}, errHealth
			}
			rows[k] = values
		}
	}
	t0, startOK := decimals(rows["time0"], 1)
	t1, endOK := decimals(rows["time1"], 1)
	cpu0, firstOK := counters(rows["cpu0"], 8)
	cpu1, secondOK := counters(rows["cpu1"], 8)
	cores, coresOK := counters(rows["cores"], 1)
	load, loadOK := decimals(rows["load"], 3)
	total, memOK := counters(rows["MemTotal:"], 1)
	_, done := rows["done"]
	if !done || !startOK || !endOK || !firstOK || !secondOK || !coresOK || !loadOK || !memOK {
		return domain.SystemHealth{}, errHealth
	}
	elapsed := t1[0] - t0[0]
	if elapsed < 0.5 || elapsed > 60 || cores[0] < 1 || cores[0] > 1<<20 || total[0] == 0 {
		return domain.SystemHealth{}, errHealth
	}
	// Linux block statistics are always in 512-byte sectors.
	for id, cur := range drives[1] {
		prev, ok := drives[0][id]
		if !ok || cur[0] < prev[0] || cur[1] < prev[1] {
			continue
		}
		if h.DiskReadKiB == nil {
			h.DiskReadKiB = new(float64)
			h.DiskWriteKiB = new(float64)
		}
		*h.DiskReadKiB += float64(cur[0]-prev[0]) / (2 * elapsed)
		*h.DiskWriteKiB += float64(cur[1]-prev[1]) / (2 * elapsed)
	}
	var ticks, idle int64
	for i, v := range cpu1 {
		delta := v - cpu0[i]
		if delta < 0 {
			return domain.SystemHealth{}, errHealth
		}
		ticks += delta
		// Idle + iowait. Guest is already counted in user/nice.
		if i == 3 || i == 4 {
			idle += delta
		}
	}
	if ticks == 0 {
		return domain.SystemHealth{}, errHealth
	}
	h.CPUBusyPercent = round2(float64(ticks-idle) * 100 / float64(ticks))
	h.CPUCount = int(cores[0])
	h.UptimeSeconds = t1[0]
	h.SampleSeconds = round2(elapsed)
	copy(h.LoadAverage[:], load)
	h.MemoryTotalKiB = total[0]
	if mem, ok := counters(rows["MemAvailable:"], 1); ok && mem[0] <= total[0] {
		h.MemoryAvailableKiB = &mem[0]
	}
	swap, sok := counters(rows["SwapTotal:"], 1)
	free, fok := counters(rows["SwapFree:"], 1)
	if sok && fok && free[0] <= swap[0] {
		h.SwapTotalKiB = &swap[0]
		h.SwapFreeKiB = &free[0]
	}
	if root {
		if space, ok := counters(rows["root"], 3); ok && space[0] > 0 && space[1]+space[2] <= space[0] {
			h.Root = &domain.RootSpace{TotalKiB: space[0], UsedKiB: space[1], AvailableKiB: space[2]}
		}
	}
	for _, id := range order {
		cur := links[1][id]
		link := domain.LinkSample{Index: id}
		if cur[3] != 2 {
			up := cur[3] == 1
			link.Up = &up
		}
		if prev, ok := links[0][id]; ok && cur[1] >= prev[1] && cur[2] >= prev[2] {
			rx, tx := round2(float64(cur[1]-prev[1])/elapsed), round2(float64(cur[2]-prev[2])/elapsed)
			link.RXBytesPerSecond = &rx
			link.TXBytesPerSecond = &tx
		}
		h.Interfaces = append(h.Interfaces, link)
	}
	if routes, ok := counters(rows["route4"], 2); ok && routes[1] <= routes[0] {
		h.IPv4Routes = &routes[0]
		h.IPv4DefaultRoutes = &routes[1]
	}
	for _, proto := range []string{"udp", "tcp"} {
		v, ok := counters(rows[proto], 2)
		if !ok {
			continue
		}
		if v6, ok := counters(rows[proto+"6"], 2); ok {
			v[0] += v6[0]
			v[1] += v6[1]
		}
		if proto == "udp" {
			h.DNSUDP = &v[0]
			h.DHCPUDP = &v[1]
		} else {
			h.DNSTCP = &v[0]
		}
	}
	return h, nil
}
