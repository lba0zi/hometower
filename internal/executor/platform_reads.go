package executor

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/policy"
	"github.com/lba0zi/hometower/internal/transfer"
)

// Platform reads are local, on demand, and never used as authorization for writes.
type PlatformReading struct {
	Limited   bool             `json:"limited,omitempty"`
	Outcome   string           `json:"outcome"`
	Tools     []string         `json:"tools,omitempty"`
	Cores     int64            `json:"cores,omitempty"`
	MemoryMiB int64            `json:"memoryMiB,omitempty"`
	Uptime    int64            `json:"uptime,omitempty"`
	Services  []ServiceRow     `json:"services,omitempty"`
	Files     *transfer.Result `json:"files,omitempty"`
}

const linuxProbe = `if [ -d /run/systemd/system ]; then printf 'systemd\n'; fi; for tool in python python3 systemctl journalctl logread ps df tar uptime; do if command -v "$tool" >/dev/null 2>&1; then printf '%s\n' "$tool"; fi; done; printf 'done\n'`
const macProbe = `set -e; cores=$(sysctl -n hw.ncpu); mem=$(sysctl -n hw.memsize); boot=$(sysctl -n kern.boottime | awk '{print $4}' | tr -d ','); test -n "$boot"; printf '%s %s %s\n' "$cores" "$((mem/1048576))" "$(($(date +%s)-boot))"; for tool in launchctl df ps; do if command -v "$tool" >/dev/null 2>&1; then printf '%s\n' "$tool"; fi; done; printf 'done\n'`
const windowsProbe = `powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; $os=Get-CimInstance Win32_OperatingSystem; Write-Output ('{0} {1} {2}' -f [Environment]::ProcessorCount,[math]::Floor($os.TotalVisibleMemorySize/1024),[math]::Floor(((Get-Date)-$os.LastBootUpTime).TotalSeconds)); if (Get-Command Get-Service -ErrorAction SilentlyContinue) { Write-Output 'Get-Service' }; Write-Output 'done'"`
const androidProbe = `cores=$(getconf _NPROCESSORS_ONLN 2>/dev/null || grep -c '^processor' /proc/cpuinfo); mem=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo); read -r up rest </proc/uptime && printf '%s %s %s\n' "$cores" "$mem" "${up%%.*}"; for tool in df dumpsys; do if command -v "$tool" >/dev/null 2>&1; then printf '%s\n' "$tool"; fi; done; printf 'done\n'`
const macServices = "env LC_ALL=C launchctl list"
const windowsServices = `powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; foreach ($s in (Get-Service)) { Write-Output ('{0} {1}' -f $s.Name,$s.Status) }"`

const androidRoot = `cd /storage/emulated/0/Download/HomeTower 2>/dev/null && [ "$(pwd -P)" = /storage/emulated/0/Download/HomeTower ] || exit 1; `
const androidList = androidRoot + `printf 'HT1\n'; for f in *; do case "$f" in *[!a-zA-Z0-9_.-]*) continue;; esac; [ ! -L "$f" ] && [ -f "$f" ] && printf '%s\n' "$f"; done; printf 'done\n'`

var exportName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.(txt|csv|json|log)$`)

const androidMax = 64 << 10

// Only one validated ASCII basename can reach the shell. No user path, shell
// metacharacters, switches or subdirectories are permitted.
func PlatformCommand(os domain.OSFamily, action, name string) string {
	if name != "" && action != "download" {
		return ""
	}
	switch action {
	case "inspect":
		switch os {
		case domain.OSFamilyLinux:
			return linuxProbe
		case domain.OSFamilyMacOS:
			return macProbe
		case domain.OSFamilyWindows:
			return windowsProbe
		case domain.OSFamilyAndroid:
			return androidProbe
		}
	case "services":
		if os == domain.OSFamilyMacOS {
			return macServices
		}
		if os == domain.OSFamilyWindows {
			return windowsServices
		}
	case "list":
		if os == domain.OSFamilyAndroid {
			return androidList
		}
	case "download":
		if os == domain.OSFamilyAndroid && exportName.MatchString(name) {
			return androidRoot + `f='` + name + `'; [ ! -L "$f" ] && [ -f "$f" ] && size=$(wc -c <"$f") && [ "$size" -le 65536 ] && printf 'HT1 %s\n' "$size" && base64 <"$f" && printf '\ndone\n'`
		}
	}
	return ""
}

// Parse only typed fields and verified frames. Never return shell diagnostics.
func ParsePlatform(os domain.OSFamily, action string, raw []byte) PlatformReading {
	bad := PlatformReading{Outcome: "failed"}
	ok := PlatformReading{Outcome: "ok"}
	text := strings.TrimSpace(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	lines := strings.Split(text, "\n")
	if action == "services" {
		seen := map[string]bool{}
		for _, line := range lines {
			f := strings.Fields(line)
			var name, state string
			switch {
			case os == domain.OSFamilyMacOS && len(f) == 3:
				if _, err := strconv.Atoi(f[1]); err != nil {
					continue
				}
				name = f[2]
				if f[0] == "-" {
					state = "inactive"
				} else if pid, e := strconv.Atoi(f[0]); e == nil && pid > 0 {
					state = "active"
				} else {
					continue
				}
			case os == domain.OSFamilyWindows && len(f) == 2:
				name = f[0]
				switch f[1] {
				case "Running":
					state = "active"
				case "Stopped":
					state = "inactive"
				case "Paused", "StartPending", "StopPending", "ContinuePending", "PausePending":
					state = "unknown"
				default:
					continue
				}
			default:
				continue
			}
			if policy.ValidService(name) != nil || seen[name] {
				continue
			}
			if len(ok.Services) == transfer.MaxEntries {
				ok.Limited = true
				break
			}
			seen[name] = true
			ok.Services = append(ok.Services, ServiceRow{Name: name, State: state})

		}
		if len(ok.Services) == 0 {
			return bad
		}
		return ok
	}
	if lines[len(lines)-1] != "done" {
		return bad
	}
	lines = lines[:len(lines)-1]
	if action == "inspect" {
		if os != domain.OSFamilyLinux {
			if len(lines) == 0 {
				return bad
			}
			fields := strings.Fields(lines[0])
			if len(fields) != 3 {
				return bad
			}
			for i, ptr := range []*int64{&ok.Cores, &ok.MemoryMiB, &ok.Uptime} {
				n, e := strconv.ParseInt(fields[i], 10, 64)
				if e != nil || n < 0 || n > 1<<40 || (i != 2 && n == 0) {
					return bad
				}
				*ptr = n
			}
			lines = lines[1:]
		}
		if os == domain.OSFamilyWindows {
			ok.Tools = append(ok.Tools, "PowerShell", "CIM")
		}
		for _, line := range lines {
			switch line {
			case "systemd", "python", "python3", "systemctl", "journalctl", "logread", "ps", "df", "tar", "uptime", "launchctl", "Get-Service", "dumpsys":
				if !slices.Contains(ok.Tools, line) {
					ok.Tools = append(ok.Tools, line)
				}
			default:
				return bad
			}
		}
		return ok
	}
	if os != domain.OSFamilyAndroid || len(lines) == 0 {
		return bad
	}
	files := &transfer.Result{Outcome: "ok"}
	ok.Files = files
	if action == "list" && lines[0] == "HT1" {
		for _, name := range lines[1:] {
			if !exportName.MatchString(name) {
				continue
			}
			if len(files.Entries) == transfer.MaxEntries {
				files.Limited = true
				break
			}
			files.Entries = append(files.Entries, transfer.Entry{Name: name, Kind: "file"})
		}
		return ok
	}
	if action == "download" && strings.HasPrefix(lines[0], "HT1 ") {
		n, e := strconv.Atoi(strings.TrimSpace(lines[0][4:]))
		if e != nil || n < 0 || n > androidMax {
			return bad
		}
		data, e := base64.StdEncoding.Strict().DecodeString(strings.Join(lines[1:], ""))
		if e == nil && len(data) == n {
			files.Data = data
			return ok
		}
	}
	return bad
}
