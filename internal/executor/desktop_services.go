package executor

import (
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/policy"
)

// ServiceMutableFor also protects remote access, system management, networking
// and security services on desktops. The owner allowlist is checked separately.
func ServiceMutableFor(os domain.OSFamily, name string) bool {
	if !ServiceMutable(name) {
		return false
	}
	n := strings.ToLower(name)
	switch os {
	case domain.OSFamilyLinux:
		return true
	case domain.OSFamilyMacOS:
		return !strings.HasPrefix(n, "com.apple.") && !strings.HasPrefix(n, "org.openbsd.") &&
			!strings.Contains(n, "ssh") && !strings.Contains(n, "hometower") && n != "launchd"
	case domain.OSFamilyWindows:
		if strings.Contains(n, "ssh") || strings.Contains(n, "hometower") {
			return false
		}
		switch n {
		case "rpcss", "rpceptmapper", "dcomlaunch", "samss", "lsm", "eventlog", "winmgmt", "winrm",
			"dhcp", "dnscache", "nlasvc", "netman", "netprofm", "nsi", "iphlpsvc", "netlogon", "wlansvc",
			"lanmanserver", "lanmanworkstation", "termservice", "sessionenv", "bfe", "mpssvc", "windefend",
			"securityhealthservice", "wscsvc", "sense", "wdnissvc", "cryptsvc", "wuauserv", "trustedinstaller",
			"schedule", "power", "profsvc", "gpsvc", "keyiso", "w32time":
			return false
		}
		return true
	}
	return false
}

// DesktopServiceCommand only targets already registered services. No path,
// domain, arguments, elevation, dependent-service override or startup policy
// is supplied by the caller. Recheck Windows identity in the mutation itself.
func DesktopServiceCommand(os domain.OSFamily, name, action string) string {
	if policy.ValidService(name) != nil || (action != "status" && !ServiceMutableFor(os, name)) {
		return ""
	}
	switch os {
	case domain.OSFamilyMacOS:
		cmd := map[string]string{"status": "print", "start": "kickstart", "stop": "kill SIGTERM", "restart": "kickstart -k"}[action]
		if cmd != "" {
			return "env LC_ALL=C /bin/launchctl " + cmd + " system/" + name
		}
	case domain.OSFamilyWindows:
		cmd := map[string]string{
			"status":  "Write-Output ($s.ServiceName + ' ' + $s.Status)",
			"start":   "Start-Service -InputObject $s",
			"stop":    "Stop-Service -InputObject $s",
			"restart": "Restart-Service -InputObject $s",
		}[action]
		if cmd != "" {
			return `powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; $s=Get-Service -Name '` + name + `'; if ($s.ServiceName -cne '` + name + `') { exit 1 }; ` + cmd + ` -ErrorAction Stop"`
		}
	}
	return ""
}

func desktopState(os domain.OSFamily, name string, raw []byte) (string, error) {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(raw), "\r\n", "\n")), "\n")
	switch os {
	case domain.OSFamilyWindows:
		if len(lines) == 1 {
			switch lines[0] {
			case name + " Running":
				return "active", nil
			case name + " Stopped":
				return "inactive", nil
			}
		}
	case domain.OSFamilyMacOS:
		// Only accept the state at the top level of the exact system job.
		// Nested dictionaries can contain unrelated states and environment.
		if len(lines) < 3 || lines[0] != "system/"+name+" = {" || lines[len(lines)-1] != "}" {
			break
		}
		state := ""
		for _, line := range lines[1 : len(lines)-1] {
			if v, ok := strings.CutPrefix(line, "\tstate = "); ok {
				if state != "" || launchdStates[v] == "" {
					return "", ErrUnparsableOutput
				}
				state = launchdStates[v]
			}
		}
		if state != "" {
			return state, nil
		}
	}
	return "", ErrUnparsableOutput
}
