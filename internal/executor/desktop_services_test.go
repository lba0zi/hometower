package executor

import (
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestDesktopServiceCommands(t *testing.T) {
	const mac = domain.OSFamilyMacOS
	const win = domain.OSFamilyWindows
	for action, verb := range map[string]string{"start": "kickstart", "stop": "kill SIGTERM", "restart": "kickstart -k"} {
		if cmd := DesktopServiceCommand(mac, "com.example.lab", action); cmd != "env LC_ALL=C /bin/launchctl "+verb+" system/com.example.lab" {
			t.Fatal(cmd)
		}
		cmd := DesktopServiceCommand(win, "Example", action)
		if !strings.Contains(cmd, "$s.ServiceName -cne 'Example'") || !strings.Contains(cmd, strings.ToUpper(action[:1])+action[1:]+"-Service -InputObject $s -ErrorAction Stop") || strings.Contains(cmd, "-Force") {
			t.Fatal(cmd)
		}
		for _, os := range []domain.OSFamily{mac, win} {
			for _, name := range []string{"sshD", "ssH-agent", "HomeTower", "a'", "-x", "*/nested", "bad name", "x;id", "x\n", "$x", "*", "other/label"} {
				if DesktopServiceCommand(os, name, action) != "" {
					t.Fatal(os, name)
				}
			}
			if DesktopServiceCommand(os, "demo", action+";id") != "" {
				t.Fatal("unvalidated action")
			}
		}
	}
	for _, name := range []string{"WinDefend", "DcomLaunch", "MpsSvc", "TermService", "RpcSs", "WlanSvc", "Power", "nsi", "DNSCache", "WinRM"} {
		if ServiceMutableFor(win, name) {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"com.apple.networkd", "org.openbsd.ssh-agent", "launchd"} {
		if ServiceMutableFor(mac, name) {
			t.Fatal(name)
		}
	}
	for _, s := range []string{"system/other = {\n\tstate = running\n}", "system/demo = {\n\t\tstate = running\n}", "system/demo = {\n\tstate = running\n\tstate = waiting\n}", "system/demo = {\n\tstate = running\n"} {
		if _, err := desktopState(mac, "demo", []byte(s)); err == nil {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"other Running", "demo Stopped\ndemo Running", "Demo Stopped", "demo StopPending", "demo Running\nWarning"} {
		if _, err := desktopState(win, "demo", []byte(s)); err == nil {
			t.Fatal(s)
		}
	}
}
