package executor

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/policy"
)

// Inventory is owner-only. Discard descriptions, paths and other untrusted
// fields. OpenWrt enumerates scripts without invoking them.
const unitList = "env LC_ALL=C SYSTEMD_COLORS=0 systemctl list-units --type=service --all --plain --no-pager --no-legend --full"
const initList = `for f in /etc/init.d/*; do [ -f "$f" ] && [ -x "$f" ] && [ ! -L "$f" ] && printf '%s\n' "${f##*/}"; done; true`

type ServiceRow struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

func (e *Executor) ServiceInventory(ctx context.Context, target Target) ([]ServiceRow, error) {
	if targetProtocol(target) == domain.ProtocolSSH && (target.OSFamily == domain.OSFamilyMacOS || target.OSFamily == domain.OSFamilyWindows) {
		raw, err := e.run(ctx, target, PlatformCommand(target.OSFamily, "services", ""), Hooks{})
		if err != nil {
			return nil, err
		}
		out := ParsePlatform(target.OSFamily, "services", raw)
		if out.Outcome != "ok" || out.Limited {
			return nil, ErrUnparsableOutput
		}
		return out.Services, nil
	}
	if target.OSFamily != domain.OSFamilyLinux || targetProtocol(target) != domain.ProtocolSSH {
		return nil, ErrUnsupportedOSFamily
	}
	command := unitList
	router := target.SSHProfile == domain.SSHProfileOpenWrt
	if router {
		command = initList
	}
	out, err := e.run(ctx, target, command, Hooks{})
	if err != nil {
		return nil, err
	}
	rows := []ServiceRow{}
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(out), "\n") {
		name, state := line, "unknown"
		if !router {
			f := strings.Fields(line)
			if len(f) < 4 || !strings.HasSuffix(f[0], ".service") {
				continue
			}
			name = f[0]
			if knownStates[f[2]] {
				state = f[2]
			}
		}
		if policy.ValidService(name) != nil || seen[name] {
			continue
		}
		seen[name] = true
		rows = append(rows, ServiceRow{name, state})
	}
	slices.SortFunc(rows, func(a, b ServiceRow) int { return strings.Compare(a.Name, b.Name) })
	return rows, nil
}

// Only exact service units may be changed. Never accept another systemd
// unit type or an alias for a protected unit.
func ServiceMutable(name string) bool {
	if policy.ValidService(name) != nil {
		return false
	}
	base := strings.ToLower(strings.SplitN(strings.TrimSuffix(name, ".service"), "@", 2)[0])
	switch base {
	case "systemd-poweroff", "systemd-halt", "systemd-reboot", "systemd-kexec", "systemd-suspend", "systemd-hibernate", "shutdown", "reboot", "poweroff", "halt", "ssh", "sshd", "dropbear", "network", "networking", "networkmanager", "systemd-networkd", "systemd-resolved", "dbus", "firewall", "firewalld", "systemd-logind", "hometower", "hometower-v12", "rpcd", "ubus", "procd", "netifd", "wpa_supplicant", "iwd":
		return false
	}
	return !strings.HasPrefix(base, "sshd-") && !strings.HasPrefix(base, "ssh-")
}

func serviceUnit(name string) string {
	if strings.HasSuffix(name, ".service") {
		return name
	}
	return name + ".service"
}

// ServiceState validates the canonical Id (aliases can hide a critical
// unit), and requires a loaded service before issuing a preview.
func (e *Executor) ServiceState(ctx context.Context, t Target, name string) (string, error) {
	if cmd := DesktopServiceCommand(t.OSFamily, name, "status"); targetProtocol(t) == domain.ProtocolSSH && cmd != "" {
		raw, err := e.run(ctx, t, cmd, Hooks{})
		if err != nil {
			return "", err
		}
		return desktopState(t.OSFamily, name, raw)
	}
	if t.OSFamily != domain.OSFamilyLinux || targetProtocol(t) != domain.ProtocolSSH || policy.ValidService(name) != nil {
		return "", ErrUnsupportedOSFamily
	}
	if t.SSHProfile == domain.SSHProfileOpenWrt {
		cmd, err := procdCommand(name, true)
		if err != nil {
			return "", err
		}
		out, err := e.run(ctx, t, cmd, Hooks{})
		if err != nil {
			return "", err
		}
		s, err := parseOpenWrtService(out, name)
		return s.State, err
	}
	unit := serviceUnit(name)
	out, err := e.run(ctx, t, "env LC_ALL=C systemctl show --no-pager --property=Id,LoadState,ActiveState -- "+unit, Hooks{})
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(out), "\n")
	if !slices.Contains(lines, "Id="+unit) || !slices.Contains(lines, "LoadState=loaded") {
		return "", ErrUnparsableOutput
	}
	s, err := ParseService(out, name)
	return s.State, err
}

// No sudo, no shell input, no pooled transport and no retry. The account
// must already have permission. Reject writable or linked init scripts.
func (e *Executor) ChangeService(ctx context.Context, t Target, name, verb string, hooks Hooks) error {
	if targetProtocol(t) != domain.ProtocolSSH || !ServiceMutableFor(t.OSFamily, name) || (verb != "start" && verb != "stop" && verb != "restart") {
		return errors.New("unsupported service action")
	}
	if t.OSFamily != domain.OSFamilyLinux {
		cmd := DesktopServiceCommand(t.OSFamily, name, verb)
		if cmd == "" {
			return ErrUnsupportedOSFamily
		}
		hooks.Inspections = nil
		_, err := e.run(ctx, t, cmd, hooks)
		return err
	}
	cmd := "env LC_ALL=C systemctl --no-ask-password " + verb + " -- " + serviceUnit(name)
	if t.SSHProfile == domain.SSHProfileOpenWrt {
		cmd = `f=/etc/init.d/` + name + `; [ -f "$f" ] && [ ! -L "$f" ] && [ -x "$f" ] || exit 1; for p in /etc/init.d "$f"; do case "$(stat -c '%u:%a' "$p")" in 0:7[0154][0154]) ;; *) exit 1;; esac; done; exec "$f" ` + verb
	}
	hooks.Inspections = nil
	_, err := e.run(ctx, t, cmd, hooks)
	return err
}
