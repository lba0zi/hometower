package executor

import (
	"context"
	"strings"
	"unicode"
)

// Local owner only. No arguments, process names, serial numbers or DNS lookups.
const InventoryCommand = `export LC_ALL=C
echo HT_INFO
printf 'kernel '; uname -sr
printf 'arch '; uname -m
awk 'NR==1 {print "uptime",$1}' /proc/uptime
awk '/^btime / {print "boot",$2}' /proc/stat
awk -F= '/^PRETTY_NAME=/ {gsub(/"/,"",$2); print "release",$2;exit}' /etc/os-release 2>/dev/null
for tool in systemctl ip ss netstat python3 df logread journalctl; do
    if command -v "$tool" >/dev/null 2>&1; then echo "cap $tool"; fi
done
awk -F: '/^(model name|Hardware|Processor)[ \t]*:/ {print "cpu",$2;exit}' /proc/cpuinfo
awk '/^processor[ \t]*:/ {n++} END{if(n)print "cores",n}' /proc/cpuinfo
awk '/^MemTotal:/ {print "ram",$2} /^SwapTotal:/ {print "swap",$2}' /proc/meminfo
for f in /sys/class/dmi/id/product_name /proc/device-tree/model; do
 if [ -r "$f" ]; then printf 'model '; tr -d '\000\n' < "$f"; echo; break; fi
done
for d in /sys/block/*; do
 [ -r "$d/size" ] || continue
 n=$(basename "$d")
 case "$n" in loop*|ram*) continue;; esac
 read -r sectors < "$d/size" || continue
 printf 'block %s %s ' "$n" "$sectors"
 if [ -r "$d/device/model" ]; then tr -d '\n' < "$d/device/model"; fi; echo
done | head -n 32
for d in /sys/class/net/*; do
 [ -r "$d/mtu" ] || continue
 read -r mtu < "$d/mtu" || continue
 read -r state < "$d/operstate" || state=unknown
 printf 'nic %s %s %s\n' "$(basename "$d")" "$state" "$mtu"
done | head -n 64
ip -o addr show 2>/dev/null | awk '$3=="inet"||$3=="inet6"{print "addr",$2,$4}' | head -n 128
awk 'NR>2{sub(/:$/,"",$1);print "before",$1,$2,$10}' /proc/net/dev | head -n 64
sleep 1 || exit 1
awk 'NR>2{sub(/:$/,"",$1);print "after",$1,$2,$10}' /proc/net/dev | head -n 64
if command -v ss >/dev/null 2>&1; then
 ss -H -n -t -u -a 2>/dev/null | awk '/^(tcp|udp)/ {print "socket",$1,$5,$6,$2}' | head -n 129
elif command -v netstat >/dev/null 2>&1; then
 netstat -natu 2>/dev/null | awk '/^(tcp|udp)/ {print "socket",$1,$4,$5,$6}' | head -n 129
fi
echo HT_END`

type Inventory map[string][]string

func (e *Executor) Inventory(ctx context.Context, t Target) (Inventory, error) {
	raw, err := e.run(ctx, t, InventoryCommand, Hooks{})
	if err != nil {
		return nil, err
	}
	return parseInventory(string(raw))
}
func parseInventory(raw string) (Inventory, error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) < 3 || lines[0] != "HT_INFO" || lines[len(lines)-1] != "HT_END" {
		return nil, badReply
	}
	out := Inventory{}
	for _, l := range lines[1 : len(lines)-1] {
		k, v, ok := strings.Cut(l, " ")
		v = strings.TrimSpace(v)
		if !ok || len(v) == 0 || len(v) > 256 || strings.IndexFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			continue
		}
		maxRows := 1
		switch k {
		case "uptime", "boot", "release", "kernel", "model", "arch", "cpu", "cores", "ram", "swap":
		case "cap", "block", "nic", "addr", "before", "after", "socket":
			maxRows = 129
		default:
			continue
		}
		if len(out[k]) < maxRows {
			out[k] = append(out[k], v)
		}
	}
	if len(out["kernel"]) == 0 {
		return nil, badReply
	}
	return out, nil
}

// HardwareCommand deliberately excludes network, peer, disk and path data.
const HardwareCommand = `export LC_ALL=C
echo HT_INFO
printf 'kernel '; uname -sr
printf 'arch '; uname -m
awk -F: '/^(model name|Hardware|Processor)[ \t]*:/ {print "cpu",$2;exit}' /proc/cpuinfo
awk '/^processor[ \t]*:/ {n++} END{if(n)print "cores",n}' /proc/cpuinfo
awk '/^MemTotal:/ {print "ram",$2} /^SwapTotal:/ {print "swap",$2}' /proc/meminfo
echo HT_END`

func (e *Executor) Hardware(ctx context.Context, t Target, h Hooks) (Inventory, error) {
	raw, err := e.run(ctx, t, HardwareCommand, h)
	if err != nil {
		return nil, err
	}
	return parseInventory(string(raw))
}
