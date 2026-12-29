# Fixed Linux/BusyBox probe. No arguments, temporary files or outbound requests.
export LC_ALL=C
sample() {
    awk -v t="$1" 'NR==1 { print "time" t, $1 }' /proc/uptime
    awk -v t="$1" '
        $1=="cpu" { print "cpu" t, $2,$3,$4,$5,$6,$7,$8,$9 }
        $1 ~ /^cpu[0-9]+$/ { n++ }
        END { if (t==1) print "cores", n+0 }
    ' /proc/stat
    # Only whole, hardware-backed block devices. Exclude partitions,
    # loopback, RAID and device mapper to avoid counting sectors twice.
    for disk in /sys/block/*; do
        [ -d "$disk/device" ] && [ -r "$disk/stat" ] && [ -r "$disk/dev" ] || continue
        read -r id < "$disk/dev" || continue
        read -r a b rd c d e wr rest < "$disk/stat" || continue
        printf 'io%s %s %s %s\n' "$1" "$id" "$rd" "$wr"
    done | head -n 64
    for dev in /sys/class/net/*; do
        [ "$dev" != /sys/class/net/lo ] || continue
        read -r id < "$dev/ifindex" &&
        read -r rx < "$dev/statistics/rx_bytes" &&
        read -r tx < "$dev/statistics/tx_bytes" &&
        read -r state < "$dev/operstate" || continue
        case "$state" in up) up=1;; down|lowerlayerdown|notpresent) up=0;; *) up=2;; esac
        printf 'net%s %s %s %s %s\n' "$1" "$id" "$rx" "$tx" "$up"
    done
}
sample 0
sleep 1 || exit 1
sample 1
# Optional system batteries only. Never return device names or serial numbers.
for supply in /sys/class/power_supply/*; do
    [ -r "$supply/type" ] && read -r kind < "$supply/type" && [ "$kind" = Battery ] || continue
    if [ -r "$supply/scope" ]; then
        read -r scope < "$supply/scope" && [ "$scope" = Device ] && continue
    fi
    [ -r "$supply/status" ] && read -r status < "$supply/status" || continue
    case "$status" in
        Discharging) discharging=1;;
        Charging|Full) discharging=0;;
        *) continue;;
    esac
    capacity=unknown
    if [ -r "$supply/capacity" ]; then read -r capacity < "$supply/capacity" || capacity=unknown; fi
    case "$capacity" in ''|*[!0-9]*) capacity=unknown;; esac
    printf 'battery %s %s\n' "$discharging" "$capacity"
done
awk 'NR==1 {print "load",$1,$2,$3}' /proc/loadavg
awk '/^(MemTotal|MemAvailable|SwapTotal|SwapFree):/ && $3=="kB" { print $1,$2 }' /proc/meminfo
for zone in /sys/class/thermal/thermal_zone*; do
    [ -r "$zone/temp" ] && read -r temp < "$zone/temp" && read -r kind < "$zone/type" || continue
    case "$kind" in *cpu*|*CPU*|x86_pkg_temp) echo "cpuTemp $temp";; *) echo "thermal $temp";; esac
done
if [ -r /proc/net/route ]; then
    awk 'NR>1 && $4 ~ /[13579bBdDfF]$/ { n++; if ($2=="00000000" && $8=="00000000") d++ }
        END { if (NR>0) print "route4",n+0,d+0 }' /proc/net/route
fi
for proto in udp udp6 tcp tcp6; do
    [ -r "/proc/net/$proto" ] || continue
    awk -v p="$proto" '
        NR>1 && ((p ~ /^udp/ && $4=="07") || (p ~ /^tcp/ && $4=="0A")) {
            if ($2 ~ /:0035$/) dns++
            if ($2 ~ /:0043$/ && p ~ /^udp/) dhcp++
        }
        END { if (NR>0) print p,dns+0,dhcp+0 }
    ' "/proc/net/$proto"
done
echo done
