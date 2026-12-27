# Fixed Linux/BusyBox probe. No arguments, temporary files or outbound requests.
export LC_ALL=C
sample() {
    awk -v t="$1" 'NR==1 { print "time" t, $1 }' /proc/uptime
    awk -v t="$1" '
        $1=="cpu" { print "cpu" t, $2,$3,$4,$5,$6,$7,$8,$9 }
        $1 ~ /^cpu[0-9]+$/ { n++ }
        END { if (t==1) print "cores", n+0 }
    ' /proc/stat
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
