package executor

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
)

const JournalCommand = "env LC_ALL=C SYSTEMD_COLORS=0 journalctl --no-pager -q -n 100 -o short-iso"
const RouterLogCommand = `(logread && echo HT_LOG_OK) | tail -n 101`

type LogLine struct {
	Text  string `json:"text"`
	Level string `json:"level"`
}

var secretLine = regexp.MustCompile(`(?i)password|passwd|passphrase|secret|token|authorization|cookie|session[_ -]?id|api[_ -]?key|private.key|bearer|credential|://[^/ ]+@|[a-zA-Z0-9_+/=-]{36,}`)
var severe = regexp.MustCompile(`(?i)\b(err(or)?|crit(ical)?|emerg(ency)?|alert|fail(ed|ure)?|panic|fatal)\b`)
var caution = regexp.MustCompile(`(?i)\bwarn(ing)?\b`)
var escapeSeq = regexp.MustCompile("\x1b\\[[0-?]*[ -/]*[@-~]")
var badReply = errors.New("invalid diagnostics response")

func (e *Executor) SystemLogs(ctx context.Context, t Target) ([]LogLine, error) {
	return e.ReadLogs(ctx, t, Hooks{})
}
func (e *Executor) ReadLogs(ctx context.Context, t Target, h Hooks) ([]LogLine, error) {
	cmd := JournalCommand
	if t.SSHProfile == domain.SSHProfileOpenWrt {
		cmd = RouterLogCommand
	}
	raw, err := e.run(ctx, t, cmd, h)
	if err != nil {
		return nil, badReply
	}
	s := string(raw)
	if cmd == RouterLogCommand {
		if !strings.HasSuffix(s, "HT_LOG_OK\n") {
			return nil, badReply
		}
		s = strings.TrimSuffix(s, "HT_LOG_OK\n")
	}
	return cleanLogs(s), nil
}
func cleanLogs(s string) []LogLine {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	var rows []LogLine
	block := false
	for _, line := range lines {
		line = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
				return -1
			}
			return r
		}, escapeSeq.ReplaceAllString(line, ""))
		if line == "" {
			continue
		}
		upper := strings.ToUpper(line)
		if strings.Contains(upper, "BEGIN ") && strings.Contains(upper, "PRIVATE KEY") {
			block = true
		}
		if block || secretLine.MatchString(line) {
			if strings.Contains(upper, "END ") && strings.Contains(upper, "PRIVATE KEY") {
				block = false
			}
			line = "[•••]"
		}
		if r := []rune(line); len(r) > 512 {
			line = string(r[:512]) + "…"
		}
		level := "info"
		if severe.MatchString(line) {
			level = "error"
		} else if caution.MatchString(line) {
			level = "warn"
		}
		rows = append(rows, LogLine{strings.ToValidUTF8(audit.SanitizeText(line), ""), level})
	}
	return rows[max(0, len(rows)-100):]
}

// No command lines, environments or executable paths leave the device.
const ProcessListCommand = `export LC_ALL=C
cat /proc/sys/kernel/random/boot_id || exit 1
id -u || exit 1
if [ -x /usr/bin/python3 ] && /usr/bin/python3 -IS -c 'import os,signal; os.close(os.pidfd_open(os.getpid())); assert hasattr(signal,"pidfd_send_signal")' 2>/dev/null; then echo yes; else echo no; fi
awk 'BEGIN {
 for(i=1;i<ARGC;i++){
  f=ARGV[i]; ok=(getline line < f);close(f)
  if(ok!=1 || !match(line,/^[0-9]+ \(.*\) /))continue
  pid=line+0; name=substr(line,index(line,"(")+1,RLENGTH-index(line,"(")-2)
  if(name !~ /^[[:print:]]+$/ || split(substr(line,RLENGTH+1),a," ")<22)continue
  h="/proc/" pid "/status"; uid=-1;rss=0
  while((getline l < h)>0){
   if(l~/^Uid:/){split(l,u);uid=u[2]}
   if(l~/^VmRSS:/){split(l,r);rss=r[2];break}
  }
  close(h)
  if(uid>=0)print pid,uid,a[1],rss,a[20],name
  if(i>=1000)break
 }
 exit
}' /proc/[0-9]*/stat`

type Process struct {
	PID         int    `json:"pid"`
	UID         int    `json:"uid"`
	State       string `json:"state"`
	RSS         int    `json:"rss"`
	Name        string `json:"name"`
	Ref         string `json:"ref,omitempty"`
	boot, start string
}

var bootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var ordinary = regexp.MustCompile(`^[a-zA-Z0-9_.+-]{1,15}$`)
var protectedProcess = regexp.MustCompile(`(?i)^(ssh|dropbear|systemd|init|dbus|network|login|hometower|bash|sh$|zsh|fish|gnome|kwin|plasma|xorg|wayland|sway|pipewire|pulseaudio)`)

func (p Process) Mutable() bool {
	return p.boot != "" && p.PID > 1 && p.UID >= 1000 && p.UID < 65534 && ordinary.MatchString(p.Name) && !protectedProcess.MatchString(p.Name) && strings.Contains("RSDT", p.State)
}
func (e *Executor) Processes(ctx context.Context, t Target) ([]Process, error) {
	return e.ReadProcesses(ctx, t, Hooks{})
}
func (e *Executor) ReadProcesses(ctx context.Context, t Target, h Hooks) ([]Process, error) {
	raw, err := e.run(ctx, t, ProcessListCommand, h)
	if err != nil {
		return nil, badReply
	}
	return parseProcesses(string(raw), t.SSHProfile != domain.SSHProfileOpenWrt)
}
func parseProcesses(s string, allow bool) ([]Process, error) {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) < 4 || !bootID.MatchString(lines[0]) {
		return nil, badReply
	}
	var rows []Process
	for _, l := range lines[3:min(len(lines), 1003)] {
		v := strings.SplitN(l, " ", 6)
		if len(v) != 6 || len(v[2]) != 1 || len(v[5]) > 15 || strings.IndexFunc(v[5], func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			continue
		}
		pid, a := strconv.Atoi(v[0])
		uid, b := strconv.Atoi(v[1])
		rss, c := strconv.Atoi(v[3])
		_, d := strconv.ParseUint(v[4], 10, 64)
		if a != nil || b != nil || c != nil || d != nil || pid < 1 || uid < 0 || rss < 0 {
			continue
		}
		p := Process{PID: pid, UID: uid, State: v[2], RSS: rss, Name: v[5], start: v[4]}
		if allow && lines[2] == "yes" && lines[1] == v[1] {
			p.boot = lines[0]
		}
		rows = append(rows, p)
	}
	if len(rows) == 0 {
		return nil, badReply
	}
	return rows, nil
}

// Pin the process before identity checks. Never fall back to kill(PID).
const ProcessCheckFormat = `/usr/bin/python3 -IS -c '
import os,signal,select
pid,uid,boot,start,name,send=%d,%d,"%s","%s","%s",%d
def check():
 try:
  fd=os.pidfd_open(pid)
  path="/proc/"+str(pid)+"/"
  stat=open(path+"stat","rb").read()
  comm,fields=stat.split(b"(",1)[1].rsplit(b") ",1)
  ids=open(path+"status").read().split("\nUid:",1)[1].splitlines()[0].split()
  if (open("/proc/sys/kernel/random/boot_id").read().strip()!=boot or
      fields.split()[19]!=start.encode() or comm!=name.encode() or
      os.getuid()!=uid or ids!=[str(uid)]*4 or fields.split()[0] not in (b"R",b"S",b"D",b"T")):
   return "changed"
  if not send:return "preview"
  poll=select.poll()
  poll.register(fd,select.POLLIN)
  signal.pidfd_send_signal(fd,signal.SIGTERM)
 except (OSError,ValueError,IndexError):return "changed"
 return "verified" if any(mask & select.POLLIN for _,mask in poll.poll(2000)) else "unknown"
print(check())
'`

func (e *Executor) CheckProcess(ctx context.Context, t Target, p Process, send bool, h Hooks) string {
	if !p.Mutable() || t.SSHProfile == domain.SSHProfileOpenWrt {
		return "changed"
	}
	flag := 0
	fallback := "failed"
	if send {
		flag = 1
		fallback = "unknown"
	}
	raw, err := e.run(ctx, t, fmt.Sprintf(ProcessCheckFormat, p.PID, p.UID, p.boot, p.start, p.Name, flag), h)
	if err == nil {
		r := strings.TrimSpace(string(raw))
		if r == "changed" || (!send && r == "preview") || (send && r == "verified") {
			return r
		}
	}
	return fallback
}
