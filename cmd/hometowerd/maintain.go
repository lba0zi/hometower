package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/lba0zi/hometower/internal/backup"
	"github.com/lba0zi/hometower/internal/buildinfo"
	"github.com/lba0zi/hometower/internal/releaseverify"
	"github.com/lba0zi/hometower/internal/store"
)

const maintenanceHelp = `Offline maintenance (no network, service changes or automatic startup):
  hometowerd maintain doctor [--out NEW_REPORT]
  hometowerd maintain verify --archive PACKAGE --sha256 PIN
  hometowerd maintain install --archive PACKAGE --sha256 PIN --prefix NEW_DIR
  hometowerd maintain update|rollback --archive PACKAGE --sha256 PIN --prefix DIR --data-dir DATA
  hometowerd maintain startup --prefix DIR --data-dir DATA --out NEW_FILE
Use absolute directories. Obtain PIN independently from a trusted release.
Update and rollback require a stopped controller and a passphrase on redirected
stdin. They back up DATA before switching programs. They never restore DATA.
For a first install run current/hometowerd --mode demo before setting up local mode.`

type installedBuild struct {
	Version string            `json:"version"`
	Commit  string            `json:"commit"`
	Archive string            `json:"sha256"`
	Files   map[string]string `json:"files"`
}

const installMarker = ".hometower-install.json"

func maintain(args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(maintenanceHelp)
		return nil
	}
	op := args[0]
	flags := flag.NewFlagSet("maintain", flag.ContinueOnError)
	flags.Usage = func() { fmt.Println(maintenanceHelp) }
	archive := flags.String("archive", "", "local release archive")
	pin := flags.String("sha256", "", "trusted archive digest")
	prefix := flags.String("prefix", "", "dedicated installation directory")
	data := flags.String("data-dir", "", "offline controller directory")
	out := flags.String("out", "", "new file")
	if e := flags.Parse(args[1:]); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return nil
		}
		return e
	}
	invalid := errors.New(maintenanceHelp)
	if flags.NArg() != 0 {
		return invalid
	}
	if op == "doctor" {
		if *archive != "" || *pin != "" || *prefix != "" || *data != "" {
			return invalid
		}
		report := diagnosticReport()
		if *out != "" {
			return writeExclusive(*out, report, 0600)
		}
		_, err := os.Stdout.Write(report)
		return err
	}
	if op == "startup" {
		if *archive != "" || *pin != "" || *out == "" {
			return invalid
		}
		content, e := startupTemplate(runtime.GOOS, *prefix, *data)
		if e != nil {
			return e
		}
		return writeExclusive(*out, []byte(content), 0600)
	}
	if *out != "" || *pin == "" || *archive == "" {
		return invalid
	}
	switch op {
	case "verify":
		if *prefix != "" || *data != "" {
			return invalid
		}
	case "install":
		if !filepath.IsAbs(*prefix) || *data != "" {
			return invalid
		}
	case "update", "rollback":
		if !filepath.IsAbs(*prefix) || !filepath.IsAbs(*data) {
			return invalid
		}
	default:
		return invalid
	}
	v, commit, files, e := releaseverify.HostBundle(*archive, *pin)
	if e != nil {
		return e
	}
	fmt.Printf("Verified %s %s %s/%s. Running maintenance tool %s.\n", v, commit, runtime.GOOS, runtime.GOARCH, buildinfo.Version)
	if op == "verify" {
		return nil
	}
	var pass []byte
	if op != "install" {
		pass, e = stdinPassphrase()
		if e != nil {
			return e
		}
		defer clear(pass)
	}
	return installBundle(op, *prefix, *data, installedBuild{Version: v, Commit: commit, Archive: *pin}, files, pass)
}

func diagnosticReport() []byte {
	tools := map[string]bool{}
	for _, tool := range []string{"ssh", "sftp", "adb", "systemctl", "launchctl", "schtasks", "secret-tool", "security", "powershell", "notify-send"} {
		_, e := exec.LookPath(tool)
		tools[tool] = e == nil
	}
	report, _ := json.MarshalIndent(map[string]any{"version": buildinfo.Version, "commit": buildinfo.Commit, "os": runtime.GOOS, "arch": runtime.GOARCH, "schema": store.SchemaVersion, "optionalProgramsOnPath": tools, "embeddedSSH": true, "embeddedSFTP": true, "networkChecked": false, "keyringChecked": false}, "", "  ")
	return append(report, '\n')
}

func writeExclusive(file string, body []byte, mode os.FileMode) error {
	f, e := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if e != nil {
		return e
	}
	if _, e = f.Write(body); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		_ = os.Remove(file)
	}
	return e
}

func fileHash(p string) (string, error) {
	st, e := os.Lstat(p)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 128<<20 {
		return "", errors.New("unexpected installed file")
	}
	f, e := os.Open(p)
	if e != nil {
		return "", e
	}
	defer f.Close()
	hash := sha256.New()
	if _, e = io.Copy(hash, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func checkedInstall(dir string) (installedBuild, error) {
	var current installedBuild
	bad := errors.New("expected an intact managed installation")
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() {
		return current, bad
	}
	name := filepath.Join(dir, installMarker)
	info, e := os.Lstat(name)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 8192 {
		return current, bad
	}
	raw, e := os.ReadFile(name)
	if e != nil || json.Unmarshal(raw, &current) != nil || current.Version == "" || len(current.Files) == 0 {
		return current, bad
	}
	count := 0
	e = filepath.WalkDir(dir, func(p string, ent os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ent.IsDir() || p == name {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return bad
		}
		sum, err := fileHash(p)
		if err != nil || current.Files[filepath.ToSlash(rel)] != sum {
			return bad
		}
		count++
		return nil
	})
	if e != nil || count != len(current.Files) {
		return current, bad
	}
	return current, nil
}

var stableVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

func newer(next, old string) bool {
	var a, b [3]uint64
	for i, label := range []string{next, old} {
		parts := []*[3]uint64{&a, &b}[i]
		if !stableVersion.MatchString(label) {
			return false
		}
		if _, e := fmt.Sscanf(label, "v%d.%d.%d", &parts[0], &parts[1], &parts[2]); e != nil {
			return false
		}
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func installBundle(op, prefix, data string, build installedBuild, files map[string][]byte, pass []byte) error {
	prefix = filepath.Clean(prefix)
	first := op == "install"
	if !first {
		if marker, e := os.Lstat(filepath.Join(prefix, "current", installMarker)); e != nil || !marker.Mode().IsRegular() {
			return errors.New("only managed installations can be updated")
		}
	}
	if first {
		if e := os.Mkdir(prefix, 0700); e != nil {
			return e
		}
	}
	st, e := os.Lstat(prefix)
	if e != nil || !st.IsDir() || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return errors.New("use a private installation directory")
	}
	lock, e := backup.Lock(prefix)
	if e != nil {
		return e
	}
	defer lock.Close()
	current := filepath.Join(prefix, "current")
	if !first {
		orig, e := checkedInstall(current)
		if e != nil {
			return e
		}
		if op == "update" && !newer(build.Version, orig.Version) || op == "rollback" && !newer(orig.Version, build.Version) {
			return errors.New("update requires a newer stable release, rollback requires an older stable release")
		}
		a, e := filepath.EvalSymlinks(prefix)
		if e != nil {
			return e
		}
		b, e := filepath.EvalSymlinks(data)
		if e != nil {
			return e
		}
		if under(a, b) || under(b, a) {
			return errors.New("keep data and program directories separate")
		}
	}
	stage, e := os.MkdirTemp(prefix, ".stage-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(stage)
	build.Files = map[string]string{}
	for name, body := range files {
		if !filepath.IsLocal(name) {
			return errors.New("invalid package path")
		}
		target := filepath.Join(stage, filepath.FromSlash(name))
		if e = os.MkdirAll(filepath.Dir(target), 0700); e != nil {
			return e
		}
		mode := os.FileMode(0600)
		if strings.HasPrefix(name, "hometower") {
			mode = 0700
		}
		if e = writeExclusive(target, body, mode); e != nil {
			return e
		}
		build.Files[name] = fmt.Sprintf("%x", sha256.Sum256(body))
	}
	marker, e := json.Marshal(build)
	if e != nil {
		return e
	}
	if e = writeExclusive(filepath.Join(stage, installMarker), marker, 0600); e != nil {
		return e
	}
	if _, e = checkedInstall(stage); e != nil {
		return e
	}
	if first {
		return os.Rename(stage, current)
	}
	previous := filepath.Join(prefix, "previous-"+rand.Text())
	snapshot := previous + ".htb"
	return backup.BeforeUpdate(data, snapshot, pass, func() error {
		fmt.Printf("Verified pre-switch backup %s\n", snapshot)
		if e := activateBuild(stage, current, previous); e != nil {
			return e
		}
		fmt.Printf("Previous programs retained at %s\n", previous)
		return nil
	})
}

func under(parent, child string) bool {
	rel, e := filepath.Rel(parent, child)
	return e == nil && (rel == "." || filepath.IsLocal(rel))
}

// Validate before and after activation. On failure leave the prior directory
// available even if the filesystem refuses the final compensating rename.
func activateBuild(stage, current, previous string) error {
	if e := os.Rename(current, previous); e != nil {
		return e
	}
	e := os.Rename(stage, current)
	if e == nil {
		_, e = checkedInstall(current)
		if e == nil {
			return nil
		}
		if back := os.Rename(current, stage); back != nil {
			return fmt.Errorf("activation failed. Recover previous programs from %s: %w", previous, back)
		}
	}
	if back := os.Rename(previous, current); back != nil {
		return fmt.Errorf("activation failed. Recover previous programs from %s: %w", previous, back)
	}
	return fmt.Errorf("activation failed. Previous programs restored: %w", e)
}

func startupTemplate(platform, prefix, data string) (string, error) {
	for _, p := range []string{prefix, data} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.IndexFunc(p, func(c rune) bool { return c < 32 || c == 127 }) >= 0 || strings.ContainsAny(p, "\r\n\x00\"'%$&<>\t`") || platform != "windows" && strings.Contains(p, "\\") {
			return "", errors.New("use simple absolute paths without shell or XML metacharacters")
		}
	}
	exe := filepath.Join(prefix, "current", "hometowerd")
	args := "--mode local --discovery=false --addr 127.0.0.1:8080 --data-dir \"" + data + "\""
	switch platform {
	case "linux":
		return fmt.Sprintf("[Unit]\nDescription=HomeTower local console\n[Service]\nExecStart=\"%s\" %s\n[Install]\nWantedBy=default.target\n", exe, args), nil
	case "darwin":
		return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>org.hometower.local</string><key>RunAtLoad</key><true/><key>ProgramArguments</key><array><string>%s</string><string>--mode</string><string>local</string><string>--discovery=false</string><string>--addr</string><string>127.0.0.1:8080</string><string>--data-dir</string><string>%s</string></array></dict></plist>
`, exe, data), nil
	case "windows":
		return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers><LogonTrigger/></Triggers><Principals><Principal id="Owner"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings><Actions Context="Owner"><Exec><Command>%s.exe</Command><Arguments>%s</Arguments></Exec></Actions></Task>
`, exe, args), nil
	}
	return "", errors.New("unsupported platform")
}
