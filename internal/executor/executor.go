// Package executor runs the fixed, read-only inspection commands of the M2
// local mode against a managed SSH device.
//
// Three rules hold for everything in this package:
//
//   - The command string is always one of the fixed commands defined here.
//     Nothing is ever concatenated from remote data, and the only variable
//     part, a service identifier, is validated against a strict character
//     whitelist before it is used.
//   - A connection is only opened through sshclient.Dial, which refuses to
//     continue unless the remote presents the confirmed host key, and it is
//     authenticated with the per device key from the system keyring.
//   - Everything the remote prints is untrusted data: it is bounded, parsed
//     strictly and sanitized before it leaves this package.
//
// The demo engine never imports this package, so a demo instance cannot run
// a real command by construction.
package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/adbclient"
	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/policy"
	"github.com/lba0zi/hometower/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

// DiskUsageCommand is the only command disk_usage ever runs.
//
// The C locale is forced so the column header and the numbers stay in the one
// shape this package parses: on a non-English system (a zh_CN.UTF-8 desktop,
// for example) df would otherwise print a translated header row and localized
// output, and every call would fail to parse. "env LC_ALL=C <command>" works
// in POSIX sh, bash, zsh, dash and fish alike, so it needs no shell specific
// syntax.
const DiskUsageCommand = "env LC_ALL=C df -B1 -P"

// ServiceCommandPrefix is the fixed part of the only command service_health
// ever runs. The service identifier is appended after it passed the strict
// character whitelist and the preset enumeration of the device.
const ServiceCommandPrefix = "env LC_ALL=C systemctl show --no-pager --property=Id,ActiveState,UnitFileState,Description "

// MacOSDiskUsageCommand is the only command disk_usage ever runs against a
// macOS device.
//
// The BSD df of macOS has no -B1, so the sizes are read in 1024 byte blocks
// and converted to bytes by the parser. The C locale is forced for the same
// reason as on Linux, and -P keeps the single line POSIX shape.
const MacOSDiskUsageCommand = "env LC_ALL=C df -k -P"

// MacOSServiceCommandPrefix is the fixed part of the only command
// service_health ever runs against a macOS device. The service identifier is
// appended after it passed the same strict character whitelist as on Linux,
// so it can never carry a path separator or a shell metacharacter.
const MacOSServiceCommandPrefix = "env LC_ALL=C launchctl print system/"

// WindowsDiskUsageCommand is the only command disk_usage ever runs against a
// Windows device.
//
// It is a fixed PowerShell one liner: the output encoding is forced to UTF-8
// without a BOM, and one line per fixed disk carries exactly the four fields
// the parser reads. A foreach loop is used instead of a pipeline on purpose,
// so the command line holds no pipe a remote shell could ever reinterpret.
const WindowsDiskUsageCommand = "powershell -NoProfile -NonInteractive -Command \"[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); foreach ($d in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) { Write-Output ($d.DeviceID + '|' + $d.FileSystem + '|' + $d.Size + '|' + $d.FreeSpace) }\""

// WindowsServiceCommandPrefix and WindowsServiceCommandSuffix bracket the
// validated service identifier of the only command service_health ever runs
// against a Windows device.
//
// The identifier is embedded in a PowerShell single quoted string, where a
// literal quote is written as two quotes; policy.ValidService has already
// refused every character that is not [A-Za-z0-9._@-], so no quote, no space
// and no metacharacter can ever reach the filter. A service that does not
// exist prints nothing, which the parser reports as an unknown state.
const (
	WindowsServiceCommandPrefix = "powershell -NoProfile -NonInteractive -Command \"[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); $s=Get-CimInstance Win32_Service -Filter 'Name=''"
	WindowsServiceCommandSuffix = "'''; if ($null -eq $s) { exit 0 }; Write-Output ('Name=' + $s.Name); Write-Output ('State=' + $s.State); Write-Output ('StartMode=' + $s.StartMode); Write-Output ('DisplayName=' + $s.DisplayName)\""
)

// AndroidDiskUsageCommand is the only command disk_usage ever runs against an
// Android device.
//
// Toybox df on Android has no -B1, so the answer is read in 1024 byte blocks
// and converted to bytes by ParseDiskUsageKilobytes. No shell pipe or
// redirection is used.
const AndroidDiskUsageCommand = "df -k"

// AndroidServiceCommandPrefix is the fixed part of the only command
// service_health ever runs against an Android device. The package/service
// identifier is appended after it passed the strict character whitelist.
const AndroidServiceCommandPrefix = "dumpsys activity services "

// AndroidProbeCommand is the single fixed read-only command Verify and
// Reconnect run against an Android device.
const AndroidProbeCommand = "getprop ro.build.version.release && getprop ro.product.model"

// WindowsServiceCommandFor renders the fixed Windows service command for a
// validated name.
func WindowsServiceCommandFor(name string) (string, error) {
	if err := policy.ValidService(name); err != nil {
		return "", err
	}
	return WindowsServiceCommandPrefix + name + WindowsServiceCommandSuffix, nil
}

// kilobyte is the block size of the macOS df answer.
const kilobyte int64 = 1024

// Defaults of one inspection call.
const (
	DefaultTimeout   = 15 * time.Second
	DefaultMaxOutput = 128 * 1024
	// MaxDetailLen bounds the free text kept from a remote description.
	MaxDetailLen = 120
)

// Errors returned by this package.
var (
	// ErrUnparsableOutput means the remote answer did not have the expected
	// shape. The raw output is never returned to the caller.
	ErrUnparsableOutput = errors.New("executor: the remote output could not be parsed")
	// ErrInterrupted means the call was cut off before the remote answer was
	// complete, so the outcome on the managed device is unknown.
	ErrInterrupted = errors.New("executor: the call was interrupted, the remote outcome is unknown")
	// ErrUnsupportedOSFamily means no fixed read-only command exists for the
	// operating system family of the target. HomeTower never improvises one.
	ErrUnsupportedOSFamily = errors.New("executor: no fixed read-only command exists for this operating system family")
	// ErrFileUnsupported means the registered file pilot only supports Linux
	// SSH devices.
	ErrFileUnsupported = errors.New("executor: registered file reads are only supported for Linux SSH devices")
)

// ServiceCommand renders the fixed Linux service command for a validated
// name. It is kept for the callers that only ever talk to a Linux device;
// ServiceCommandFor is the platform aware form.
func ServiceCommand(name string) (string, error) {
	return ServiceCommandFor(domain.OSFamilyLinux, name)
}

// ServiceCommandFor renders the fixed service command of one OS family for a
// validated name.
//
// The name has to pass the same strict character whitelist on every platform:
// it can never contain a path separator, a space or a shell metacharacter, so
// neither systemctl nor launchctl can be pointed anywhere else.
func ServiceCommandFor(osFamily domain.OSFamily, name string) (string, error) {
	if err := policy.ValidService(name); err != nil {
		return "", err
	}
	switch osFamily {
	case "", domain.OSFamilyLinux:
		return ServiceCommandPrefix + name, nil
	case domain.OSFamilyMacOS:
		return MacOSServiceCommandPrefix + name, nil
	case domain.OSFamilyWindows:
		return WindowsServiceCommandFor(name)
	case domain.OSFamilyAndroid:
		return AndroidServiceCommandPrefix + name, nil
	default:
		return "", ErrUnsupportedOSFamily
	}
}

// targetProtocol returns the transport of a target, defaulting to ssh.
func targetProtocol(target Target) domain.DeviceProtocol {
	if target.Protocol == "" {
		return domain.ProtocolSSH
	}
	return target.Protocol
}

// targetOSFamily returns the OS family of a target, defaulting to linux for a
// caller that never set it.
func targetOSFamily(target Target) domain.OSFamily {
	if target.OSFamily == "" {
		return domain.OSFamilyLinux
	}
	return target.OSFamily
}

// Target describes one managed device connection.
type Target struct {
	SSHProfile string
	Address    string
	Port       int
	Username   string
	// OSFamily decides which fixed read-only command runs. An empty value
	// means linux, which is what every device was before macOS support.
	OSFamily domain.OSFamily
	// Protocol selects the transport. An empty value means ssh.
	Protocol domain.DeviceProtocol
	Expected sshclient.HostKey
	Signer   ssh.Signer
	// ADBIdentity and ADBExpected are the per-device ADB credential and the
	// confirmed Android endpoint binding.
	ADBIdentity *adbclient.Identity
	ADBExpected adbclient.HostKey
}

// Hooks lets a caller observe a running call.
type Hooks struct {
	// OnConn is called once the authenticated connection exists and before
	// the command runs. A caller that has to be able to cut a running call
	// off stores the closer here. It works for both SSH and ADB.
	OnConn func(io.Closer)
}

// Options configures an Executor.
type Options struct {
	Timeout   time.Duration
	MaxOutput int
	// Dial overrides the SSH transport. It exists for tests; the default is
	// sshclient.Dial, which enforces the pinned host key.
	Dial func(ctx context.Context, cfg sshclient.Config) (*sshclient.Conn, error)
	// DialADBTLS and DialADBTCP override the ADB transport for tests.
	DialADBTLS func(ctx context.Context, cfg adbclient.Config) (*adbclient.Conn, error)
	DialADBTCP func(ctx context.Context, cfg adbclient.Config) (*adbclient.Conn, error)
}

// Executor runs the fixed inspection commands.
type Executor struct {
	timeout   time.Duration
	maxOutput int
	dial      func(ctx context.Context, cfg sshclient.Config) (*sshclient.Conn, error)
	dialTLS   func(ctx context.Context, cfg adbclient.Config) (*adbclient.Conn, error)
	dialTCP   func(ctx context.Context, cfg adbclient.Config) (*adbclient.Conn, error)
}

// New builds an executor.
func New(opts Options) *Executor {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxOutput := opts.MaxOutput
	if maxOutput <= 0 {
		maxOutput = DefaultMaxOutput
	}
	dial := opts.Dial
	if dial == nil {
		dial = sshclient.Dial
	}
	dialTLS := opts.DialADBTLS
	if dialTLS == nil {
		dialTLS = adbclient.DialTLS
	}
	dialTCP := opts.DialADBTCP
	if dialTCP == nil {
		dialTCP = adbclient.DialTCP
	}
	return &Executor{
		timeout: timeout, maxOutput: maxOutput,
		dial: dial, dialTLS: dialTLS, dialTCP: dialTCP,
	}
}

// Timeout returns the per call timeout.
func (e *Executor) Timeout() time.Duration { return e.timeout }

func (e *Executor) run(ctx context.Context, target Target, command string, hooks Hooks) ([]byte, error) {
	if !domain.ValidSSHProfile(target.SSHProfile, targetOSFamily(target), targetProtocol(target), target.Username) {
		return nil, ErrUnsupportedOSFamily
	}
	callCtx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	if protocol := targetProtocol(target); protocol == domain.ProtocolADBTLS || protocol == domain.ProtocolADBTCP {
		return e.runADB(callCtx, ctx, target, protocol, command, hooks)
	}

	expected := target.Expected
	conn, err := e.dial(callCtx, sshclient.Config{
		Address:  target.Address,
		Port:     target.Port,
		Username: target.Username,
		Signer:   target.Signer,
		Expected: &expected,
		Timeout:  e.timeout,
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if hooks.OnConn != nil {
		hooks.OnConn(conn)
	}

	if target.SSHProfile == domain.SSHProfileOpenWrt && !conn.IsDropbear() {
		return nil, sshclient.ErrNotDropbear
	}
	out, err := conn.RunLimited(callCtx, command, nil, e.maxOutput)
	if err != nil {
		if callCtx.Err() != nil || ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %v", ErrInterrupted, err)
		}
		return nil, err
	}
	return out, nil
}

func (e *Executor) runADB(callCtx, parent context.Context, target Target, protocol domain.DeviceProtocol, command string, hooks Hooks) ([]byte, error) {
	if target.ADBIdentity == nil {
		return nil, adbclient.ErrNoIdentity
	}
	expected := target.ADBExpected
	cfg := adbclient.Config{
		Address:  target.Address,
		Port:     target.Port,
		Identity: target.ADBIdentity,
		Expected: &expected,
		Timeout:  e.timeout,
	}
	dial := e.dialTLS
	if protocol == domain.ProtocolADBTCP {
		dial = e.dialTCP
	}
	conn, err := dial(callCtx, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if hooks.OnConn != nil {
		hooks.OnConn(conn)
	}
	out, err := conn.RunLimited(callCtx, command, e.maxOutput)
	if err != nil {
		if callCtx.Err() != nil || parent.Err() != nil || errors.Is(err, adbclient.ErrInterrupted) {
			return nil, fmt.Errorf("%w: %v", ErrInterrupted, err)
		}
		return nil, err
	}
	return out, nil
}

// DiskUsage runs the fixed df command and returns every parsed volume.
//
// The whitelist filtering is the caller's job: this package only parses.
func (e *Executor) DiskUsage(ctx context.Context, target Target, hooks Hooks) ([]domain.Volume, error) {
	command := DiskUsageCommand
	parse := ParseDiskUsage
	switch targetOSFamily(target) {
	case domain.OSFamilyLinux:
		if target.SSHProfile == domain.SSHProfileOpenWrt {
			command = "LC_ALL=C df -kP"
			parse = ParseDiskUsageKilobytes
		}
	case domain.OSFamilyMacOS:
		command = MacOSDiskUsageCommand
		parse = ParseDiskUsageKilobytes
	case domain.OSFamilyWindows:
		command = WindowsDiskUsageCommand
		parse = ParseWindowsDiskUsage
	case domain.OSFamilyAndroid:
		command = AndroidDiskUsageCommand
		parse = ParseDiskUsageKilobytes
	default:
		return nil, ErrUnsupportedOSFamily
	}
	out, err := e.run(ctx, target, command, hooks)
	if err != nil {
		return nil, err
	}
	return parse(out)
}

// ServiceHealth runs the fixed service status command for a name that is
// already validated and enumerated.
func (e *Executor) ServiceHealth(ctx context.Context, target Target, service string, hooks Hooks) (domain.Service, error) {
	family := targetOSFamily(target)
	command, err := ServiceCommandFor(family, service)
	if err == nil && target.SSHProfile == domain.SSHProfileOpenWrt {
		command, err = openWrtServiceCommand(service)
	}
	if err != nil {
		return domain.Service{}, err
	}
	out, err := e.run(ctx, target, command, hooks)
	if err != nil {
		return domain.Service{}, err
	}
	if target.SSHProfile == domain.SSHProfileOpenWrt {
		return parseOpenWrtService(out, service)
	}
	switch family {
	case domain.OSFamilyMacOS:
		return ParseLaunchdService(out, service)
	case domain.OSFamilyWindows:
		return ParseWindowsService(out, service)
	case domain.OSFamilyAndroid:
		return ParseAndroidService(out, service)
	default:
		return ParseService(out, service)
	}
}

// ReadRegisteredFile reads one owner-registered small text file through the
// fixed POSIX helper over a pinned SSH connection. Only Linux SSH devices are
// eligible; the path was validated by the gate before this call.
func (e *Executor) ReadRegisteredFile(ctx context.Context, target Target, path string, maxBytes int, hooks Hooks) (sshclient.FileSnapshot, error) {
	if targetOSFamily(target) != domain.OSFamilyLinux || targetProtocol(target) != domain.ProtocolSSH {
		return sshclient.FileSnapshot{}, ErrFileUnsupported
	}
	callCtx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	expected := target.Expected
	conn, err := e.dial(callCtx, sshclient.Config{
		Address:  target.Address,
		Port:     target.Port,
		Username: target.Username,
		Signer:   target.Signer,
		Expected: &expected,
		Timeout:  e.timeout,
	})
	if err != nil {
		return sshclient.FileSnapshot{}, err
	}
	defer conn.Close()
	if hooks.OnConn != nil {
		hooks.OnConn(conn)
	}
	snapshot, err := conn.ReadTextFile(callCtx, path, maxBytes)
	if err != nil {
		if callCtx.Err() != nil || ctx.Err() != nil {
			return sshclient.FileSnapshot{}, fmt.Errorf("%w: %v", ErrInterrupted, err)
		}
		return sshclient.FileSnapshot{}, err
	}
	return snapshot, nil
}

// ParseDiskUsage parses the POSIX output of "df -B1 -P".
//
// Every field that comes from the remote is sanitized, because a device is
// never trusted to print honest labels.
func ParseDiskUsage(out []byte) ([]domain.Volume, error) {
	return parseDiskUsage(out, 1)
}

// ParseDiskUsageKilobytes parses the POSIX output of the macOS "df -k -P"
// command and converts the 1024 byte blocks into bytes.
//
// Everything else is identical to ParseDiskUsage: the same strict parsing, the
// same tolerance for a localized header on the first line and the same
// acceptance of a "-" capacity column.
func ParseDiskUsageKilobytes(out []byte) ([]domain.Volume, error) {
	return parseDiskUsage(out, kilobyte)
}

// parseDiskUsage parses the POSIX df shape and scales the two size columns.
func parseDiskUsage(out []byte, scale int64) ([]domain.Volume, error) {
	volumes := make([]domain.Volume, 0, 8)
	lines := bytes.Split(out, []byte("\n"))
	for index, line := range lines {
		text := strings.TrimSpace(string(line))
		if text == "" {
			continue
		}
		fields := strings.Fields(text)
		if index == 0 && isDiskUsageHeader(text, fields) {
			continue
		}
		if len(fields) < 6 {
			continue
		}
		total, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return nil, ErrUnparsableOutput
		}
		used, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			return nil, ErrUnparsableOutput
		}
		if scale > 1 && (total > math.MaxInt64/scale || used > math.MaxInt64/scale) {
			return nil, ErrUnparsableOutput
		}
		total *= scale
		used *= scale
		// POSIX df prints "-" in the capacity column for a zero sized mount,
		// which is what a FUSE, portal or other pseudo mount reports and is
		// common on a desktop. That is a valid answer and reads as 0 percent
		// used; any other value that is not a number is still refused.
		percent := 0
		if capacity := fields[4]; capacity != "-" {
			parsed, err := strconv.Atoi(strings.TrimSuffix(capacity, "%"))
			if err != nil {
				return nil, ErrUnparsableOutput
			}
			percent = parsed
		}
		if percent < 0 {
			percent = 0
		}
		if percent > 100 {
			percent = 100
		}
		mount := strings.Join(fields[5:], " ")
		mountLabel := mount
		// A mount point that has the exact shape of an operator whitelist
		// entry is kept verbatim so the gate can match the preset whitelist
		// before it projects the label; any other remote label is sanitized
		// and bounded right here.
		if err := policy.ValidMount(strings.TrimSpace(mount)); err != nil {
			mountLabel = safeText(mount, MaxDetailLen)
		}
		volumes = append(volumes, domain.Volume{
			Mount:       mountLabel,
			Filesystem:  safeText(fields[0], MaxDetailLen),
			TotalBytes:  total,
			UsedBytes:   used,
			UsedPercent: percent,
		})
	}
	if len(volumes) == 0 {
		return nil, ErrUnparsableOutput
	}
	return volumes, nil
}

// isDiskUsageHeader reports whether the very first line is the column header
// of df rather than a data row.
//
// The C locale is forced for the command, so the header normally starts with
// "Filesystem". A device that ignores it, or an older remote df, may still
// print a localized header, so a first line whose size columns are both not
// base 10 integers is treated as a header too. A real data row always carries
// numeric sizes, which is why this never swallows a volume.
func isDiskUsageHeader(text string, fields []string) bool {
	if strings.HasPrefix(text, "Filesystem") {
		return true
	}
	if len(fields) < 3 {
		return true
	}
	_, totalErr := strconv.ParseInt(fields[1], 10, 64)
	_, usedErr := strconv.ParseInt(fields[2], 10, 64)
	return totalErr != nil && usedErr != nil
}

// knownStates is the closed set of states reported for a service. Anything
// else is reported as unknown rather than echoed.
var knownStates = map[string]bool{
	"active":       true,
	"inactive":     true,
	"failed":       true,
	"activating":   true,
	"deactivating": true,
	"reloading":    true,
}

// ParseService parses the key=value output of the fixed systemctl show
// command and returns only the bounded fields of the contract.
func ParseService(out []byte, requested string) (domain.Service, error) {
	values := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		text := strings.TrimSpace(line)
		if text == "" {
			continue
		}
		key, value, found := strings.Cut(text, "=")
		if !found {
			continue
		}
		values[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	state := values["ActiveState"]
	if !knownStates[state] {
		state = "unknown"
	}
	unitFileState := values["UnitFileState"]
	enabled := unitFileState == "enabled" || unitFileState == "enabled-runtime"
	name := requested
	if id := values["Id"]; id != "" && strings.TrimSuffix(id, ".service") == requested {
		name = requested
	}
	return domain.Service{
		Name:    safeText(name, MaxDetailLen),
		State:   state,
		Enabled: enabled,
		Detail:  safeText(values["Description"], MaxDetailLen),
	}, nil
}

// launchdStates maps the state launchctl prints to the closed set of the
// contract. Anything else is reported as unknown rather than echoed.
var launchdStates = map[string]string{
	"running":     "active",
	"not running": "inactive",
	"waiting":     "inactive",
}

// ParseLaunchdService parses the output of "launchctl print system/<label>"
// and returns only the bounded fields of the contract.
//
// The output is untrusted remote text: every value is sanitized and bounded
// before it leaves this package, and a state HomeTower does not know is
// reported as unknown.
func ParseLaunchdService(out []byte, requested string) (domain.Service, error) {
	values := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		text := strings.TrimSpace(line)
		if text == "" {
			continue
		}
		key, value, found := strings.Cut(text, "=")
		if !found {
			continue
		}
		values[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}

	state, known := launchdStates[strings.ToLower(values["state"])]
	if !known {
		state = "unknown"
	}

	// launchctl prints "disabled = true|false" for a service that carries a
	// disabled key. A service without the key is loaded, so it is enabled
	// exactly when it is running.
	enabled := state == "active"
	if disabled, present := values["disabled"]; present {
		switch strings.ToLower(disabled) {
		case "false":
			enabled = true
		case "true":
			enabled = false
		}
	}

	return domain.Service{
		Name:    safeText(requested, MaxDetailLen),
		State:   state,
		Enabled: enabled,
		Detail:  safeText(values["path"], MaxDetailLen),
	}, nil
}

// ParseWindowsDiskUsage parses the answer of the fixed Windows disk command.
//
// Every line is "DeviceID|FileSystem|Size|FreeSpace". A line of another shape,
// or a size that is not a base 10 integer, is refused instead of guessed: the
// remote is never trusted to print an honest label, and the raw output never
// leaves this package.
func ParseWindowsDiskUsage(out []byte) ([]domain.Volume, error) {
	volumes := make([]domain.Volume, 0, 8)
	for _, line := range strings.Split(string(out), "\n") {
		text := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if text == "" {
			continue
		}
		fields := strings.Split(text, "|")
		if len(fields) != 4 {
			return nil, ErrUnparsableOutput
		}
		size, err := strconv.ParseInt(strings.TrimSpace(fields[2]), 10, 64)
		if err != nil || size < 0 {
			return nil, ErrUnparsableOutput
		}
		free, err := strconv.ParseInt(strings.TrimSpace(fields[3]), 10, 64)
		if err != nil || free < 0 {
			return nil, ErrUnparsableOutput
		}
		used := size - free
		if used < 0 {
			used = 0
		}
		// A device that reports a zero size is a valid answer, not an error:
		// it simply has no used percentage.
		percent := 0
		if size > 0 {
			percent = int(float64(used) / float64(size) * 100)
		}
		if percent < 0 {
			percent = 0
		}
		if percent > 100 {
			percent = 100
		}
		volumes = append(volumes, domain.Volume{
			Mount:       safeText(strings.TrimSpace(fields[0]), MaxDetailLen),
			Filesystem:  safeText(strings.TrimSpace(fields[1]), MaxDetailLen),
			TotalBytes:  size,
			UsedBytes:   used,
			UsedPercent: percent,
		})
	}
	if len(volumes) == 0 {
		return nil, ErrUnparsableOutput
	}
	return volumes, nil
}

// windowsServiceStates maps the state a Windows service reports to the closed
// set of the contract. Anything else is reported as unknown rather than
// echoed.
var windowsServiceStates = map[string]string{
	"running":       "active",
	"stopped":       "inactive",
	"start pending": "activating",
	"stop pending":  "deactivating",
}

// ParseWindowsService parses the answer of the fixed Windows service command
// and returns only the bounded fields of the contract.
func ParseWindowsService(out []byte, requested string) (domain.Service, error) {
	values := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		text := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if text == "" {
			continue
		}
		key, value, found := strings.Cut(text, "=")
		if !found {
			continue
		}
		values[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}

	state, known := windowsServiceStates[strings.ToLower(values["State"])]
	if !known {
		state = "unknown"
	}
	// A Windows service is enabled exactly when it starts automatically.
	enabled := strings.EqualFold(values["StartMode"], "auto")

	return domain.Service{
		Name:    safeText(requested, MaxDetailLen),
		State:   state,
		Enabled: enabled,
		Detail:  safeText(values["DisplayName"], MaxDetailLen),
	}, nil
}

// ParseAndroidService parses the bounded output of the fixed
// "dumpsys activity services <name>" command.
//
// Android has no unit enabled flag analogous to systemd. A matching
// ServiceRecord that carries an active process (app=ProcessRecord{...},
// isForeground=true or createdFromFg) reports active/enabled, a record
// without one (or the literal "(nothing)" answer) reports inactive, and any
// unrecognized or error output reports unknown. Detail is always sanitized
// and bounded.
func ParseAndroidService(out []byte, requested string) (domain.Service, error) {
	const scanLimit = 256 * 1024
	if len(out) > scanLimit {
		out = out[:scanLimit]
	}
	text := string(out)
	lines := strings.Split(text, "\n")

	var recordBlocks [][]string
	var current []string
	inRecord := false
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if strings.Contains(line, "ServiceRecord") {
			if inRecord {
				recordBlocks = append(recordBlocks, current)
			}
			current = nil
			inRecord = true
		}
		if inRecord {
			current = append(current, line)
		}
	}
	if inRecord {
		recordBlocks = append(recordBlocks, current)
	}

	for _, block := range recordBlocks {
		joined := strings.Join(block, "\n")
		if requested != "" && !strings.Contains(joined, requested) {
			continue
		}
		detail := ""
		if len(block) > 0 {
			detail = block[0]
		}
		active := false
		for _, line := range block {
			switch {
			case strings.Contains(line, "app=ProcessRecord{"):
				active = true
			case strings.Contains(line, "isForeground=true"):
				active = true
			case strings.Contains(line, "createdFromFg") && !strings.Contains(line, "createdFromFg=false"):
				active = true
			}
		}
		state := "inactive"
		if active {
			state = "active"
		}
		return domain.Service{
			Name:    safeText(requested, MaxDetailLen),
			State:   state,
			Enabled: active,
			Detail:  safeText(detail, MaxDetailLen),
		}, nil
	}

	if strings.Contains(text, "(nothing)") {
		return domain.Service{
			Name:    safeText(requested, MaxDetailLen),
			State:   "inactive",
			Enabled: false,
			Detail:  safeText("(nothing)", MaxDetailLen),
		}, nil
	}

	detail := ""
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line != "" {
			detail = line
			break
		}
	}
	return domain.Service{
		Name:    safeText(requested, MaxDetailLen),
		State:   "unknown",
		Enabled: false,
		Detail:  safeText(detail, MaxDetailLen),
	}, nil
}

// safeText sanitizes and truncates any string that came from a remote.
func safeText(value string, limit int) string {
	cleaned := audit.SanitizeText(value)
	if limit > 0 && len(cleaned) > limit {
		cleaned = cleaned[:limit]
	}
	return cleaned
}

// ApplyRegisteredFile rechecks the decision after dialing and verifies on
// the same pinned connection. Any ambiguous response stays indeterminate.
func (e *Executor) ApplyRegisteredFile(ctx context.Context, target Target, file domain.RegisteredFile, base string, content []byte, hooks Hooks, ready func() bool) (sshclient.FileSnapshot, error) {
	if targetOSFamily(target) != domain.OSFamilyLinux || targetProtocol(target) != domain.ProtocolSSH {
		return sshclient.FileSnapshot{}, ErrFileUnsupported
	}
	callCtx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	expected := target.Expected
	conn, err := e.dial(callCtx, sshclient.Config{
		Address:  target.Address,
		Port:     target.Port,
		Username: target.Username,
		Signer:   target.Signer,
		Expected: &expected,
		Timeout:  e.timeout,
	})
	if err != nil {
		return sshclient.FileSnapshot{}, err
	}
	defer conn.Close()
	if hooks.OnConn != nil {
		hooks.OnConn(conn)
	}

	if !file.AllowChange || callCtx.Err() != nil || !ready() {
		return sshclient.FileSnapshot{}, sshclient.ErrFileWriteInvalid
	}
	if _, err := conn.WriteTextFile(callCtx, file.Path, base, content, file.Ref); err != nil {
		return sshclient.FileSnapshot{}, err
	}
	return conn.ReadTextFile(callCtx, file.Path, domain.MaxRegisteredFileBytes)
}

// Inspect only the allowlisted procd service. Filter on the appliance:
// raw ubus output can contain arguments and environment variables.
// Do not source or execute service scripts as root.
func openWrtServiceCommand(name string) (string, error) {
	if err := policy.ValidService(name); err != nil {
		return "", err
	}
	return `command -v jsonfilter >/dev/null || exit 1; ` +
		`data=$(ubus call service list '{"name":"` + name + `"}') || exit 1; ` +
		`enabled=0; for f in /etc/rc.d/S[0-9][0-9]` + name + `; do [ ! -L "$f" ] || enabled=1; done; ` +
		`echo "$enabled"; printf '%s\n' "$data" | jsonfilter -e '@["` + name + `"].instances[*].running'`, nil
}

func parseOpenWrtService(out []byte, name string) (domain.Service, error) {
	fields := strings.Fields(string(out))
	if len(fields) == 0 || (fields[0] != "0" && fields[0] != "1") {
		return domain.Service{}, ErrUnparsableOutput
	}
	state := "unknown"
	for _, field := range fields[1:] {
		switch field {
		case "true":
			state = "active"
		case "false":
			if state != "active" {
				state = "inactive"
			}
		default:
			return domain.Service{}, ErrUnparsableOutput
		}
	}
	return domain.Service{Name: safeText(name, MaxDetailLen), State: state, Enabled: fields[0] == "1", Detail: "procd"}, nil
}
