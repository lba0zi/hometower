package onboarding

import (
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/sshkey"
)

func windowsTestDevice(t *testing.T) domain.OnboardDevice {
	t.Helper()
	pair, err := sshkey.Generate()
	if err != nil {
		t.Fatalf("generate a device key: %v", err)
	}
	return domain.OnboardDevice{
		ID:         "dev-windows-1",
		OSFamily:   domain.OSFamilyWindows,
		Protocol:   domain.ProtocolSSH,
		PublicKey:  sshkey.PublicKeyLine(pair.Public),
		KeyComment: sshkey.Comment("dev-windows-1"),
	}
}

func TestResolvePlatformAcceptsWindowsOverSSH(t *testing.T) {
	family, transport, err := resolvePlatform("windows", "ssh")
	if err != nil {
		t.Fatalf("windows over ssh must be accepted: %v", err)
	}
	if family != domain.OSFamilyWindows || transport != domain.ProtocolSSH {
		t.Fatalf("unexpected platform: %s %s", family, transport)
	}

	// An empty protocol still means ssh, and the input is case insensitive.
	family, transport, err = resolvePlatform(" Windows ", "")
	if err != nil || family != domain.OSFamilyWindows || transport != domain.ProtocolSSH {
		t.Fatalf("a Windows device must default to ssh, got %s %s (%v)", family, transport, err)
	}

	// A Windows device over ADB, and Android over SSH, stay refused.
	for _, testCase := range []struct{ family, protocol string }{
		{"windows", "adb-tcp"},
		{"windows", "adb-tls"},
		{"android", "ssh"},
		{"plan9", "ssh"},
	} {
		if _, _, err := resolvePlatform(testCase.family, testCase.protocol); err == nil {
			t.Fatalf("%s over %s must stay refused", testCase.family, testCase.protocol)
		}
	}
}

func TestWindowsWizardExplainsTheAdministratorsTrap(t *testing.T) {
	device := windowsTestDevice(t)
	wizard, err := wizardFor(device)
	if err != nil {
		t.Fatalf("wizard: %v", err)
	}
	if wizard.OSFamily != string(domain.OSFamilyWindows) || wizard.Protocol != string(domain.ProtocolSSH) {
		t.Fatalf("the guide must state the platform: %+v", wizard)
	}
	for _, needle := range []string{"OpenSSH Server", "administrators_authorized_keys", "NOT a member of the Administrators group"} {
		if !strings.Contains(wizard.SetupHint, needle) {
			t.Fatalf("the setup hint must mention %q: %q", needle, wizard.SetupHint)
		}
	}
}

func TestWindowsInstallCommandIsOneFixedPowerShellLine(t *testing.T) {
	device := windowsTestDevice(t)
	wizard, err := wizardFor(device)
	if err != nil {
		t.Fatalf("wizard: %v", err)
	}
	install := wizard.InstallCommand

	if !strings.HasPrefix(install, "powershell -NoProfile -NonInteractive -Command ") {
		t.Fatalf("the install command must be a fixed PowerShell one liner: %q", install)
	}
	for _, needle := range []string{
		"Join-Path $env:USERPROFILE '.ssh'",
		"AppendAllText",
		"New-Object System.Text.UTF8Encoding($false)",
		"icacls",
		"/inheritance:r",
		"'SYSTEM:(F)'",
		wizard.AuthorizedKeyLine,
	} {
		if !strings.Contains(install, needle) {
			t.Fatalf("the install command must contain %q: %q", needle, install)
		}
	}
	// A pipe would be a shell metacharacter a remote shell could reinterpret,
	// so the command is built without one.
	if strings.Contains(install, "|") {
		t.Fatalf("the install command must hold no pipe: %q", install)
	}
	if strings.Contains(install, "\n") {
		t.Fatalf("the install command must be one line: %q", install)
	}
}

func TestWindowsRemovalCommandReplacesTheFileAtomically(t *testing.T) {
	device := windowsTestDevice(t)
	wizard, err := wizardFor(device)
	if err != nil {
		t.Fatalf("wizard: %v", err)
	}
	removal := wizard.RemovalCommand

	for _, needle := range []string{
		"ReadAllLines",
		".hometower-ak.",
		"WriteAllText",
		"Move-Item -LiteralPath $tmp -Destination $p -Force",
		wizard.AuthorizedKeyLine,
	} {
		if !strings.Contains(removal, needle) {
			t.Fatalf("the removal command must contain %q: %q", needle, removal)
		}
	}
	if strings.Contains(removal, "|") {
		t.Fatalf("the removal command must hold no pipe: %q", removal)
	}
}

func TestWindowsWizardRefusesAKeyLineWithAControlCharacter(t *testing.T) {
	device := windowsTestDevice(t)
	// A line that cannot be parsed is the only case where the stored value is
	// used as it is; it must never carry a control character into a command.
	device.PublicKey = "not-a-key" + "\n" + "rm -rf /"

	if _, err := wizardFor(device); err == nil {
		t.Fatal("a key line with a control character must never be rendered into a command")
	}
}

func TestLinuxAndMacOSGuidesStayUnchanged(t *testing.T) {
	device := windowsTestDevice(t)

	device.OSFamily = domain.OSFamilyLinux
	linux, err := wizardFor(device)
	if err != nil {
		t.Fatalf("linux wizard: %v", err)
	}
	if linux.SetupHint != "" || !strings.HasPrefix(linux.InstallCommand, "install -d -m 700 ~/.ssh") {
		t.Fatalf("the Linux guide must stay as it was: %+v", linux)
	}

	device.OSFamily = domain.OSFamilyMacOS
	macOS, err := wizardFor(device)
	if err != nil {
		t.Fatalf("macos wizard: %v", err)
	}
	if macOS.SetupHint != macOSSetupHint || !strings.HasPrefix(macOS.InstallCommand, "install -d -m 700 ~/.ssh") {
		t.Fatalf("the macOS guide must stay as it was: %+v", macOS)
	}
}

func TestProbeCommandIsSelectedByFamily(t *testing.T) {
	windows := windowsTestDevice(t)
	if got := probeCommandFor(windows); got != windowsProbeCommand {
		t.Fatalf("a Windows device must be probed with the fixed PowerShell command, got %q", got)
	}
	if !strings.Contains(windowsProbeCommand, "Win32_OperatingSystem") || !strings.Contains(windowsProbeCommand, "OutputEncoding") {
		t.Fatalf("the Windows probe must be fixed and read only: %q", windowsProbeCommand)
	}

	windows.OSFamily = domain.OSFamilyLinux
	if got := probeCommandFor(windows); got != probeCommand {
		t.Fatalf("a Linux device must keep the uname probe, got %q", got)
	}
	windows.OSFamily = ""
	if got := probeCommandFor(windows); got != probeCommand {
		t.Fatalf("an unstated family must keep the uname probe, got %q", got)
	}
}

func TestOSFamilyIsDetectedFromTheProbeAnswer(t *testing.T) {
	family, ok := osFamilyFromUname("Windows 10.0.20348 AMD64")
	if !ok || family != domain.OSFamilyWindows {
		t.Fatalf("a Windows probe answer must be recognized, got %s %v", family, ok)
	}
	if family, ok := osFamilyFromUname("Linux 6.0.0 x86_64"); !ok || family != domain.OSFamilyLinux {
		t.Fatalf("a Linux probe answer must stay recognized, got %s %v", family, ok)
	}
	if family, ok := osFamilyFromUname("Darwin 24.3.0 arm64"); !ok || family != domain.OSFamilyMacOS {
		t.Fatalf("a macOS probe answer must stay recognized, got %s %v", family, ok)
	}
	if _, ok := osFamilyFromUname("Plan9 4.0"); ok {
		t.Fatal("an unknown probe answer must never be guessed")
	}
}

func TestPowerShellSingleQuoting(t *testing.T) {
	quoted, err := psSingleQuoted("plain")
	if err != nil || quoted != "'plain'" {
		t.Fatalf("unexpected quoting: %q (%v)", quoted, err)
	}
	quoted, err = psSingleQuoted("it's")
	if err != nil || quoted != "'it''s'" {
		t.Fatalf("a quote must be doubled: %q (%v)", quoted, err)
	}
	for _, value := range []string{"", "   ", "a\nb", "a\rb", "a\x00b"} {
		if _, err := psSingleQuoted(value); err == nil {
			t.Fatalf("%q must be refused", value)
		}
	}
}
