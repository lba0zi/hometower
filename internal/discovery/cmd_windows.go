//go:build windows

package discovery

import (
	"os/exec"
	"syscall"
)

// configureCommand hides the console window of a helper process. hometowerd
// may run without a visible console on Windows, and spawning arp.exe without
// HideWindow would flash a black window on the user's screen every scan.
func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}
