//go:build !windows

package discovery

import "os/exec"

// configureCommand is a no-op outside Windows, where helper processes have no
// console window to hide.
func configureCommand(*exec.Cmd) {}
