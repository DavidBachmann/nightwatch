//go:build unix

package setup

import (
	"os/exec"
	"syscall"
)

// ownGroup keeps a Ctrl-C in the terminal away from cmd. Nightwatch gets it
// and stops cmd after its last request.
func ownGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }
