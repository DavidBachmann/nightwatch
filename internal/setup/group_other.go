//go:build !unix

package setup

import "os/exec"

func ownGroup(*exec.Cmd) {}
