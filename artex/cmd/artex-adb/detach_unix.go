//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// detach puts the long-lived broker in its own session so it survives the
// short-lived adb shim and is reparented to the container init.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
