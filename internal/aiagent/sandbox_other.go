//go:build !unix

package aiagent

import (
	"errors"
	"os/exec"
)

// dropPrivileges has no portable form here, so a root AutoAR refuses to run
// agent commands at all rather than run them as root.
func dropPrivileges(*exec.Cmd, uint32, uint32) error {
	return errors.New("sandbox: cannot drop root on this platform")
}

// killTree has no portable form here: only the shell itself is killed.
func killTree(*exec.Cmd) {}
