//go:build unix

package aiagent

import (
	"os/exec"
	"syscall"
)

// dropPrivileges makes cmd start as uid:gid with no supplementary groups, so
// it keeps none of root's, the Docker socket's group included.
func dropPrivileges(cmd *exec.Cmd, uid, gid uint32) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}},
	}
	return nil
}
