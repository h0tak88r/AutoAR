//go:build unix

package aiagent

import (
	"errors"
	"os"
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

// killTree puts cmd in its own process group and kills the whole group when
// its context ends: killing only the shell would leave a running curl or nmap
// behind.
func killTree(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
