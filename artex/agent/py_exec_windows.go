package agent

import (
	"errors"
	"os"
)

// Python on Windows cannot receive the descriptor of an output.
func startPyProc([]string, string, []string, *os.File) (*pyProc, error) {
	return nil, errors.New("py_exec needs Linux, macOS or the sandbox; use Bash")
}

func (p *pyProc) send([]byte, *os.File) error {
	return errors.New("py_exec needs Linux, macOS or the sandbox; use Bash")
}

func killGroup(int) {}
