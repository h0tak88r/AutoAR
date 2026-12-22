// Command artex-adb is the adb client shim installed as /usr/local/bin/adb in
// the sandboxed worker and REA MCP images. It starts the task-scoped
// artex-adb-broker on loopback when needed, points ADB_SERVER_SOCKET at that
// broker, and executes the pinned real adb client. The worker never talks to
// the configured ADB endpoint directly; the broker tunnels every connection
// through the task's SOCKS5 egress proxy.
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	brokerListen = "127.0.0.1:5037"
	brokerBin    = "/usr/local/bin/artex-adb-broker"
	realADBBin   = "/usr/local/lib/artex-adb/adb.real"
	stateDir     = "/tmp/artex-adb"
)

func main() {
	args := os.Args[1:]
	endpoint := strings.TrimSpace(os.Getenv("ARTEX_ADB_ENDPOINT"))
	if endpoint == "" {
		switch {
		case len(args) == 0 || isInfoCommand(args):
			os.Exit(runReal(args, false, ""))
		case args[0] == "devices":
			fmt.Print("List of devices attached\n")
			os.Exit(0)
		default:
			fmt.Fprintln(os.Stderr, "adb: no Android device endpoint is configured for this task (ARTEX_ADB_ENDPOINT is unset)")
			os.Exit(1)
		}
	}
	if len(args) > 0 && isInfoCommand(args) {
		os.Exit(runReal(args, false, ""))
	}
	serial := strings.TrimSpace(os.Getenv("ARTEX_ADB_SERIAL"))
	if !validSerial(serial) {
		fmt.Fprintln(os.Stderr, "adb: ARTEX_ADB_SERIAL is not configured for this task")
		os.Exit(1)
	}
	proxy := firstEnv("ARTEX_ADB_PROXY", "ALL_PROXY", "all_proxy")
	if proxy == "" {
		fmt.Fprintln(os.Stderr, "adb: no SOCKS5 proxy is configured for this task (ARTEX_ADB_PROXY or ALL_PROXY)")
		os.Exit(1)
	}
	if err := ensureBroker(endpoint, proxy, serial); err != nil {
		fmt.Fprintln(os.Stderr, "adb:", err)
		os.Exit(1)
	}
	os.Exit(runReal(args, true, serial))
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func validSerial(serial string) bool {
	if serial == "" || len(serial) > 128 {
		return false
	}
	for i := 0; i < len(serial); i++ {
		c := serial[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '.', '_', '-', ':':
			continue
		default:
			return false
		}
	}
	return true
}

func isInfoCommand(args []string) bool {
	if len(args) == 0 {
		return true
	}
	switch args[0] {
	case "version", "--version", "help", "-h", "--help":
		return true
	}
	return false
}

func ensureBroker(endpoint, proxy, serial string) error {
	if portListening(brokerListen) {
		return nil
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", stateDir, err)
	}
	logPath := filepath.Join(stateDir, "broker.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open broker log: %w", err)
	}
	cmd := exec.Command(brokerBin,
		"-listen", brokerListen,
		"-endpoint", endpoint,
		"-proxy", proxy,
		"-serial", serial,
	)
	cmd.Env = os.Environ()
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	detach(cmd)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("start ADB broker: %w", err)
	}
	_ = logFile.Close()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	return waitForBroker(brokerListen, exited, 10*time.Second, logPath)
}

func waitForBroker(listenAddr string, exited <-chan error, timeout time.Duration, logPath string) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			if portListening(listenAddr) {
				return nil
			}
			return fmt.Errorf("ADB broker exited before listening: %v%s", err, logTail(logPath))
		default:
		}
		if portListening(listenAddr) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("ADB broker did not start%s", logTail(logPath))
}

func portListening(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func logTail(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	const max = 2048
	if info, err := f.Stat(); err == nil && info.Size() > max {
		_, _ = f.Seek(-max, io.SeekEnd)
	}
	raw, err := io.ReadAll(io.LimitReader(f, max))
	if err != nil || len(raw) == 0 {
		return ""
	}
	return ": " + strings.TrimSpace(string(raw))
}

func runReal(args []string, withBroker bool, serial string) int {
	if _, err := os.Stat(realADBBin); err != nil {
		fmt.Fprintln(os.Stderr, "adb: the bundled adb client is unavailable for this image architecture")
		return 1
	}
	cmd := exec.Command(realADBBin, args...)
	cmd.Env = realADBEnv(os.Environ(), withBroker, serial)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if code := exitErr.ExitCode(); code >= 0 {
			return code
		}
		return 1
	}
	fmt.Fprintln(os.Stderr, "adb:", err)
	return 1
}

func realADBEnv(base []string, withBroker bool, serial string) []string {
	env := append([]string(nil), base...)
	if withBroker {
		env = setEnv(env, "ADB_SERVER_SOCKET", "tcp:"+brokerListen)
		if serial != "" {
			env = setEnv(env, "ANDROID_SERIAL", serial)
		}
	}
	return env
}

func setEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+value)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+value)
	}
	return out
}
