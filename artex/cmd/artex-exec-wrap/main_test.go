//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProcScanNeedsReadableStatus(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := findProcessesByUID(filepath.Join(dir, "missing"), 10001, 42); err == nil {
		t.Fatal("missing process table accepted")
	}
	pid := filepath.Join(dir, "123")
	if err := os.Mkdir(pid, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, status string
		count        int
		wantErr      bool
	}{
		{name: "owned", status: "State: S (sleeping)\nUid: 10001 10001 10001 10001\n", count: 1},
		{name: "zombie", status: "State: Z (zombie)\nUid: 10001 10001 10001 10001\n"},
		{name: "missing uid", status: "State: R (running)\n", wantErr: true},
		{name: "malformed uid", status: "State: R (running)\nUid: ? 1 1 1\n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(pid, "status"), []byte(tc.status), 0600); err != nil {
				t.Fatal(err)
			}
			pids, err := findProcessesByUID(dir, 10001, 42)
			if (err != nil) != tc.wantErr || len(pids) != tc.count {
				t.Fatalf("pids=%v, err=%v", pids, err)
			}
		})
	}
}

func TestParseExecArgsAndFindExecTargets(t *testing.T) {
	t.Parallel()
	const idA = "0123456789abcdef0123456789abcdef"
	const idB = "fedcba9876543210fedcba9876543210"
	mode, _, timeout, argv, err := parseExecArgs([]string{"--landlock=off", "--exec-id=" + idA, "5000", "--", "echo", "hi"})
	if err != nil || mode != landlockOff || timeout != 5000 || len(argv) != 2 || argv[0] != "echo" {
		t.Fatalf("parseExecArgs failed: mode=%q timeout=%d argv=%v err=%v", mode, timeout, argv, err)
	}
	if _, _, _, _, err := parseExecArgs([]string{"--exec-id=NOTHEX", "5000", "--", "true"}); err == nil {
		t.Fatal("invalid --exec-id accepted")
	}
	if !hasExecIDFlag([]string{"/usr/local/bin/artex-exec-wrap", "--exec-id=" + idA, "5000", "--", "bash"}, idA) {
		t.Fatal("expected hasExecIDFlag true")
	}
	if hasExecIDFlag([]string{"/usr/local/bin/artex-exec-wrap", "5000", "--", "bash", "--exec-id=" + idA}, idA) {
		t.Fatal("hasExecIDFlag matched argument after --")
	}

	procs := []procInfo{
		{pid: 100, ppid: 1, cmdline: []string{"artex-exec-wrap", "--exec-id=" + idA, "60000", "--", "bash"}},
		{pid: 101, ppid: 100, cmdline: []string{"bash", "-c", "sleep 60"}},
		{pid: 102, ppid: 101, cmdline: []string{"sleep", "60"}},
		{pid: 200, ppid: 1, cmdline: []string{"artex-exec-wrap", "--exec-id=" + idB, "60000", "--", "bash"}},
		{pid: 201, ppid: 200, cmdline: []string{"sleep", "60"}},
	}
	wrappers, descendants := findExecTargets(procs, idA)
	if len(wrappers) != 1 || wrappers[0] != 100 {
		t.Fatalf("wrappers = %v, want [100]", wrappers)
	}
	if len(descendants) != 2 || descendants[0] != 101 || descendants[1] != 102 {
		t.Fatalf("descendants = %v, want [101 102]", descendants)
	}
}
