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

func TestParseProcStat(t *testing.T) {
	t.Parallel()
	// Normal comm and comm containing spaces and closing parentheses.
	for _, tc := range []struct {
		name      string
		raw       string
		wantPGID  int
		wantStart string
		wantOK    bool
	}{
		{
			name:      "standard",
			raw:       "123 (bash) S 100 101 101 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654 1000 100\n",
			wantPGID:  101,
			wantStart: "987654",
			wantOK:    true,
		},
		{
			name:      "comm_with_parens_and_spaces",
			raw:       "456 (my ) weird (proc)) S 1 456 456 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0\n",
			wantPGID:  456,
			wantStart: "12345",
			wantOK:    true,
		},
		{
			name:   "truncated",
			raw:    "123 (bash) S 100 101\n",
			wantOK: false,
		},
		{
			name:   "non_numeric_starttime",
			raw:    "123 (bash) S 100 101 101 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 bad 0 0\n",
			wantOK: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pgid, st, ok := parseProcStat([]byte(tc.raw))
			if ok != tc.wantOK || pgid != tc.wantPGID || st != tc.wantStart {
				t.Fatalf("parseProcStat = (%d, %q, %v), want (%d, %q, %v)", pgid, st, ok, tc.wantPGID, tc.wantStart, tc.wantOK)
			}
		})
	}
}

func TestCollectTrackedExecTargetsSurvivesReparentingAndIsolatesSiblings(t *testing.T) {
	t.Parallel()
	const idA = "0123456789abcdef0123456789abcdef"
	const idB = "fedcba9876543210fedcba9876543210"

	tracked := map[procKey]bool{}
	wrapperPGIDs := map[int]bool{}
	seenPGIDs := map[int]bool{}

	// Scan 1: wrapper 100 -> bash 101 (pgid 101) -> background child 102 (new pgid 102).
	// Sibling wrapper 200 -> 201 must stay isolated.
	scan1 := []procInfo{
		{pid: 100, ppid: 1, pgid: 50, startTime: "1000", cmdline: []string{"artex-exec-wrap", "--exec-id=" + idA, "60000", "--", "bash"}},
		{pid: 101, ppid: 100, pgid: 101, startTime: "1001", cmdline: []string{"bash", "-c", "bg"}},
		{pid: 102, ppid: 101, pgid: 102, startTime: "1002", cmdline: []string{"sh", "-c", "sleep 60"}},
		{pid: 200, ppid: 1, pgid: 50, startTime: "1003", cmdline: []string{"artex-exec-wrap", "--exec-id=" + idB, "60000", "--", "bash"}},
		{pid: 201, ppid: 200, pgid: 201, startTime: "1004", cmdline: []string{"sleep", "60"}},
	}
	w1, d1 := collectTrackedExecTargets(scan1, idA, 999, tracked, wrapperPGIDs, seenPGIDs)
	if len(w1) != 1 || w1[0] != 100 || len(d1) != 2 {
		t.Fatalf("scan1: w=%v d=%v, want w=[100] d=[101 102]", w1, d1)
	}

	// Scan 2: wrapper 100 and bash 101 exited; 102 was reparented to PID 1 and
	// spawned grandchild 103. PID 101 was recycled by sibling 200 with a newer startTime.
	scan2 := []procInfo{
		{pid: 102, ppid: 1, pgid: 102, startTime: "1002", cmdline: []string{"sh", "-c", "sleep 60"}},
		{pid: 103, ppid: 102, pgid: 103, startTime: "1010", cmdline: []string{"sleep", "60"}},
		{pid: 200, ppid: 1, pgid: 50, startTime: "1003", cmdline: []string{"artex-exec-wrap", "--exec-id=" + idB, "60000", "--", "bash"}},
		{pid: 201, ppid: 200, pgid: 201, startTime: "1004", cmdline: []string{"sleep", "60"}},
		{pid: 101, ppid: 201, pgid: 201, startTime: "2000", cmdline: []string{"echo", "recycled"}},
	}
	w2, d2 := collectTrackedExecTargets(scan2, idA, 999, tracked, wrapperPGIDs, seenPGIDs)
	if len(w2) != 0 {
		t.Fatalf("scan2: w=%v, want empty", w2)
	}
	wantDesc := map[int]bool{102: true, 103: true}
	if len(d2) != len(wantDesc) {
		t.Fatalf("scan2: d=%v, want [102 103]", d2)
	}
	for _, pid := range d2 {
		if !wantDesc[pid] {
			t.Fatalf("scan2: unexpected descendant pid %d in %v", pid, d2)
		}
	}
}

func TestCollectTrackedExecTargetsKeepsDescendantWithForeignExecIDAndIsolatesSibling(t *testing.T) {
	t.Parallel()
	const idA = "0123456789abcdef0123456789abcdef"
	const idB = "fedcba9876543210fedcba9876543210"
	const idC = "abcdef0123456789abcdef0123456789"

	tracked := map[procKey]bool{}
	wrapperPGIDs := map[int]bool{}
	seenPGIDs := map[int]bool{}

	// Scan 1: target wrapper 100 -> bash 101 -> background child 102 in its own
	// PGID whose argv includes --exec-id=idB -> grandchild 103.
	// True sibling wrapper 200 (--exec-id=idB) -> child 201 must stay isolated.
	scan1 := []procInfo{
		{pid: 100, ppid: 1, pgid: 50, startTime: "1000", cmdline: []string{"artex-exec-wrap", "--exec-id=" + idA, "60000", "--", "bash"}},
		{pid: 101, ppid: 100, pgid: 101, startTime: "1001", cmdline: []string{"bash", "-c", "bg"}},
		{pid: 102, ppid: 101, pgid: 102, startTime: "1002", cmdline: []string{"sh", "-c", "sleep 60", "sh", "--exec-id=" + idB}},
		{pid: 103, ppid: 102, pgid: 102, startTime: "1003", cmdline: []string{"sleep", "60"}},
		{pid: 200, ppid: 1, pgid: 50, startTime: "1004", cmdline: []string{"artex-exec-wrap", "--exec-id=" + idB, "60000", "--", "bash"}},
		{pid: 201, ppid: 200, pgid: 201, startTime: "1005", cmdline: []string{"sleep", "60"}},
	}
	w1, d1 := collectTrackedExecTargets(scan1, idA, 999, tracked, wrapperPGIDs, seenPGIDs)
	if len(w1) != 1 || w1[0] != 100 {
		t.Fatalf("scan1: w=%v, want [100]", w1)
	}
	want1 := map[int]bool{101: true, 102: true, 103: true}
	if len(d1) != len(want1) {
		t.Fatalf("scan1: d=%v, want [101 102 103]", d1)
	}
	for _, pid := range d1 {
		if !want1[pid] {
			t.Fatalf("scan1: unexpected descendant pid %d in %v", pid, d1)
		}
	}
	if !seenPGIDs[102] {
		t.Fatalf("scan1: expected tracked pgid 102 to remain in seenPGIDs=%v", seenPGIDs)
	}
	if seenPGIDs[201] || seenPGIDs[50] {
		t.Fatalf("scan1: sibling or wrapper pgid leaked into seenPGIDs=%v", seenPGIDs)
	}

	// Scan 2: wrapper 100 and bash 101 exited; 102 (carrying --exec-id=idB) and
	// 103 were reparented to PID 1, and 102 spawned 104. PID/PGID 101 was
	// recycled by a new true sibling wrapper with --exec-id=idC.
	scan2 := []procInfo{
		{pid: 102, ppid: 1, pgid: 102, startTime: "1002", cmdline: []string{"sh", "-c", "sleep 60", "sh", "--exec-id=" + idB}},
		{pid: 103, ppid: 1, pgid: 102, startTime: "1003", cmdline: []string{"sleep", "60"}},
		{pid: 104, ppid: 102, pgid: 102, startTime: "1010", cmdline: []string{"sleep", "60"}},
		{pid: 200, ppid: 1, pgid: 50, startTime: "1004", cmdline: []string{"artex-exec-wrap", "--exec-id=" + idB, "60000", "--", "bash"}},
		{pid: 201, ppid: 200, pgid: 201, startTime: "1005", cmdline: []string{"sleep", "60"}},
		{pid: 101, ppid: 1, pgid: 101, startTime: "2000", cmdline: []string{"artex-exec-wrap", "--exec-id=" + idC, "60000", "--", "bash"}},
		{pid: 301, ppid: 101, pgid: 101, startTime: "2001", cmdline: []string{"sleep", "60"}},
	}
	w2, d2 := collectTrackedExecTargets(scan2, idA, 999, tracked, wrapperPGIDs, seenPGIDs)
	if len(w2) != 0 {
		t.Fatalf("scan2: w=%v, want empty", w2)
	}
	want2 := map[int]bool{102: true, 103: true, 104: true}
	if len(d2) != len(want2) {
		t.Fatalf("scan2: d=%v, want [102 103 104]", d2)
	}
	for _, pid := range d2 {
		if !want2[pid] {
			t.Fatalf("scan2: unexpected descendant pid %d in %v", pid, d2)
		}
	}
	if !seenPGIDs[102] {
		t.Fatalf("scan2: expected tracked pgid 102 to remain in seenPGIDs=%v", seenPGIDs)
	}
	if seenPGIDs[101] || seenPGIDs[201] {
		t.Fatalf("scan2: recycled or sibling pgid remained in seenPGIDs=%v", seenPGIDs)
	}
}
