//go:build linux

package jepa

import (
	"bytes"
	"encoding/json"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A partial flush keeps the complete records it wrote, drops only the
// incomplete tail, and truncates that tail before the next append.
func TestSinkPartialFlushKeepsCompleteRecordsAndTruncatesTail(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	clock := newClock()
	lineOf := func(id string) []byte {
		b, err := json.Marshal(Transition{V: WireVersion, Task: 1, Exchange: id})
		if err != nil {
			t.Fatal(err)
		}
		return append(b, '\n')
	}
	line1 := lineOf("100-0001")
	line2 := lineOf("100-0002")
	line3 := lineOf("100-0003")
	if len(line1) != len(line2) || len(line2) != len(line3) {
		t.Fatalf("test lines differ in length: %d %d %d", len(line1), len(line2), len(line3))
	}
	path := filepath.Join(dir, archiveName(clock))

	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Skipf("RLIMIT_FSIZE unavailable: %v", err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	limited := old
	limited.Cur = uint64(len(line1) + 3)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited); err != nil {
		t.Skipf("RLIMIT_FSIZE cannot be lowered: %v", err)
	}
	defer func() { _ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old) }()

	s := &sink{root: root, ch: make(chan Transition, sinkQueue), now: clock.Now, flushEvery: time.Hour}
	s.ch <- Transition{V: WireVersion, Task: 1, Exchange: "100-0001"}
	s.ch <- Transition{V: WireVersion, Task: 1, Exchange: "100-0002"}
	s.wg.Add(1)
	go s.run()

	deadline := time.Now().Add(2 * time.Second)
	for {
		raw, _ := os.ReadFile(path)
		if s.written.Load() == 1 && s.dropped.Load() == 1 && bytes.Equal(raw, line1) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("state after partial flush: written=%d dropped=%d file=%q", s.written.Load(), s.dropped.Load(), raw)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, line1) {
		t.Fatalf("archive after partial flush = %q, want only first complete record %q", raw, line1)
	}
	s.offer(Transition{V: WireVersion, Task: 1, Exchange: "100-0003"})
	s.close()
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte{}, line1...), line3...)
	if !bytes.Equal(raw, want) {
		t.Fatalf("archive after recovery = %q, want %q", raw, want)
	}
	if s.written.Load() != 2 || s.dropped.Load() != 1 {
		t.Fatalf("written=%d dropped=%d, want 2 and 1", s.written.Load(), s.dropped.Load())
	}
}
