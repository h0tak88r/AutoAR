package jepa

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
	"time"
)

func archiveName(c *fakeClock) string {
	return "transitions-" + c.Now().UTC().Format("20060102") + ".jsonl"
}

// leakyExchange holds a secret everywhere an exchange can hold one.
func leakyExchange(id string) Exchange {
	return Exchange{
		ID: id, Task: 3, Host: "shop.example.test", Template: "/account/{id}",
		Request: Request{
			Method: "POST", URL: "http://shop.example.test/account/41?apikey=URLSECRET5566",
			Headers: hdr("Authorization", "Bearer TOKENSECRET123456", "Cookie", "sid=COOKIESECRET998877",
				"Content-Type", "application/x-www-form-urlencoded"),
			Body: []byte("user=alice%40example.test&password=PASSWORDSECRET42&csrf=FORMSECRET7788"),
		},
		Status: 200, MIME: "text/html",
		Headers: hdr("Set-Cookie", "sid=SETCOOKIESECRET4455; HttpOnly", "Content-Type", "text/html", "X-Trace", "TRACESECRET"),
		Body: []byte(`<html><head><title>Account of alice@example.test</title></head><body><h1>Welcome alice@example.test</h1>
<form><input type="hidden" name="csrf" value="FORMSECRET7788"></form><p>recovery token BODYSECRET112233</p></body></html>`),
	}
}

// The archive holds the shape of an exchange and nothing of its content: no
// URL, header value, cookie, token, password or body text. Its file is
// readable by its owner only.
func TestArchiveIsScrubbedAndPrivate(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	clock := newClock()
	e, err := newEngine(Config{Mode: ModeOff, Record: true}, root, newRecorder(7).hooks(), clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	e.Observe(leakyExchange("400-0001"))
	e.Observe(leakyExchange("400-0002"))
	e.Close()

	path := filepath.Join(dir, archiveName(clock))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET", "alice", "apikey", "csrf", "password", "elcome", "ecovery", "account"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("%q reached the archive:\n%s", secret, raw)
		}
	}
	// Besides the host, every string of a line is a fixed word, a hash or an
	// identifier the panel made.
	word := regexp.MustCompile(`^[A-Za-z0-9_.:#-]*$`)
	var lines []Transition
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		var tr Transition
		if err := json.Unmarshal(sc.Bytes(), &tr); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		lines = append(lines, tr)
		var loose any
		if err := json.Unmarshal(sc.Bytes(), &loose); err != nil {
			t.Fatal(err)
		}
		var walk func(v any)
		walk = func(v any) {
			switch x := v.(type) {
			case map[string]any:
				for _, child := range x {
					walk(child)
				}
			case []any:
				for _, child := range x {
					walk(child)
				}
			case string:
				if !word.MatchString(x) || len(x) > 64 {
					t.Fatalf("free text in the archive: %q", x)
				}
			}
		}
		walk(loose)
	}
	if len(lines) != 2 {
		t.Fatalf("%d lines in the archive, want 2", len(lines))
	}
	first, second := lines[0], lines[1]
	if first.V != WireVersion || first.Task != 3 || first.Host != "shop.example.test" || first.Exchange != "400-0001" ||
		first.Obs.Visits != 0 || first.Next.Visits != 1 || first.Next.Asset != 7 || first.Next.Status != 200 ||
		first.Act.Payload != "credential" || first.Act.ParamLoc != "mixed" || !first.Creds.Authorization || !first.Creds.SetCookie ||
		first.Noop || first.Blocked || len(first.Next.Sketch) != SketchDim {
		t.Fatalf("first line: %+v", first)
	}
	if !second.Noop || second.Obs.Skeleton != first.Next.Skeleton || second.Next.Visits != 2 || second.Obs.Actor != first.Obs.Actor {
		t.Fatalf("second line: %+v", second)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("archive mode = %v (%v), want 0600", info.Mode().Perm(), err)
		}
	}
	if s := e.Status(t.Context()); !s.Recording || s.Written != 2 || s.Dropped != 0 || s.Service != "off" {
		t.Fatalf("status = %+v", s)
	}
}

// An archive left readable by others is closed again before it is appended to.
func TestArchiveTightensAnExistingFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no file modes on windows")
	}
	dir := t.TempDir()
	clock := newClock()
	path := filepath.Join(dir, archiveName(clock))
	if err := os.WriteFile(path, []byte("{\"v\":1}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	s := newSink(root, clock.Now)
	s.offer(Transition{V: WireVersion, Task: 1})
	s.close()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v (%v), want 0600", info.Mode().Perm(), err)
	}
	if raw, _ := os.ReadFile(path); bytes.Count(raw, []byte("\n")) != 2 || s.written.Load() != 1 {
		t.Fatalf("archive after an append: %q", raw)
	}
}

// A link planted under the name of the archive is refused, not followed.
func TestArchiveRefusesLinks(t *testing.T) {
	clock := newClock()
	for name, target := range map[string]func(dir string) string{
		"outside the directory": func(string) string { return filepath.Join(t.TempDir(), "victim.txt") },
		"inside the directory":  func(dir string) string { return filepath.Join(dir, "victim.txt") },
	} {
		dir := t.TempDir()
		victim := target(dir)
		if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, filepath.Join(dir, archiveName(clock))); err != nil {
			t.Skipf("no symlink here: %v", err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		s := newSink(root, clock.Now)
		s.offer(Transition{V: WireVersion, Task: 1})
		s.close()
		root.Close()
		if raw, _ := os.ReadFile(victim); string(raw) != "keep\n" || s.written.Load() != 0 || s.dropped.Load() != 1 {
			t.Fatalf("%s: victim=%q written=%d dropped=%d", name, raw, s.written.Load(), s.dropped.Load())
		}
	}
}

// The capture path never waits for the disk: with a full queue a transition
// is dropped and counted.
func TestSinkDropsInsteadOfWaiting(t *testing.T) {
	s := &sink{ch: make(chan Transition)} // nobody reads
	s.offer(Transition{})
	s.offer(Transition{})
	if s.dropped.Load() != 2 || s.written.Load() != 0 {
		t.Fatalf("dropped=%d written=%d", s.dropped.Load(), s.written.Load())
	}
}

func TestRecordingNeedsADirectory(t *testing.T) {
	if _, err := newEngine(Config{Mode: ModeOff, Record: true}, nil, Hooks{}, newClock().Now); err == nil {
		t.Fatal("an engine that records was built without a directory")
	}
}

// A small line is accepted by the buffered writer and becomes visible on disk
// after the channel drains, before the sink is closed.
func TestSinkBuffersAndFlushes(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	clock := newClock()
	s := &sink{root: root, ch: make(chan Transition, sinkQueue), now: clock.Now}
	s.wg.Add(1)
	go s.run()
	defer s.close()

	s.offer(Transition{V: WireVersion, Task: 1, Exchange: "100-0001"})
	path := filepath.Join(dir, archiveName(clock))
	deadline := time.Now().Add(2 * time.Second)
	for {
		raw, _ := os.ReadFile(path)
		if bytes.Count(raw, []byte("\n")) == 1 && s.written.Load() == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("buffered line was not flushed while the sink was open: %q", raw)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if s.written.Load() != 1 || s.dropped.Load() != 0 {
		t.Fatalf("written=%d dropped=%d", s.written.Load(), s.dropped.Load())
	}
}

// The cap counts buffered bytes as well as bytes already written: when the
// queue stays non-empty, lines are still in the 64 KiB buffer, and a line that
// would cross maxFile rotates to the next shard rather than being dropped.
func TestSinkCapCountsBufferedBytes(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	clock := newClock()
	line, err := json.Marshal(Transition{V: WireVersion, Task: 1, Exchange: "100-0001"})
	if err != nil {
		t.Fatal(err)
	}
	line = append(line, '\n')
	const wantLines = 3
	s := &sink{
		root: root, ch: make(chan Transition, 5), now: clock.Now,
		maxFile: int64(wantLines * len(line)), flushEvery: time.Hour,
	}
	for i := range 5 {
		s.ch <- Transition{V: WireVersion, Task: 1, Exchange: fmt.Sprintf("100-%04d", i+1)}
	}
	close(s.ch)
	s.wg.Add(1)
	go s.run()
	s.wg.Wait()

	if s.written.Load() != 5 || s.dropped.Load() != 0 {
		t.Fatalf("written=%d dropped=%d, want 5 and 0", s.written.Load(), s.dropped.Load())
	}
	raw, err := os.ReadFile(filepath.Join(dir, archiveName(clock)))
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(raw)) != int64(wantLines*len(line)) || bytes.Count(raw, []byte("\n")) != wantLines {
		t.Fatalf("base archive has %d bytes and %d lines, want %d and %d", len(raw), bytes.Count(raw, []byte("\n")), wantLines*len(line), wantLines)
	}
	shard, err := os.ReadFile(filepath.Join(dir, "transitions-"+clock.Now().UTC().Format("20060102")+"-1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(shard)) != int64(2*len(line)) || bytes.Count(shard, []byte("\n")) != 2 {
		t.Fatalf("shard archive has %d bytes and %d lines, want %d and 2", len(shard), bytes.Count(shard, []byte("\n")), 2*len(line))
	}
}

// A full legacy archive (transitions-YYYYMMDD.jsonl) is never truncated or
// deleted: the next line goes to the first suffix shard, and a restart resumes
// in the existing shard while it still has room.
func TestArchiveRotatesFullLegacyShardWithoutDeletingIt(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	clock := newClock()
	line, err := json.Marshal(Transition{V: WireVersion, Task: 1, Exchange: "100-0001"})
	if err != nil {
		t.Fatal(err)
	}
	line = append(line, '\n')
	base := filepath.Join(dir, archiveName(clock))
	existing := bytes.Repeat(line, 2)
	if err := os.WriteFile(base, existing, 0o600); err != nil {
		t.Fatal(err)
	}
	s := &sink{
		root: root, ch: make(chan Transition, 4), now: clock.Now,
		maxFile: int64(len(existing)), flushEvery: time.Hour,
	}
	s.wg.Add(1)
	go s.run()
	s.offer(Transition{V: WireVersion, Task: 1, Exchange: "100-0002"})
	s.close()
	if s.written.Load() != 1 || s.dropped.Load() != 0 {
		t.Fatalf("written=%d dropped=%d", s.written.Load(), s.dropped.Load())
	}
	if raw, err := os.ReadFile(base); err != nil || !bytes.Equal(raw, existing) {
		t.Fatalf("base archive changed: %q err=%v", raw, err)
	}
	wantLine, err := json.Marshal(Transition{V: WireVersion, Task: 1, Exchange: "100-0002"})
	if err != nil {
		t.Fatal(err)
	}
	wantLine = append(wantLine, '\n')
	shard1 := filepath.Join(dir, "transitions-"+clock.Now().UTC().Format("20060102")+"-1.jsonl")
	if raw, err := os.ReadFile(shard1); err != nil || !bytes.Equal(raw, wantLine) {
		t.Fatalf("first shard = %q err=%v", raw, err)
	}
	// Restart with the same cap: the suffix shard is full too, so the next line
	// creates shard -2 and neither existing file is touched.
	root2, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root2.Close()
	s2 := &sink{
		root: root2, ch: make(chan Transition, 2), now: clock.Now,
		maxFile: int64(len(line)), flushEvery: time.Hour,
	}
	s2.wg.Add(1)
	go s2.run()
	s2.offer(Transition{V: WireVersion, Task: 1, Exchange: "100-0003"})
	s2.close()
	wantLine2, err := json.Marshal(Transition{V: WireVersion, Task: 1, Exchange: "100-0003"})
	if err != nil {
		t.Fatal(err)
	}
	wantLine2 = append(wantLine2, '\n')
	shard2 := filepath.Join(dir, "transitions-"+clock.Now().UTC().Format("20060102")+"-2.jsonl")
	if raw, err := os.ReadFile(shard2); err != nil || !bytes.Equal(raw, wantLine2) {
		t.Fatalf("second shard = %q err=%v", raw, err)
	}
}

// A restart on a day with suffix shards resumes the highest existing shard
// instead of appending new rows to the base file after newer shard rows.
func TestSinkRestartResumesHighestShard(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	clock := newClock()
	day := clock.Now().UTC().Format("20060102")
	line, err := json.Marshal(Transition{V: WireVersion, Task: 1, Exchange: "100-0001"})
	if err != nil {
		t.Fatal(err)
	}
	line = append(line, '\n')
	base := filepath.Join(dir, "transitions-"+day+".jsonl")
	shard := filepath.Join(dir, "transitions-"+day+"-1.jsonl")
	if err := os.WriteFile(base, line, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shard, line, 0o600); err != nil {
		t.Fatal(err)
	}
	s := &sink{
		root: root, ch: make(chan Transition, 2), now: clock.Now,
		maxFile: int64(10 * len(line)), flushEvery: time.Hour,
	}
	s.wg.Add(1)
	go s.run()
	s.offer(Transition{V: WireVersion, Task: 1, Exchange: "100-0002"})
	s.close()
	if s.written.Load() != 1 || s.dropped.Load() != 0 {
		t.Fatalf("written=%d dropped=%d", s.written.Load(), s.dropped.Load())
	}
	rawBase, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(rawBase, []byte("\n")) != 1 {
		t.Fatalf("base archive got %d lines after restart, want 1", bytes.Count(rawBase, []byte("\n")))
	}
	rawShard, err := os.ReadFile(shard)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(rawShard, []byte("\n")) != 2 {
		t.Fatalf("highest shard got %d lines after restart, want 2", bytes.Count(rawShard, []byte("\n")))
	}
}

// Reopening an archive after an interrupted flush truncates an incomplete
// trailing record before the next append.
func TestOpenArchiveTruncatesIncompleteTail(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	name := "transitions-20260101.jsonl"
	path := filepath.Join(dir, name)
	complete := []byte("{\"v\":1}\n")
	if err := os.WriteFile(path, append(append([]byte{}, complete...), []byte("{\"partial\":")...), 0o600); err != nil {
		t.Fatal(err)
	}
	f, size, err := openArchive(root, name)
	if err != nil {
		t.Fatal(err)
	}
	if size != int64(len(complete)) {
		f.Close()
		t.Fatalf("openArchive size = %d, want %d", size, len(complete))
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, complete) {
		t.Fatalf("repaired archive = %q, want %q", raw, complete)
	}
	// A complete archive is left unchanged.
	f, size, err = openArchive(root, name)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if size != int64(len(complete)) {
		t.Fatalf("complete archive size = %d, want %d", size, len(complete))
	}
}

type eofAtEndReaderAt struct{ data []byte }

func (e eofAtEndReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(e.data)) {
		return 0, io.EOF
	}
	n := copy(p, e.data[off:])
	if off+int64(n) == int64(len(e.data)) {
		return n, io.EOF
	}
	return n, nil
}

func TestReadAtFullAcceptsEOFOnExactEnd(t *testing.T) {
	r := eofAtEndReaderAt{data: []byte("abc\n")}
	var last [1]byte
	if err := readAtFull(r, last[:], 3); err != nil {
		t.Fatalf("readAtFull at exact end returned error: %v", err)
	}
	if last[0] != '\n' {
		t.Fatalf("got %q, want newline", last[0])
	}
	short := make([]byte, 3)
	if err := readAtFull(r, short, 2); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF on short read past end, got %v", err)
	}
}
