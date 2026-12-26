package jepa

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sinkQueue        = 1024                   // transitions waiting for the writer
	sinkBufferSize   = 64 << 10               // bytes buffered before a disk write
	sinkFlushEvery   = 250 * time.Millisecond // longest an accepted line waits in memory
	maxArchiveFile   = 256 << 20              // bytes of one archive shard
	maxArchiveShards = 10000                  // safety bound on daily shard names
)

// Transition is one line of the archive the trainer reads: what a cell
// showed, the request sent, what it answered. It is made of an Observation,
// an Action and descriptors only, so no URL, header value, cookie, token,
// password or body text is ever written.
type Transition struct {
	V        int         `json:"v"`
	TS       int64       `json:"ts"`
	Task     int64       `json:"task_id"`
	Host     string      `json:"host"`
	Exchange string      `json:"exchange_id"`
	Obs      Observation `json:"obs"`
	Act      Action      `json:"act"`
	Next     Observation `json:"next"`
	Creds    Credentials `json:"credentials"`
	Blocked  bool        `json:"blocked"`
	Noop     bool        `json:"noop"`
}

// sink appends transitions to one file a day in its directory. The caller
// never waits for the disk: with a full queue a transition is dropped and
// counted.
type sink struct {
	root       *os.Root
	ch         chan Transition
	wg         sync.WaitGroup
	written    atomic.Int64
	dropped    atomic.Int64
	now        func() time.Time
	maxFile    int64         // zero means maxArchiveFile; tests may lower it
	flushEvery time.Duration // zero means sinkFlushEvery
}

func newSink(root *os.Root, now func() time.Time) *sink {
	s := &sink{root: root, ch: make(chan Transition, sinkQueue), now: now}
	s.wg.Add(1)
	go s.run()
	return s
}

func (s *sink) offer(t Transition) {
	select {
	case s.ch <- t:
	default:
		s.dropped.Add(1)
	}
}

// close writes what is queued and closes the file. No offer may follow.
func (s *sink) close() {
	close(s.ch)
	s.wg.Wait()
}

func (s *sink) run() {
	defer s.wg.Done()
	limit := s.maxFile
	if limit <= 0 {
		limit = maxArchiveFile
	}
	every := s.flushEvery
	if every <= 0 {
		every = sinkFlushEvery
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()

	var (
		f           *os.File
		bw          *bufio.Writer
		day         string
		badDay      string
		shardDay    string
		shard       int
		size        int64 // accepted bytes of the current file: flushed plus buffered
		flushed     int64 // bytes known to end on a complete record on disk
		pending     []int // line lengths accepted into bw since the last flush
		pendingSize int64
	)
	closeFile := func() {
		if f != nil {
			_ = f.Close()
		}
		f, bw, size, flushed = nil, nil, 0, 0
		pending, pendingSize = nil, 0
	}
	reset := func() {
		closeFile()
		day = ""
	}
	flush := func() {
		if bw == nil {
			return
		}
		if err := bw.Flush(); err == nil {
			if len(pending) > 0 {
				s.written.Add(int64(len(pending)))
			}
			flushed += pendingSize
			pending, pendingSize = nil, 0
			return
		}
		// A failed flush may have written complete records followed by a
		// partial record. Keep the complete prefix, truncate the trailing
		// fragment, and count only the records that did not complete.
		actual := flushed
		statOK := false
		if f != nil {
			if info, err := f.Stat(); err == nil {
				statOK = true
				if info.Size() > actual {
					actual = info.Size()
				}
			}
		}
		written := actual - flushed
		if written > pendingSize {
			written = pendingSize
		}
		complete := 0
		boundary := int64(0)
		for _, n := range pending {
			if boundary+int64(n) > written {
				break
			}
			boundary += int64(n)
			complete++
		}
		if complete > 0 {
			s.written.Add(int64(complete))
		}
		if remaining := len(pending) - complete; remaining > 0 {
			s.dropped.Add(int64(remaining))
		}
		safe := flushed + boundary
		truncated := false
		if f != nil {
			if statOK && actual == safe {
				truncated = true
			} else {
				truncated = truncateArchive(s.root, shardName(day, shard), f, safe) == nil
			}
		}
		if !truncated {
			// Never append after a fragment whose removal failed.
			badDay = day
		}
		reset()
	}
	adopt := func(file *os.File, sz int64, d string, idx int) {
		f, size, day, shard, shardDay = file, sz, d, idx, d
		flushed = sz
		bw = bufio.NewWriterSize(file, sinkBufferSize)
		pending, pendingSize = nil, 0
	}
	highestExistingShard := func(d string) (int, bool) {
		dir, err := s.root.Open(".")
		if err != nil {
			return 0, false
		}
		defer dir.Close()
		entries, err := dir.ReadDir(-1)
		if err != nil {
			return 0, false
		}
		base := "transitions-" + d + ".jsonl"
		prefix := "transitions-" + d + "-"
		best := 0
		for _, e := range entries {
			name := e.Name()
			if name == base {
				continue
			}
			if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".jsonl") {
				continue
			}
			num := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".jsonl")
			idx, err := strconv.Atoi(num)
			if err != nil || idx <= 0 || idx >= maxArchiveShards || strconv.Itoa(idx) != num {
				continue
			}
			if idx > best {
				best = idx
			}
		}
		return best, true
	}
	// ensureOpen selects the active shard for day d and makes sure need bytes
	// still fit. When the current shard would overflow limit it is flushed and
	// closed, and the next suffix shard (transitions-YYYYMMDD-<n>.jsonl) is
	// opened; nothing is ever deleted or truncated to make room.
	ensureOpen := func(d string, need int64) bool {
		if d == badDay {
			s.dropped.Add(1)
			return false
		}
		if shardDay != d {
			if f != nil {
				flush()
				if d == badDay {
					s.dropped.Add(1)
					return false
				}
				if f != nil {
					reset()
				} else {
					day = ""
				}
			}
			hi, ok := highestExistingShard(d)
			if !ok {
				s.dropped.Add(1)
				return false
			}
			shard = hi
			shardDay = d
		}
		if f != nil && day == d {
			if size+need <= limit {
				return true
			}
			flush()
			if d == badDay {
				s.dropped.Add(1)
				return false
			}
			if f != nil {
				closeFile()
				day = ""
			}
			shard++
		} else if f != nil {
			flush()
			if d == badDay {
				s.dropped.Add(1)
				return false
			}
			if f != nil {
				reset()
			} else {
				day = ""
			}
		}
		for idx := shard; idx < maxArchiveShards; idx++ {
			name := shardName(d, idx)
			if _, err := s.root.Lstat(name); err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					s.dropped.Add(1)
					return false
				}
				nf, sz, err := openArchive(s.root, name)
				if err != nil {
					s.dropped.Add(1)
					return false
				}
				adopt(nf, sz, d, idx)
				return true
			}
			nf, sz, err := openArchive(s.root, name)
			if err != nil {
				s.dropped.Add(1)
				return false
			}
			if sz+need > limit {
				_ = nf.Close()
				continue
			}
			adopt(nf, sz, d, idx)
			return true
		}
		s.dropped.Add(1)
		return false
	}
	defer func() {
		flush()
		if f != nil {
			_ = f.Close()
		}
	}()
	write := func(t Transition) {
		line, err := json.Marshal(t)
		if err != nil {
			s.dropped.Add(1)
			return
		}
		line = append(line, '\n')
		d := s.now().UTC().Format("20060102")
		if int64(len(line)) > limit {
			s.dropped.Add(1)
			return
		}
		if !ensureOpen(d, int64(len(line))) {
			return
		}
		if len(line) > sinkBufferSize {
			flush()
			if !ensureOpen(d, int64(len(line))) {
				return
			}
			n, err := f.Write(line)
			if err != nil || n != len(line) {
				s.dropped.Add(1)
				if truncateArchive(s.root, shardName(day, shard), f, flushed) != nil {
					badDay = day
				}
				reset()
				return
			}
			flushed += int64(n)
			size += int64(len(line))
			s.written.Add(1)
			return
		}
		if bw.Available() < len(line) {
			flush()
			if !ensureOpen(d, int64(len(line))) {
				return
			}
		}
		n, err := bw.Write(line)
		if err != nil || n != len(line) {
			s.dropped.Add(1)
			flush()
			return
		}
		size += int64(len(line))
		pending = append(pending, len(line))
		pendingSize += int64(len(line))
	}
	for {
		select {
		case t, ok := <-s.ch:
			if !ok {
				flush()
				return
			}
			write(t)
			if len(s.ch) == 0 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// shardName is the archive file name for day d and shard index idx.
func shardName(d string, idx int) string {
	if idx == 0 {
		return "transitions-" + d + ".jsonl"
	}
	return fmt.Sprintf("transitions-%s-%d.jsonl", d, idx)
}

// openArchive opens name in root for appending, readable by its owner only,
// and returns its size. A new file is created exclusively. An existing one
// must be a regular file that the server's uid owns under a single name
// (checkArchiveFile), and still the same file once opened: a link planted
// under that name is refused instead of followed, and so is a file that has
// a second name elsewhere, as an archive restored onto a reused volume can.
func openArchive(root *os.Root, name string) (*os.File, int64, error) {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		return f, 0, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return nil, 0, err
	}
	before, err := root.Lstat(name)
	if err != nil {
		return nil, 0, err
	}
	if err := checkArchiveFile(before); err != nil {
		return nil, 0, fmt.Errorf("jepa: %s is %w", name, err)
	}
	if f, err = root.OpenFile(name, os.O_WRONLY|os.O_APPEND, 0); err != nil {
		return nil, 0, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, 0, fmt.Errorf("jepa: %s changed while it was opened", name)
	}
	// Again on the opened file: a second name may have appeared since the first look.
	if err := checkArchiveFile(after); err != nil {
		f.Close()
		return nil, 0, fmt.Errorf("jepa: %s is %w", name, err)
	}
	if after.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return nil, 0, err
		}
	}
	size, err := trimIncompleteArchiveTail(root, name, f, after)
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, size, nil
}

// trimIncompleteArchiveTail repairs a trailing partial JSONL record left by
// an interrupted flush or process crash. It returns the complete-record size
// and truncates the file when the last byte is not a newline.
func trimIncompleteArchiveTail(root *os.Root, name string, f *os.File, opened os.FileInfo) (int64, error) {
	size := opened.Size()
	if size == 0 {
		return 0, nil
	}
	rf, err := root.Open(name)
	if err != nil {
		return 0, err
	}
	defer rf.Close()
	info, err := rf.Stat()
	if err != nil {
		return 0, err
	}
	if !os.SameFile(opened, info) {
		return 0, fmt.Errorf("jepa: %s changed while its tail was checked", name)
	}
	var last [1]byte
	if err := readAtFull(rf, last[:], size-1); err != nil {
		return 0, err
	}
	if last[0] == '\n' {
		return size, nil
	}
	const chunk = 4096
	safe := int64(0)
	for end := size; end > 0; {
		start := end - chunk
		if start < 0 {
			start = 0
		}
		buf := make([]byte, end-start)
		if err := readAtFull(rf, buf, start); err != nil {
			return 0, err
		}
		for i := len(buf) - 1; i >= 0; i-- {
			if buf[i] == '\n' {
				safe = start + int64(i) + 1
				break
			}
		}
		if safe > 0 {
			break
		}
		end = start
	}
	if err := truncateArchive(root, name, f, safe); err != nil {
		return 0, err
	}
	return safe, nil
}

// readAtFull reads len(p) bytes at off, accepting io.EOF when the full slice
// was populated at the exact end of the file per the io.ReaderAt contract.
func readAtFull(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	if err != nil && !(errors.Is(err, io.EOF) && n == len(p)) {
		return err
	}
	if n != len(p) {
		return io.ErrUnexpectedEOF
	}
	return nil
}
