package scannode

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// silence is how long the worker goes on without a sign of AutoAR.
var silence = 4 * pingEvery

// Link is the worker's side of the connection.
type Link struct {
	*FrameWriter
	in    *bufio.Reader
	files sync.Mutex

	mu      sync.Mutex
	next    int
	waiting map[int]chan Answer
	closed  bool
	gone    chan struct{}
	last    atomic.Int64
}

// Accept reads the job. Its files, if any, are read from the returned reader before Listen.
func Accept(in io.Reader, out io.Writer) (*Link, Job, io.Reader, error) {
	l := &Link{FrameWriter: NewFrameWriter(out), in: bufio.NewReaderSize(in, 256<<10),
		waiting: map[int]chan Answer{}, gone: make(chan struct{})}
	line, err := l.in.ReadBytes('\n')
	if err != nil {
		return nil, Job{}, nil, fmt.Errorf("no job: %w", err)
	}
	var job Job
	if err := json.Unmarshal(line, &job); err != nil {
		return nil, Job{}, nil, fmt.Errorf("unreadable job: %w", err)
	}
	return l, job, io.LimitReader(l.in, job.FilesSize), nil
}

// Listen takes the answers from now on. Gone is closed when AutoAR is.
func (l *Link) Listen() {
	l.last.Store(time.Now().UnixNano())
	go func() {
		for {
			line, err := l.in.ReadBytes('\n')
			if err != nil {
				l.leave()
				return
			}
			l.last.Store(time.Now().UnixNano())
			if line = bytes.TrimSpace(line); len(line) == 0 {
				continue
			}
			var a Answer
			if json.Unmarshal(line, &a) != nil {
				continue
			}
			l.mu.Lock()
			ch := l.waiting[a.ID]
			delete(l.waiting, a.ID)
			l.mu.Unlock()
			if ch != nil {
				ch <- a
			}
		}
	}()
	go func() {
		t := time.NewTicker(silence / 8)
		defer t.Stop()
		for {
			select {
			case <-l.gone:
				return
			case <-t.C:
				if time.Since(time.Unix(0, l.last.Load())) > silence {
					l.leave()
					return
				}
			}
		}
	}()
}

func (l *Link) leave() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		close(l.gone)
	}
}

func (l *Link) Gone() <-chan struct{} { return l.gone }

// Ask asks AutoAR something it alone knows and fills answer.
func (l *Link) Ask(name string, question, answer any) error {
	raw, err := json.Marshal(question)
	if err != nil {
		return err
	}
	ch := make(chan Answer, 1)
	l.mu.Lock()
	l.next++
	id := l.next
	l.waiting[id] = ch
	l.mu.Unlock()
	if err := l.Send(Frame{T: FrameAsk, ID: id, Name: name, Data: raw}); err != nil {
		return err
	}
	select {
	case a := <-ch:
		if a.Error != "" {
			return errors.New(a.Error)
		}
		if answer == nil {
			return nil
		}
		return json.Unmarshal(a.Data, answer)
	case <-l.gone:
		return errors.New("AutoAR is not there any more")
	}
}

// SendFiles sends files that pack writes as a tar.
func (l *Link) SendFiles(what string, pack func(io.Writer) error) error {
	return l.FrameWriter.SendFiles(what, &l.files, pack)
}
