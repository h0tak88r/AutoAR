package llmrec

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Which model answered, and who is asking one right now. The endpoint behind a
// profile can be a gateway (AutoAR's is) that answers with another model than
// the configured one, so the pages show the model the reply names.

type answeredContextKey struct{}

// answered holds the model named in the reply to one logical call.
type answered struct {
	mu    sync.Mutex
	model string
}

func withAnswered(ctx context.Context) (context.Context, *answered) {
	a := &answered{}
	return context.WithValue(ctx, answeredContextKey{}, a), a
}

func (a *answered) get() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.model
}

// replyModel matches the model field of a JSON reply or of a stream's event.
// Text inside the reply cannot match, because its quotes are escaped.
var replyModel = regexp.MustCompile(`"model"\s*:\s*("(?:[^"\\]|\\.){1,200}")`)

// NoteModel passes the body of a reply through and remembers the model it names
// for the Recorder that made the call. Without a Recorder it does nothing.
func NoteModel(ctx context.Context, status int, body io.ReadCloser) io.ReadCloser {
	a, _ := ctx.Value(answeredContextKey{}).(*answered)
	if a == nil || body == nil || status != http.StatusOK {
		return body
	}
	return &modelReader{ReadCloser: body, a: a}
}

type modelReader struct {
	io.ReadCloser
	a    *answered
	tail []byte // the end of what was read, in case the field is split
	done bool
}

const modelReaderTail = 512

func (m *modelReader) Read(p []byte) (int, error) {
	n, err := m.ReadCloser.Read(p)
	if n > 0 && !m.done {
		m.tail = append(m.tail, p[:n]...)
		if g := replyModel.FindSubmatch(m.tail); g != nil {
			var model string
			if json.Unmarshal(g[1], &model) == nil {
				m.a.mu.Lock()
				m.a.model = strings.TrimSpace(model)
				m.a.mu.Unlock()
			}
			m.done, m.tail = true, nil
		} else if len(m.tail) > modelReaderTail {
			m.tail = append(m.tail[:0], m.tail[len(m.tail)-modelReaderTail:]...)
		}
	}
	return n, err
}

// Live is what one session's model calls are doing. Calls outside a session
// (a judge's) share one entry per task and lane.
type Live struct {
	Session string
	TaskID  string
	Worker  string
	Model   string    // the one that answered last, "" before the first answer
	Asked   string    // the configured one
	Running int       // calls waiting for their answer
	Changed time.Time // when the last call started or ended
}

type liveKey struct{ session, task, worker string }

const (
	liveKeep = 10 * time.Minute // how long an idle session stays listed
	liveMany = 256              // entries before the idle ones are dropped
)

var (
	liveMu sync.Mutex
	live   = map[liveKey]*Live{}
)

// beginCall lists a call as running until the returned function is called with
// the model that answered ("" when none did). Only its first call counts.
func beginCall(session, taskID, worker, asked string) func(model string) {
	now := time.Now()
	k := liveKey{session, taskID, worker}
	liveMu.Lock()
	if len(live) >= liveMany {
		for key, l := range live {
			if l.Running == 0 && now.Sub(l.Changed) > liveKeep {
				delete(live, key)
			}
		}
	}
	l := live[k]
	if l == nil {
		l = &Live{Session: session, TaskID: taskID, Worker: worker}
		live[k] = l
	}
	l.Asked, l.Changed = asked, now
	l.Running++
	liveMu.Unlock()
	var once sync.Once
	return func(model string) {
		once.Do(func() {
			liveMu.Lock()
			defer liveMu.Unlock()
			l.Running--
			l.Changed = time.Now()
			if model != "" {
				l.Model = model
			}
		})
	}
}

// LiveCalls returns the sessions of a task that asked a model lately, by name.
func LiveCalls(taskID string) []Live {
	liveMu.Lock()
	defer liveMu.Unlock()
	var out []Live
	for _, l := range live {
		if l.TaskID == taskID && (l.Running > 0 || time.Since(l.Changed) <= liveKeep) {
			out = append(out, *l)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Session+"\x00"+out[i].Worker < out[j].Session+"\x00"+out[j].Worker
	})
	return out
}
