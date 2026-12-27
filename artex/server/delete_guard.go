package server

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/traffic"
)

// deleteRefusals keeps what the recording proxy refused to delete or to change, for the agent
// whose command sent it: a program often prints the status 403 and no more, which
// would read as the target's own answer.
type deleteRefusals struct {
	mu     sync.Mutex
	byTask map[string][]deleteRefusal
}

type deleteRefusal struct {
	at   time.Time
	text string
}

const maxDeleteRefusals = 50 // per task

// add reports whether text is new for the task.
func (d *deleteRefusals) add(taskID, text string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.byTask == nil {
		d.byTask = map[string][]deleteRefusal{}
	}
	rs := d.byTask[taskID]
	for i := range rs {
		if rs[i].text == text {
			rs[i].at = time.Now()
			return false
		}
	}
	if len(rs) >= maxDeleteRefusals {
		rs = rs[1:]
	}
	d.byTask[taskID] = append(rs, deleteRefusal{time.Now(), text})
	return true
}

func (d *deleteRefusals) note(taskID int64, since time.Time) string {
	if d == nil || taskID <= 0 {
		return ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var b strings.Builder
	n := 0
	for _, r := range d.byTask[strconv.FormatInt(taskID, 10)] {
		if r.at.Before(since) {
			continue
		}
		if n++; n > 10 {
			b.WriteString("- and more\n")
			break
		}
		fmt.Fprintf(&b, "- %s\n", r.text)
	}
	if n == 0 {
		return ""
	}
	return "\n[Delete check] The engine refused these requests with a 403 of its own, the target never saw them:\n" + b.String() +
		"A hunt deletes and overwrites only what it made itself or what its test accounts own, as far as recorded answers show that." +
		" Read the object and the account it belongs to (/me) with the owner's session, then try again; or create one with a test account."
}

// watchDeletes connects the check of deletions and changes in the recording proxy to
// the test accounts of a task and to its records.
func (s *Server) watchDeletes() *deleteRefusals {
	tr := s.m.Traffic()
	if tr == nil {
		s.m.interceptor.SetRequestsWatched(nil)
		intercept.SetRequestCheck(nil)
		return nil
	}
	d := &deleteRefusals{}
	tr.SetDeleteHooks(traffic.DeleteHooks{
		Logins: func(taskID string) (out []string) {
			id, err := strconv.ParseInt(taskID, 10, 64)
			if err != nil {
				return nil
			}
			creds, err := s.m.PG().TaskCredentials(id)
			if err != nil {
				log.Printf("[scope] read the test accounts of task %s: %v", taskID, err)
				return nil
			}
			for _, c := range creds {
				// What an agent added can be an account it found, not one of the hunt's.
				if c.Source == "user" {
					out = append(out, c.Username)
				}
			}
			return out
		},
		Notes: func(taskID string) []string {
			id, err := strconv.ParseInt(taskID, 10, 64)
			if err != nil {
				return nil
			}
			notes, err := s.m.PG().OperatorNotes(id)
			if err != nil {
				log.Printf("[scope] read the notes of the test accounts of task %s: %v", taskID, err)
			}
			return notes
		},
		LinkedAccount: func(taskID string, h http.Header) string {
			id, _ := strconv.ParseInt(taskID, 10, 64)
			program, err := s.requestIdentity(id)
			if err != nil {
				return ""
			}
			return s.linked.account(taskID, h, program.Identity)
		},
		Refused: func(taskID, text string) {
			if !d.add(taskID, text) {
				return
			}
			log.Printf("[scope] task %s: refused: %s", taskID, text)
			if t, ok := s.m.Task(taskID); ok && t.Store != nil {
				_, _ = t.Store.AppendActivity(db.Activity{Kind: "system", IsError: true, Summary: "Not sent: " + text})
			}
		},
	})
	s.m.interceptor.SetRequestsWatched(s.m.TrafficEnabled)
	// What the engine itself sends does not come through the guard: the request of an HTTP
	// tool, the probe of a new asset, the first look at a hunt's address.
	intercept.SetRequestCheck(func(task string, conversationID int64, r *http.Request) error {
		if task == "" { // a retest works with the records of the hunt that found the bug
			if hunt := s.huntOf(scopeguard.Owner{ConversationID: conversationID}); hunt > 0 {
				task = strconv.FormatInt(hunt, 10)
			}
		}
		var body []byte
		if r.GetBody != nil {
			if b, err := r.GetBody(); err == nil {
				body, _ = io.ReadAll(b)
			}
		}
		if why := tr.CheckRequest(task, r.Method, r.URL, r.Header, body); why != "" {
			return errors.New(why)
		}
		return nil
	})
	return d
}
