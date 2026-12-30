package api

// Messages and side questions to the agents of the hunts. The engine takes them at once and
// their answer comes later: with wait the same call brings it, else it says where it will be.

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const huntWaitMax = 120 // seconds; the engine gives a side question as long

var huntTalkPoll = 2 * time.Second

// huntTalk is where the answer to a message or a side question is read.
type huntTalk struct {
	who   string
	list  string // the entries of the talk, or the side questions
	state string // whether the agent still works, when the list does not say so
	entry string // one entry, whole; "" for side questions, which the list has whole
	later string // how the agent reads it itself
}

func (h *huntActionCall) talk() (huntTalk, bool) {
	id, item := huntWord(h.given["id"]), huntWord(h.given["item"])
	at, in := url.PathEscape(id), url.PathEscape(item)
	switch h.action.Name {
	case "message":
		session := "main"
		if h.given["seg"] != nil {
			session += ":" + huntWord(h.given["seg"])
		}
		return huntTalk{
			who:   "the main agent",
			list:  "/api/exploration/activity/history?task=" + at + "&limit=200&session=" + url.QueryEscape(session),
			state: "/api/tasks/" + at + "/chat/status",
			entry: "/api/exploration/activity/%d?task=" + at,
			later: fmt.Sprintf("hunt_runs action=activity id=%s session=%s lists the talk, the latest first: the answer is the entry of kind result after your message, and entry=<its seq> gives all of it. action=messages_state id=%s says whether it still works on it.", id, session, id),
		}, true
	case "chat_send":
		return huntTalk{
			who:   "the agent",
			list:  "/api/conversations/" + at + "/messages?limit=200",
			entry: "/api/conversations/" + at + "/messages/%d",
			later: fmt.Sprintf("hunt_setup action=chat_messages id=%s lists the chat, the latest last: the answer is the entry of kind result after your message, and action=chat_message item=<its seq> gives all of it. running says whether it still works on it.", id),
		}, true
	case "ask":
		return huntTalk{who: "the main agent", list: "/api/tasks/" + at + "/chat/side-questions", later: "hunt_runs action=asked id=" + id + " has the question with its answer."}, true
	case "check_ask":
		return huntTalk{who: "the agent of the check", list: "/api/tasks/" + at + "/intents/" + in + "/side-questions", later: "hunt_runs action=check_asked id=" + id + " item=" + item + " has the question with its answer."}, true
	case "chat_ask":
		return huntTalk{who: "the agent", list: "/api/conversations/" + at + "/side-questions", later: "hunt_setup action=chat_asked id=" + id + " has the question with its answer."}, true
	}
	return huntTalk{}, false
}

// waits is how long the call may wait for the answer. check has looked at it.
func (h *huntActionCall) waits() time.Duration {
	n, _ := strconv.Atoi(huntWord(h.given["wait"]))
	return time.Duration(n) * time.Second
}

type huntTalkRows struct {
	Items []struct {
		Seq     int64  `json:"seq"`
		Kind    string `json:"kind"`
		Failed  bool   `json:"is_error"`
		Summary string `json:"summary"`
		// of a side question
		ID     string `json:"id"`
		Status string `json:"status"`
		Answer string `json:"answer"`
		Error  string `json:"error"`
	} `json:"items"`
	Running bool `json:"running"`
}

func (h *huntActionCall) get(path string, out any) error {
	raw, err := h.send(h.role, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// lastEntry is the newest entry of a talk before the message goes out: the answer is a newer one.
func (h *huntActionCall) lastEntry(t huntTalk) (seq int64, err error) {
	if t.entry == "" { // a side question has its own id
		return 0, nil
	}
	var rows huntTalkRows
	err = h.get(t.list, &rows)
	for _, r := range rows.Items {
		seq = max(seq, r.Seq)
	}
	return seq, err
}

// answer waits for the answer to what was sent and puts it into words. The message is out by
// now, so nothing here is an error: an agent would send it again.
func (h *huntActionCall) answer(t huntTalk, sent []byte, since int64) string {
	done := h.action.Name + ": done"
	var now struct {
		ID, Status, Reply string
	}
	_ = json.Unmarshal(sent, &now)
	if now.Reply != "" { // the engine has no model and answers by its own rules
		return done + "\n" + clipRunes(now.Reply, huntAnswerMax)
	}
	wait := h.waits()
	if wait == 0 {
		return done + ". The answer comes later. " + t.later
	}
	var cancel context.CancelFunc
	h.ctx, cancel = context.WithTimeout(context.Background(), wait+20*time.Second)
	defer cancel()
	idle := 0 // the last entry can be written just after the agent has stopped
	for until := time.Now().Add(wait); ; time.Sleep(min(huntTalkPoll, max(0, time.Until(until)))) {
		var text, failed string
		var over bool
		var err error
		if t.entry == "" {
			text, failed, over, err = h.sideAnswer(t, now.ID)
		} else {
			text, failed, over, err = h.talkAnswer(t, since)
		}
		switch {
		case text != "":
			return done + ". Answer of " + t.who + ":\n" + clipRunes(text, huntAnswerMax)
		case failed != "":
			return done + ", but " + t.who + " could not answer: " + clipRunes(failed, 1000)
		case over && err == nil:
			if idle++; idle > 2 {
				return done + ", but " + t.who + " stopped without an answer. " + t.later
			}
		}
		if !time.Now().Before(until) {
			if err != nil {
				return done + ", but the answer could not be read. " + t.later
			}
			return fmt.Sprintf("%s. No answer yet after %d s, %s still works on it. Do not send it again. %s", done, int(wait.Seconds()), t.who, t.later)
		}
	}
}

// sideAnswer reads the answer to one side question.
func (h *huntActionCall) sideAnswer(t huntTalk, id string) (text, failed string, over bool, err error) {
	var rows huntTalkRows
	if err = h.get(t.list, &rows); err != nil {
		return "", "", false, err
	}
	for _, r := range rows.Items {
		switch {
		case r.ID != id:
		case r.Status == "running":
			return "", "", false, nil
		case r.Status == "completed":
			return r.Answer, "", true, nil
		default:
			return "", cmp.Or(r.Error, r.Status), true, nil
		}
	}
	return "", "", true, nil
}

// talkAnswer reads the entry a turn of an agent ends with, or the error it stopped at.
func (h *huntActionCall) talkAnswer(t huntTalk, since int64) (text, failed string, over bool, err error) {
	var now struct {
		Running bool `json:"running"`
	}
	if t.state != "" {
		if err = h.get(t.state, &now); err != nil || now.Running {
			return "", "", false, err
		}
	}
	var rows huntTalkRows
	if err = h.get(t.list, &rows); err != nil || rows.Running {
		return "", "", false, err
	}
	for _, r := range rows.Items {
		if r.Seq <= since || r.Kind != "result" && !(r.Kind == "text" && r.Failed) {
			continue
		}
		if r.Failed {
			failed = r.Summary
			continue
		}
		var whole struct {
			Detail string `json:"detail"`
		}
		if h.get(fmt.Sprintf(t.entry, r.Seq), &whole) != nil {
			whole.Detail = ""
		}
		return cmp.Or(strings.TrimSpace(whole.Detail), r.Summary), "", true, nil
	}
	return "", failed, true, nil
}
