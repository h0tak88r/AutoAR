package api

import (
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// The news of the hunts, in the bell of the app and on their Discord channels: one that
// started, ended or paused itself, and what waits for a person. Members read both, so
// passwords and tokens are hidden. Everything is told once, and what happens in one round
// is one card for each sort of news.

const (
	huntWaitingKey = "hunt_engine.waiting"
	huntToldKey    = "hunt_engine.news"

	huntNewsLines   = 8    // of one card
	huntToldMax     = 5000 // blockers remembered
	huntNewsOverlap = time.Minute
)

type huntQuestion struct {
	ID       string `json:"id"`
	TaskID   int64  `json:"task_id"`
	Task     string `json:"task"`
	IntentID int64  `json:"intent_id"`
	Question string `json:"question"`
	Paused   bool   `json:"paused"` // the hunt paused itself, and Question says why
	Again    bool   `json:"again"`  // another question asks for the same
}

type huntRun struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"` // created until it first runs
	Running  bool   `json:"running"`
	EndedAt  int64  `json:"ended_at"` // microseconds since 1970; 0 while it is not over
	Budget   bool   `json:"budget"`   // its budget ended it
	Seconds  int64  `json:"seconds"`
	Goals    int    `json:"goals"`
	GoalsMet int    `json:"goals_met"`
	Critical int    `json:"critical"`
	High     int    `json:"high"`
	Medium   int    `json:"medium"`
	Low      int    `json:"low"`
	Checks   int    `json:"checks"` // still open
}

type huntBlocker struct {
	ID     int64   `json:"id"`
	TaskID int64   `json:"task_id"`
	Task   string  `json:"task"`
	Kind   string  `json:"kind"` // failed: a check that ended with an error; fact: what an agent wrote
	Text   string  `json:"text"`
	Needs  string  `json:"needs"`
	Intent string  `json:"intent"`
	Since  int64   `json:"since"` // microseconds since 1970
	Same   []int64 `json:"same"`  // the others that need the same
	First  int64   `json:"first"` // since of the oldest of all these
}

type huntApproval struct {
	ID        int64  `json:"id"`
	TaskID    int64  `json:"task_id"` // 0 in a chat
	Task      string `json:"task"`
	Host      string `json:"host"`    // what is to be opened, if anything
	Command   string `json:"command"` // the call, "" when it only asks for a host; in one line but for the code of py_exec
	Reason    string `json:"reason"`
	Unlisted  bool   `json:"unlisted"`   // the program does not list that host
	InBlocker bool   `json:"in_blocker"` // it also waits among the blockers of the hunt
	Again     bool   `json:"again"`      // another one asks for the same
}

// huntNews is what the engine says about its hunts now. The hunts are those that are not
// over and those that ended lately.
type huntNews struct {
	Hunts     []huntRun      `json:"hunts"` // nil from an engine that does not tell yet
	Blockers  []huntBlocker  `json:"blockers"`
	Approvals []huntApproval `json:"approvals"`
	Questions []huntQuestion `json:"questions"`
}

// huntNewsTold is what was told already, next to the questions and approvals in huntWaitingKey.
// Times are in microseconds since 1970.
type huntNewsTold struct {
	Since    int64             `json:"since"`    // from when on news is told: what is older is no news
	EndedTo  int64             `json:"ended_to"` // the end that was seen last
	Started  []int64           `json:"started"`  // hunts that are not over
	Blockers []huntToldBlocker `json:"blockers"`
}

// huntToldBlocker is a blocker with its time: a check that fails again after it was run once
// more has the same number.
type huntToldBlocker struct {
	ID int64 `json:"id"`
	At int64 `json:"at"`
}

func huntToldSoFar() (told huntNewsTold, err error) {
	saved, err := db.GetSetting(huntToldKey)
	_ = json.Unmarshal([]byte(saved), &told)
	return told, err
}

// endedAfter is the time from which on the engine names the hunts that ended; 0 asks for none.
func (t huntNewsTold) endedAfter() int64 {
	if t.Since == 0 {
		return 0
	}
	return t.EndedTo - huntNewsOverlap.Microseconds()
}

// tellHuntNews tells what was not told yet. It is noted before it is sent: a card that is
// lost is better than one that comes every minute.
func tellHuntNews(news huntNews, told huntNewsTold, hide *strings.Replacer) error {
	if news.Hunts == nil {
		return nil
	}
	saved, err := db.GetSetting(huntWaitingKey)
	if err != nil {
		return err
	}
	var waited, waits []string
	_ = json.Unmarshal([]byte(saved), &waited)
	isNew := func(key string) bool {
		waits = append(waits, key)
		return !slices.Contains(waited, key)
	}
	m := huntNewsMask{hide}
	var paused, needs, approvals []huntNewsLine
	for _, q := range news.Questions {
		switch {
		case !isNew("q"+q.ID) || q.Again: // noted all the same: it can stand alone later
		case q.Paused:
			paused = append(paused, m.line(q.TaskID, q.Task, strings.TrimPrefix(q.Question, "Paused: "), ""))
		default:
			tab := "&tab=broadcast" // on top of it, with a field for the answer
			if q.IntentID == 0 {
				tab = "&tab=sessions&session=main:0" // the hunt itself waits, its planner reads the answer
			}
			needs = append(needs, m.line(q.TaskID, q.Task, q.Question, tab))
		}
	}
	for _, a := range news.Approvals {
		if isNew("a"+strconv.FormatInt(a.ID, 10)) && !a.Again {
			tab := "&tab=intercept"
			if a.InBlocker {
				tab = "&tab=broadcast"
			}
			a.Command = huntCommandLine(m.hide.Replace(a.Command))
			if strings.Contains(a.Command, "\n") { // a script is one row of the card, so that its reason stays below it
				a.Command = huntScriptLine.ReplaceAllString(redactHuntText(a.Command), " ⏎ ")
			}
			approvals = append(approvals, m.line(a.TaskID, a.Task, a.text(), tab))
		}
	}
	next, started, ended, blockers := told.after(news, time.Now())
	for _, b := range blockers {
		needs = append(needs, m.line(b.TaskID, b.Task, b.text(), "&tab=broadcast"))
	}

	if !slices.Equal(waited, waits) {
		raw, _ := json.Marshal(waits)
		if err := db.SetSetting(huntWaitingKey, string(raw)); err != nil {
			return err
		}
	}
	was, _ := json.Marshal(told)
	if raw, _ := json.Marshal(next); string(raw) != string(was) {
		if err := db.SetSetting(huntToldKey, string(raw)); err != nil {
			return err
		}
	}

	tellHuntLines(huntNewsCard{to: "hunts_waiting", kind: "hunt_operator", one: "AutoAi waits for an approval", many: "AutoAi waits for %d approvals", tab: "&tab=intercept", all: "/system/intercept/", level: "warn"}, approvals)
	tellHuntLines(huntNewsCard{to: "hunts_waiting", kind: "hunt_operator", one: "AutoAi needs you", many: "AutoAi needs you for %d things", tab: "&tab=broadcast", level: "warn"}, needs)
	tellHuntLines(huntNewsCard{to: "hunts_runs", kind: "hunt_operator", one: "An AutoAi run paused itself", many: "%d AutoAi runs paused themselves", level: "warn"}, paused)
	var began, over []huntNewsLine
	for _, h := range started {
		began = append(began, m.line(h.ID, h.Name, "", ""))
	}
	card := huntNewsCard{to: "hunts_runs", kind: "hunt_news", one: "An AutoAi run ended", many: "%d AutoAi runs ended", level: "ok"}
	for _, h := range ended {
		if h.stopped() {
			card.one, card.level = "An AutoAi run stopped by itself", "warn"
		}
		over = append(over, m.line(h.ID, h.Name, h.result(), ""))
	}
	tellHuntLines(huntNewsCard{to: "hunts_runs", kind: "hunt_news", one: "An AutoAi run started", many: "%d AutoAi runs started"}, began)
	tellHuntLines(card, over)
	return nil
}

// after compares the news with what was told: what is noted now, and what is new. The first
// time everything that is there is noted and nothing is new.
func (t huntNewsTold) after(news huntNews, now time.Time) (next huntNewsTold, started, ended []huntRun, blockers []huntBlocker) {
	first := t.Since == 0
	next = t
	if first {
		next.Since, next.EndedTo = now.UnixMicro(), now.UnixMicro()
	}
	next.Started = []int64{} // one that was deleted is forgotten
	for _, h := range news.Hunts {
		known := slices.Contains(t.Started, h.ID)
		switch {
		case h.EndedAt > 0:
			if known || h.EndedAt > t.EndedTo {
				ended = append(ended, h)
			}
			next.EndedTo = max(next.EndedTo, h.EndedAt)
			continue
		case first:
			known = h.Status != "created"
		case !known && h.Running:
			started, known = append(started, h), true
		}
		if known {
			next.Started = append(next.Started, h.ID)
		}
	}
	next.Blockers = slices.Clone(t.Blockers)
	for _, b := range news.Blockers {
		if b.Since <= next.Since {
			continue
		}
		// Another check that needs what was told is no news: one answer does for both.
		all := append([]int64{b.ID}, b.Same...)
		if !slices.ContainsFunc(t.Blockers, func(told huntToldBlocker) bool { return told.At >= b.First && slices.Contains(all, told.ID) }) {
			blockers = append(blockers, b)
		}
		next.Blockers = slices.DeleteFunc(next.Blockers, func(told huntToldBlocker) bool { return slices.Contains(all, told.ID) })
		for _, id := range all {
			next.Blockers = append(next.Blockers, huntToldBlocker{id, b.Since})
		}
	}
	next.Blockers = next.Blockers[max(0, len(next.Blockers)-huntToldMax):]
	return next, started, ended, blockers
}

func (a huntApproval) text() string {
	out := a.Command
	if a.Host != "" {
		out = "open " + a.Host
		if a.Command != "" { // the same click lets it run
			out += " for: " + a.Command
		}
	}
	if a.Unlisted { // above the words of the agent
		out += "\nThe program does not list this host."
	}
	if a.Reason != "" {
		out += "\nReason: " + a.Reason
	}
	return out
}

// text is the blocker as the agent wrote it, with Tried, Result and Need. What it needs is
// added when that does not say it.
func (b huntBlocker) text() string {
	if b.Kind == "failed" {
		return "a check failed: " + b.Intent + "\nResult: " + b.Text + "\nNeed: run it again, or close it as not needed"
	}
	if b.Needs == "" || strings.Contains(b.Text, b.Needs) || strings.Contains(b.Text, "Need: ") {
		return b.Text
	}
	return b.Text + "\nNeed: " + b.Needs
}

// stopped reports whether the hunt ended without being done.
func (h huntRun) stopped() bool { return h.Status != "done" || h.Budget }

// result says how a hunt ended and what it brought.
func (h huntRun) result() string {
	out := "ended"
	switch {
	case h.Status == "failed":
		out = "stopped with an error, which its page names,"
	case h.Budget:
		out = "stopped because its budget is used up,"
	case h.stopped():
		out = "stopped at its time limit,"
	}
	if ran := (time.Duration(h.Seconds) * time.Second).Round(time.Minute); ran > 0 {
		out += " after " + strings.TrimSuffix(ran.String(), "0s") + "."
	} else {
		out += " after less than a minute."
	}
	if h.Goals > 0 {
		out += fmt.Sprintf(" Goals met: %d of %d.", h.GoalsMet, h.Goals)
	}
	var found []string
	for _, f := range []struct {
		n   int
		sev string
	}{{h.Critical, "critical"}, {h.High, "high"}, {h.Medium, "medium"}, {h.Low, "low"}} {
		if f.n > 0 {
			found = append(found, fmt.Sprintf("%d %s", f.n, f.sev))
		}
	}
	out += " Findings: " + firstNonEmptyStr(strings.Join(found, ", "), "none") + "."
	if h.Checks > 0 {
		out += fmt.Sprintf(" Checks still open: %d.", h.Checks)
	}
	return out
}

// ── The cards ────────────────────────────────────────────────────────────────

// huntNewsLine is one thing that happened, and where in the hunt it is settled.
type huntNewsLine struct {
	hunt            int64
	name, text, tab string
}

type huntNewsMask struct{ hide *strings.Replacer }

func (m huntNewsMask) line(hunt int64, name, text, tab string) huntNewsLine {
	name = strings.Join(strings.Fields(m.hide.Replace(name)), " ")
	if hunt == 0 {
		name = "A chat"
	}
	return huntNewsLine{hunt: hunt, name: clipRunes(firstNonEmptyStr(name, "AutoAi run "+strconv.FormatInt(hunt, 10)), 100),
		text: strings.TrimSpace(redactHuntText(m.hide.Replace(text))), tab: tab}
}

type huntNewsCard struct {
	to        string // the kind on Discord
	kind      string // in the bell
	one, many string // the title, many with the number
	tab       string // of a hunt with several lines that lead to different places
	all       string // the page with those of several hunts; "" is the list of hunts
	level     string
}

// tellHuntLines puts what happened into one card. A single line leads to its own place, and
// so do several with the same one.
func tellHuntLines(c huntNewsCard, lines []huntNewsLine) {
	if len(lines) == 0 {
		return
	}
	n := db.Notification{Kind: c.kind, Title: c.one, Link: huntPagePrefix + c.all}
	tab, most := lines[0].tab, 900
	if len(lines) > 1 {
		n.Title, most = fmt.Sprintf(c.many, len(lines)), 300
		if slices.ContainsFunc(lines, func(l huntNewsLine) bool { return l.tab != tab }) {
			tab = c.tab
		}
	}
	hunt := lines[0].hunt
	if hunt > 0 && !slices.ContainsFunc(lines, func(l huntNewsLine) bool { return l.hunt != hunt }) {
		n.Link = huntPagePrefix + huntTaskPath(strconv.FormatInt(hunt, 10)) + tab
	}
	var body []string
	for i, l := range lines {
		if i == huntNewsLines {
			body = append(body, fmt.Sprintf("and %d more", len(lines)-i))
			break
		}
		if l.text != "" {
			l.name += ": " + clipRows(l.text, most)
		}
		body = append(body, l.name)
	}
	n.Body = strings.Join(body, "\n")
	huntTellAs(c.to, n, c.level)
}

// clipRows cuts s to about most characters. The longest rows are cut first, so that much text
// in one does not take the others away: what is needed stands in the last.
func clipRows(s string, most int) string {
	rows := strings.Split(s, "\n")
	widest := most
	for ; widest > 40; widest-- {
		total := -1 // no line break after the last
		for _, row := range rows {
			total += min(len([]rune(row)), widest) + 1
		}
		if total <= most {
			break
		}
	}
	for i, row := range rows {
		rows[i] = clipRunes(row, widest)
	}
	return clipRunes(strings.Join(rows, "\n"), most+len(rows))
}

// huntTell puts a notice into the app and onto the channel for that kind of news.
func huntTell(to string, n db.Notification) { huntTellAs(to, n, "") }

// huntTellAs is huntTell with the level that colours the card.
func huntTellAs(to string, n db.Notification, level string) {
	if err := db.CreateNotification(n); err != nil {
		log.Printf("[hunt-engine] notification failed: %v", err)
	}
	if n.Kind == huntModelNotifKind { // members can read the channel
		n.Body = "An admin sees more in Settings, AI Providers."
	}
	huntNotifyChannel(to, utils.DiscordCard{Title: n.Title, URL: n.Link, Text: utils.DiscordEscape(n.Body), Level: level})
}
