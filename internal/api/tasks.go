package api

// Tasks: a board of hunting engagements. Each engagement is a program you are
// working (or plan to): its platform and URL, a status column (not started,
// in progress, on hold, done), priority and dates, a methodology checklist,
// a timeline of notes plus automatic events (status moves, linked findings),
// and the findings it produced — linked by id and resolved live, so a card
// always shows each finding's current title, severity and Findings label.
//
// The board is one JSON document in the settings table, like the Money data:
// a single operator edits it, and every write is a read-modify-write under
// tasksMu.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const (
	tasksKey           = "tasks_engagements"
	tasksMaxEngagement = 500
	tasksMaxEntries    = 500 // notes + events per engagement
	tasksMaxNoteLen    = 5000
	tasksMaxChecklist  = 200 // the methodology steps plus every test added from the coverage map or by an agent
	tasksMaxFindings   = 200
	tasksMaxTags       = 8
	tasksStaleAfter    = 7 * 24 * time.Hour
)

var (
	tasksMu sync.Mutex

	taskStatuses   = []string{"not_started", "in_progress", "on_hold", "done"}
	taskPlatforms  = []string{"h1", "ywh", "bc", "it", "sa", "bizone", "private", "other"}
	taskPriorities = []string{"low", "normal", "high"}
	// A card is a hunting engagement (a program, with the methodology
	// checklist and platform) or a plain to-do task.
	taskKinds = []string{"task", "engagement"}

	taskStatusLabels = map[string]string{
		"not_started": "Not started", "in_progress": "In progress", "on_hold": "On hold", "done": "Done",
	}

	// The checklist a new engagement starts with; edit it freely per card.
	taskDefaultChecklist = []string{
		"Read the scope, rules and out-of-scope list",
		"Recon: subdomains, assets and tech stack",
		"Map the app: roles, flows and API surface",
		"Authentication and session handling",
		"Access control (IDOR / BOLA / privilege escalation)",
		"Injection and input handling",
		"Business logic and race conditions",
		"Write up and report the findings",
	}
)

// TaskEntry is one line of an engagement's timeline: a note you wrote or an
// event AutoAR recorded (kind "event").
type TaskEntry struct {
	ID   string `json:"id"`
	At   string `json:"at"`
	Kind string `json:"kind"` // note | event
	Text string `json:"text"`
}

// TaskCheckItem is one checklist step.
// A step is a row of the engagement's step table. Done says whether it is
// done (what the checkboxes and the MCP tick); Status says more about a step
// that is not: doing or blocked. The rest are optional columns.
type TaskCheckItem struct {
	ID       string  `json:"id"`
	Text     string  `json:"text"`
	Done     bool    `json:"done"`
	Status   string  `json:"status,omitempty"`   // todo | doing | blocked | done ("" = todo); follows Done
	Priority string  `json:"priority,omitempty"` // low | normal | high
	Who      string  `json:"who,omitempty"`      // who works it: a person or an agent
	Note     string  `json:"note,omitempty"`     // one line, e.g. what blocks it
	Findings []int64 `json:"finding_ids,omitempty"`
}

// taskStepStatuses are a step's statuses, in board order.
var taskStepStatuses = []string{"todo", "doing", "blocked", "done"}

// TaskEngagement is one card on the board.
type TaskEngagement struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"` // engagement | task; cards from before kinds are engagements
	Name       string          `json:"name"`
	Platform   string          `json:"platform"`
	ProgramURL string          `json:"program_url"`
	Status     string          `json:"status"`
	Priority   string          `json:"priority"`
	Tags       []string        `json:"tags"`
	StartDate  string          `json:"start_date"`
	DueDate    string          `json:"due_date"`
	DoneDate   string          `json:"done_date"`
	Checklist  []TaskCheckItem `json:"checklist"`
	Entries    []TaskEntry     `json:"entries"`
	FindingIDs []int64         `json:"finding_ids"`
	CreatedAt  string          `json:"created_at"`
	UpdatedAt  string          `json:"updated_at"`
	// Source marks a card AutoAR added ("program:h1|acme" for a new-program
	// alert); empty for cards made by hand. Not settable through the API.
	Source string `json:"source,omitempty"`
}

// taskPatch is a partial update: nil fields are left alone.
type taskPatch struct {
	Kind       *string          `json:"kind"`
	Name       *string          `json:"name"`
	Platform   *string          `json:"platform"`
	ProgramURL *string          `json:"program_url"`
	Status     *string          `json:"status"`
	Priority   *string          `json:"priority"`
	Tags       *[]string        `json:"tags"`
	StartDate  *string          `json:"start_date"`
	DueDate    *string          `json:"due_date"`
	Checklist  *[]TaskCheckItem `json:"checklist"`
	FindingIDs *[]int64         `json:"finding_ids"`
}

// taskInputError is a problem with the request, answered with HTTP 400.
type taskInputError struct{ msg string }

func (e taskInputError) Error() string { return e.msg }

func taskBad(format string, args ...any) error {
	return taskInputError{msg: fmt.Sprintf(format, args...)}
}

var errTaskNotFound = errors.New("task not found")

func taskNewID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func taskNow() time.Time { return time.Now().UTC() }

func taskOneOf(v string, allowed []string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

func taskClip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len([]rune(s)) > n {
		s = string([]rune(s)[:n])
	}
	return s
}

func taskDate(field, v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if _, err := time.Parse("2006-01-02", v); err != nil {
		return "", taskBad("%s must be YYYY-MM-DD", field)
	}
	return v, nil
}

func taskProgramURL(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if len(v) > 500 {
		return "", taskBad("program_url is longer than 500 characters")
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", taskBad("program_url must be an http(s) URL")
	}
	return v, nil
}

func loadTasks() ([]TaskEngagement, error) {
	raw, err := db.GetSetting(tasksKey)
	if err != nil {
		return nil, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []TaskEngagement{}, nil
	}
	var out []TaskEngagement
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("tasks: stored board is unreadable: %w", err)
	}
	for i := range out {
		out[i].normalize()
	}
	return out, nil
}

func saveTasks(list []TaskEngagement) error {
	if list == nil {
		list = []TaskEngagement{}
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return db.SetSetting(tasksKey, string(b))
}

// taskAddEntry appends to the timeline. At the cap the oldest event makes
// room; notes are never dropped, so a full timeline rejects a new note.
func taskAddEntry(e *TaskEngagement, kind, text string, at time.Time) error {
	if len(e.Entries) >= tasksMaxEntries {
		dropped := false
		for i, x := range e.Entries {
			if x.Kind == "event" {
				e.Entries = append(e.Entries[:i], e.Entries[i+1:]...)
				dropped = true
				break
			}
		}
		if !dropped {
			if kind == "event" {
				return nil
			}
			return taskBad("this card already has %d notes", tasksMaxEntries)
		}
	}
	e.Entries = append(e.Entries, TaskEntry{ID: taskNewID(), At: at.Format(time.RFC3339), Kind: kind, Text: text})
	return nil
}

// taskCheckFindings validates finding ids: positive, deduplicated, existing.
func taskCheckFindings(ids []int64) ([]int64, error) {
	seen := map[int64]bool{}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, taskBad("finding ids must be positive")
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) > tasksMaxFindings {
		return nil, taskBad("at most %d findings per card", tasksMaxFindings)
	}
	if len(out) == 0 {
		return out, nil
	}
	refs, err := db.FindingRefs(out)
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, id := range out {
		if _, ok := refs[id]; !ok {
			missing = append(missing, "#"+strconv.FormatInt(id, 10))
		}
	}
	if len(missing) > 0 {
		return nil, taskBad("no such finding: %s", strings.Join(missing, ", "))
	}
	return out, nil
}

// taskApply validates p and applies it to e, recording status moves and
// newly linked findings on the timeline.
func taskApply(e *TaskEngagement, p taskPatch, now time.Time) error {
	today := now.Format("2006-01-02")
	if p.Name != nil {
		name := taskClip(*p.Name, 120)
		if name == "" {
			return taskBad("name is required")
		}
		e.Name = name
	}
	if p.Kind != nil {
		v := strings.ToLower(strings.TrimSpace(*p.Kind))
		if v == "" {
			v = "engagement"
		}
		if !taskOneOf(v, taskKinds) {
			return taskBad("kind must be task or engagement")
		}
		e.Kind = v
	}
	if p.Platform != nil {
		v := strings.ToLower(strings.TrimSpace(*p.Platform))
		if v == "" {
			v = "other"
		}
		if !taskOneOf(v, taskPlatforms) {
			return taskBad("platform must be one of %s", strings.Join(taskPlatforms, ", "))
		}
		e.Platform = v
	}
	if p.ProgramURL != nil {
		v, err := taskProgramURL(*p.ProgramURL)
		if err != nil {
			return err
		}
		e.ProgramURL = v
	}
	if p.Priority != nil {
		v := strings.ToLower(strings.TrimSpace(*p.Priority))
		if !taskOneOf(v, taskPriorities) {
			return taskBad("priority must be one of %s", strings.Join(taskPriorities, ", "))
		}
		e.Priority = v
	}
	if p.Tags != nil {
		seen := map[string]bool{}
		tags := []string{}
		for _, t := range *p.Tags {
			t = taskClip(t, 24)
			if t == "" || seen[strings.ToLower(t)] {
				continue
			}
			seen[strings.ToLower(t)] = true
			tags = append(tags, t)
		}
		if len(tags) > tasksMaxTags {
			return taskBad("at most %d tags", tasksMaxTags)
		}
		e.Tags = tags
	}
	if p.StartDate != nil {
		v, err := taskDate("start_date", *p.StartDate)
		if err != nil {
			return err
		}
		e.StartDate = v
	}
	if p.DueDate != nil {
		v, err := taskDate("due_date", *p.DueDate)
		if err != nil {
			return err
		}
		e.DueDate = v
	}
	if p.Checklist != nil {
		// A client that knows only text and done (an agent)
		// keeps the columns it did not send: they carry over by id, or by text.
		oldByID, oldByText := map[string]TaskCheckItem{}, map[string]TaskCheckItem{}
		for _, it := range e.Checklist {
			oldByID[it.ID] = it
			oldByText[strings.ToLower(it.Text)] = it
		}
		items := []TaskCheckItem{}
		for _, it := range *p.Checklist {
			text := taskClip(it.Text, 300) // as long as a step the coverage map or an agent adds
			if text == "" {
				continue
			}
			id := strings.TrimSpace(it.ID)
			if id == "" || len(id) > 32 {
				id = taskNewID()
			}
			old, ok := oldByID[id]
			if !ok {
				old = oldByText[strings.ToLower(text)]
			}
			step := TaskCheckItem{ID: id, Text: text, Done: it.Done, Status: it.Status, Priority: it.Priority, Who: it.Who, Note: it.Note, Findings: it.Findings}
			inherited := step.Status == "" && step.Priority == "" && step.Who == "" && step.Note == "" && step.Findings == nil
			if inherited {
				step.Status, step.Priority, step.Who, step.Note, step.Findings = old.Status, old.Priority, old.Who, old.Note, old.Findings
			}
			if err := taskStepClean(&step); err != nil {
				return err
			}
			if inherited {
				step.Done = it.Done // the client's tick wins over the status it did not send
			}
			items = append(items, step)
		}
		if len(items) > tasksMaxChecklist {
			return taskBad("at most %d checklist items", tasksMaxChecklist)
		}
		e.Checklist = items
	}
	if p.FindingIDs != nil {
		ids, err := taskCheckFindings(*p.FindingIDs)
		if err != nil {
			return err
		}
		had := map[int64]bool{}
		for _, id := range e.FindingIDs {
			had[id] = true
		}
		var added []string
		for _, id := range ids {
			if !had[id] {
				added = append(added, "#"+strconv.FormatInt(id, 10))
			}
		}
		e.FindingIDs = ids
		if len(added) > 0 {
			if err := taskAddEntry(e, "event", "Linked finding "+strings.Join(added, ", "), now); err != nil {
				return err
			}
		}
	}
	if p.Status != nil {
		v := strings.ToLower(strings.TrimSpace(*p.Status))
		if !taskOneOf(v, taskStatuses) {
			return taskBad("status must be one of %s", strings.Join(taskStatuses, ", "))
		}
		if v != e.Status {
			if e.Status != "" {
				if err := taskAddEntry(e, "event", "Moved to "+taskStatusLabels[v], now); err != nil {
					return err
				}
			}
			e.Status = v
			if v == "in_progress" && e.StartDate == "" {
				e.StartDate = today
			}
			if v == "done" {
				e.DoneDate = today
			} else {
				e.DoneDate = ""
			}
		}
	}
	return nil
}

// normalize keeps list fields as JSON arrays (never null) for the UI.
func (e *TaskEngagement) normalize() {
	if e.Kind == "" {
		e.Kind = "engagement"
	}
	if e.Tags == nil {
		e.Tags = []string{}
	}
	if e.Checklist == nil {
		e.Checklist = []TaskCheckItem{}
	}
	for i := range e.Checklist { // Done is what was ticked: the status follows it
		it := &e.Checklist[i]
		switch {
		case it.Done:
			it.Status = "done"
		case it.Status == "done" || it.Status == "todo":
			it.Status = ""
		}
	}
	if e.Entries == nil {
		e.Entries = []TaskEntry{}
	}
	if e.FindingIDs == nil {
		e.FindingIDs = []int64{}
	}
}

func taskFind(list []TaskEngagement, id string) int {
	for i := range list {
		if list[i].ID == id {
			return i
		}
	}
	return -1
}

// taskCreate adds a card. A new card starts not started, normal priority; an
// engagement gets the methodology checklist unless the request brings its
// own, a plain task starts with none.
func taskCreate(p taskPatch) (TaskEngagement, error) {
	if p.Name == nil || strings.TrimSpace(*p.Name) == "" {
		return TaskEngagement{}, taskBad("name is required")
	}
	tasksMu.Lock()
	defer tasksMu.Unlock()
	list, err := loadTasks()
	if err != nil {
		return TaskEngagement{}, err
	}
	if len(list) >= tasksMaxEngagement {
		return TaskEngagement{}, taskBad("the board already holds %d cards", tasksMaxEngagement)
	}
	now := taskNow()
	e := TaskEngagement{
		ID: taskNewID(), Platform: "other", Status: "not_started", Priority: "normal",
		Tags: []string{}, Entries: []TaskEntry{}, FindingIDs: []int64{},
		CreatedAt: now.Format(time.RFC3339),
	}
	e.Kind = "engagement"
	if p.Kind != nil && strings.EqualFold(strings.TrimSpace(*p.Kind), "task") {
		e.Kind = "task"
	}
	if e.Kind == "engagement" {
		for _, text := range taskDefaultChecklist {
			e.Checklist = append(e.Checklist, TaskCheckItem{ID: taskNewID(), Text: text})
		}
	}
	if err := taskAddEntry(&e, "event", "Created", now); err != nil {
		return TaskEngagement{}, err
	}
	if err := taskApply(&e, p, now); err != nil {
		return TaskEngagement{}, err
	}
	e.normalize()
	e.UpdatedAt = now.Format(time.RFC3339)
	list = append(list, e)
	if err := saveTasks(list); err != nil {
		return TaskEngagement{}, err
	}
	return e, nil
}

// taskMutate loads the board, applies fn to one engagement and saves.
func taskMutate(id string, fn func(e *TaskEngagement, now time.Time) error) (TaskEngagement, error) {
	tasksMu.Lock()
	defer tasksMu.Unlock()
	list, err := loadTasks()
	if err != nil {
		return TaskEngagement{}, err
	}
	i := taskFind(list, strings.TrimSpace(id))
	if i < 0 {
		return TaskEngagement{}, errTaskNotFound
	}
	now := taskNow()
	e := list[i]
	// Work on copies so a rejected change leaves the stored card untouched.
	e.Tags = append([]string(nil), e.Tags...)
	e.Checklist = append([]TaskCheckItem(nil), e.Checklist...)
	e.Entries = append([]TaskEntry(nil), e.Entries...)
	e.FindingIDs = append([]int64(nil), e.FindingIDs...)
	if err := fn(&e, now); err != nil {
		return TaskEngagement{}, err
	}
	e.normalize()
	e.UpdatedAt = now.Format(time.RFC3339)
	list[i] = e
	if err := saveTasks(list); err != nil {
		return TaskEngagement{}, err
	}
	return e, nil
}

func taskUpdate(id string, p taskPatch) (TaskEngagement, error) {
	return taskMutate(id, func(e *TaskEngagement, now time.Time) error { return taskApply(e, p, now) })
}

func taskAddNote(id, text string) (TaskEngagement, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return TaskEngagement{}, taskBad("note text is required")
	}
	if len([]rune(text)) > tasksMaxNoteLen {
		return TaskEngagement{}, taskBad("a note is limited to %d characters", tasksMaxNoteLen)
	}
	return taskMutate(id, func(e *TaskEngagement, now time.Time) error { return taskAddEntry(e, "note", text, now) })
}

func taskDeleteEntry(id, entryID string) (TaskEngagement, error) {
	return taskMutate(id, func(e *TaskEngagement, _ time.Time) error {
		for i, x := range e.Entries {
			if x.ID == entryID {
				e.Entries = append(e.Entries[:i], e.Entries[i+1:]...)
				return nil
			}
		}
		return taskBad("no such note")
	})
}

// taskLinkFindings adds finding ids to an engagement, keeping existing links.
func taskLinkFindings(id string, ids []int64) (TaskEngagement, error) {
	return taskMutate(id, func(e *TaskEngagement, now time.Time) error {
		all := append(append([]int64(nil), e.FindingIDs...), ids...)
		return taskApply(e, taskPatch{FindingIDs: &all}, now)
	})
}

func taskDelete(id string) error {
	tasksMu.Lock()
	defer tasksMu.Unlock()
	list, err := loadTasks()
	if err != nil {
		return err
	}
	i := taskFind(list, strings.TrimSpace(id))
	if i < 0 {
		return errTaskNotFound
	}
	gone := list[i]
	if err := saveTasks(append(list[:i], list[i+1:]...)); err != nil {
		return err
	}
	return db.LeaveEngagementCard(engagementScope(gone))
}

// taskView is an engagement as the board shows it: the stored card plus its
// findings resolved live and the derived badges.
type taskView struct {
	TaskEngagement
	Findings      []taskFindingView `json:"findings"`
	ChecklistDone int               `json:"checklist_done"`
	Notes         int               `json:"notes"`
	Stale         bool              `json:"stale"`
	Overdue       bool              `json:"overdue"`
	Reportable    int               `json:"reportable"`
}

type taskFindingView struct {
	db.FindingRef
	Missing bool `json:"missing,omitempty"`
}

type taskStats struct {
	ByStatus   map[string]int `json:"by_status"`
	Findings   int            `json:"findings"`
	Reportable int            `json:"reportable"`
	Reported   int            `json:"reported"`
	Overdue    int            `json:"overdue"`
	Stale      int            `json:"stale"`
}

var taskPriorityRank = map[string]int{"high": 0, "normal": 1, "low": 2}

func taskViews(list []TaskEngagement, now time.Time) ([]taskView, taskStats) {
	var ids []int64
	for _, e := range list {
		ids = append(ids, e.FindingIDs...)
	}
	refs, err := db.FindingRefs(ids)
	if err != nil {
		refs = map[int64]db.FindingRef{} // the board still renders; findings show as missing
	}
	stats := taskStats{ByStatus: map[string]int{}}
	for _, s := range taskStatuses {
		stats.ByStatus[s] = 0
	}
	today := now.Format("2006-01-02")
	out := make([]taskView, 0, len(list))
	for _, e := range list {
		v := taskView{TaskEngagement: e, Findings: []taskFindingView{}}
		for _, it := range e.Checklist {
			if it.Done {
				v.ChecklistDone++
			}
		}
		for _, x := range e.Entries {
			if x.Kind == "note" {
				v.Notes++
			}
		}
		for _, id := range e.FindingIDs {
			ref, ok := refs[id]
			if !ok {
				v.Findings = append(v.Findings, taskFindingView{FindingRef: db.FindingRef{ID: id}, Missing: true})
				continue
			}
			v.Findings = append(v.Findings, taskFindingView{FindingRef: ref})
			switch ref.Stage {
			case "reportable":
				v.Reportable++
				stats.Reportable++
			case "reported":
				stats.Reported++
			}
		}
		if updated, err := time.Parse(time.RFC3339, e.UpdatedAt); err == nil && e.Status == "in_progress" && now.Sub(updated) >= tasksStaleAfter {
			v.Stale = true
			stats.Stale++
		}
		if e.DueDate != "" && e.Status != "done" && e.DueDate < today {
			v.Overdue = true
			stats.Overdue++
		}
		stats.ByStatus[e.Status]++
		stats.Findings += len(e.FindingIDs)
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if taskPriorityRank[a.Priority] != taskPriorityRank[b.Priority] {
			return taskPriorityRank[a.Priority] < taskPriorityRank[b.Priority]
		}
		if (a.DueDate == "") != (b.DueDate == "") {
			return a.DueDate != ""
		}
		if a.DueDate != b.DueDate {
			return a.DueDate < b.DueDate
		}
		return a.UpdatedAt > b.UpdatedAt
	})
	return out, stats
}

func taskViewOf(e TaskEngagement) taskView {
	views, _ := taskViews([]TaskEngagement{e}, taskNow())
	return views[0]
}

// ── HTTP ─────────────────────────────────────────────────────────────────

func taskRespondErr(c *gin.Context, err error) {
	var input taskInputError
	switch {
	case errors.As(err, &input):
		c.JSON(http.StatusBadRequest, gin.H{"error": input.Error()})
	case errors.Is(err, errTaskNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}

// taskViewFor is a card as the caller sees it: a member's view leaves out
// the findings from private scans (taskHidePrivate).
func taskViewFor(c *gin.Context, e TaskEngagement) taskView {
	return taskViewOf(taskHidePrivate(e, !requestIsAdmin(c)))
}

// GET /api/tasks
func apiListTasks(c *gin.Context) {
	tasksMu.Lock()
	list, err := loadTasks()
	tasksMu.Unlock()
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	views, stats := taskViews(taskListHidePrivate(list, !requestIsAdmin(c)), taskNow())
	c.JSON(http.StatusOK, gin.H{
		"tasks": views, "stats": stats,
		"statuses": taskStatuses, "platforms": taskPlatforms, "priorities": taskPriorities, "kinds": taskKinds,
	})
}

// POST /api/tasks — admins and members (team work). A member cannot link a
// finding from a private scan.
func apiCreateTask(c *gin.Context) {
	var p taskPatch
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request: " + err.Error()})
		return
	}
	if !requestIsAdmin(c) {
		var err error
		if p, err = taskMemberPatch(nil, p); err != nil {
			taskRespondErr(c, err)
			return
		}
	}
	e, err := taskCreate(p)
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	audit(c, "tasks.create", e.ID, e.Name)
	c.JSON(http.StatusOK, gin.H{"task": taskViewFor(c, e)})
}

// POST /api/tasks/:id — admins and members. A member's finding list keeps
// the card's private findings, which the member never saw.
func apiUpdateTask(c *gin.Context) {
	var p taskPatch
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request: " + err.Error()})
		return
	}
	member := !requestIsAdmin(c)
	e, err := taskMutate(c.Param("id"), func(e *TaskEngagement, now time.Time) error {
		patch := p
		if member {
			var err error
			if patch, err = taskMemberPatch(e, p); err != nil {
				return err
			}
		}
		return taskApply(e, patch, now)
	})
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"task": taskViewFor(c, e)})
}

// POST /api/tasks/:id/delete
func apiDeleteTask(c *gin.Context) {
	if err := taskDelete(c.Param("id")); err != nil {
		taskRespondErr(c, err)
		return
	}
	audit(c, "tasks.delete", c.Param("id"), "")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// POST /api/tasks/:id/notes {text}
func apiAddTaskNote(c *gin.Context) {
	var body struct {
		Text string `json:"text"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request: " + err.Error()})
		return
	}
	e, err := taskAddNote(c.Param("id"), body.Text)
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"task": taskViewFor(c, e)})
}

// POST /api/tasks/:id/notes/:entry/delete
func apiDeleteTaskNote(c *gin.Context) {
	e, err := taskDeleteEntry(c.Param("id"), c.Param("entry"))
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"task": taskViewFor(c, e)})
}

// GET /api/tasks/programs?q= suggests programs from the catalog cache, so a
// new engagement can take its name, platform and URL from the program list.
func apiTaskProgramSuggest(c *gin.Context) {
	q := strings.ToLower(strings.TrimSpace(c.Query("q")))
	type suggestion struct {
		Name     string `json:"name"`
		Handle   string `json:"handle"`
		Platform string `json:"platform"`
		URL      string `json:"url"`
	}
	out := []suggestion{}
	if len(q) < 2 {
		c.JSON(http.StatusOK, gin.H{"programs": out})
		return
	}
	payload, ok := loadProgramsCache()
	if !ok {
		c.JSON(http.StatusOK, gin.H{"programs": out})
		return
	}
	var prefix, contains []suggestion
	for _, p := range payload.Programs {
		name, handle := strings.ToLower(p.Name), strings.ToLower(p.Handle)
		s := suggestion{Name: p.Name, Handle: p.Handle, Platform: p.Platform, URL: p.URL}
		switch {
		case strings.HasPrefix(name, q) || strings.HasPrefix(handle, q):
			prefix = append(prefix, s)
		case strings.Contains(name, q) || strings.Contains(handle, q):
			contains = append(contains, s)
		}
	}
	out = append(append(out, prefix...), contains...)
	if len(out) > 10 {
		out = out[:10]
	}
	c.JSON(http.StatusOK, gin.H{"programs": out})
}

// taskStepClean checks a step's columns and tidies them; a status of done
// ticks the step, any other status unticks it.
func taskStepClean(it *TaskCheckItem) error {
	it.Status = strings.ToLower(strings.TrimSpace(it.Status))
	if it.Status != "" {
		if !taskOneOf(it.Status, taskStepStatuses) {
			return taskBad("step status must be one of %s", strings.Join(taskStepStatuses, ", "))
		}
		it.Done = it.Status == "done"
	}
	it.Priority = strings.ToLower(strings.TrimSpace(it.Priority))
	if it.Priority != "" && !taskOneOf(it.Priority, taskPriorities) {
		return taskBad("step priority must be one of %s", strings.Join(taskPriorities, ", "))
	}
	it.Who = taskClip(it.Who, 60)
	it.Note = taskClip(it.Note, 300)
	if len(it.Findings) > 50 {
		return taskBad("at most 50 findings on a step")
	}
	if len(it.Findings) == 0 {
		it.Findings = nil
	}
	return nil
}
