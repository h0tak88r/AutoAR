package api

// Review queue: what AutoAR spots but does not act on by itself lands in
// Tasks, one card per kind per day and one step per item, so it waits for a
// person instead of scrolling past in Discord.
//
//   - templates: new nuclei templates the watcher does not auto-run. Owner
//     directive 2026-12-18: templates merged into projectdiscovery/nuclei-
//     templates are already reviewed and run by themselves when they are
//     medium severity or above. Below medium, community pull requests that
//     are not merged yet, and merged ones the safety screen holds back come
//     here instead.
//   - cve-poc: CVEs whose public PoC the AI provider read and judged real
//     (an exploit, or a harmless active check).
//
// Kill switch: REVIEW_QUEUE=off (env or setting).

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
)

const (
	reviewQueueTemplates = "templates"
	reviewQueueCVEPoCs   = "cve-poc"

	// reviewQueueQueuedKey remembers what was already queued, so a batch the
	// watcher re-reads (a deferred sweep, a restart) adds no second step.
	reviewQueueQueuedKey = "review_queue_queued"
	reviewQueueQueuedCap = 2000
)

// reviewQueueCards describes the card of each kind.
var reviewQueueCards = map[string]struct {
	Name     string
	Priority string
	Tags     []string
}{
	reviewQueueTemplates: {"New nuclei templates to review", "normal", []string{"auto", "templates"}},
	reviewQueueCVEPoCs:   {"CVEs with a verified public PoC", "high", []string{"auto", "cve-poc"}},
}

// reviewItem is one step to add. Key identifies it across days.
type reviewItem struct {
	Key      string
	Text     string
	Priority string // low | normal | high
	Note     string
}

var reviewQueueMu sync.Mutex

func reviewQueueEnabled() bool {
	if v, _ := db.GetSetting("REVIEW_QUEUE"); strings.EqualFold(strings.TrimSpace(v), "off") {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("REVIEW_QUEUE")), "off")
}

// reviewQueueSource is the Source of the n-th card of a kind on a day.
func reviewQueueSource(kind, day string, n int) string {
	s := "auto:" + kind + ":" + day
	if n > 1 {
		s += fmt.Sprintf("#%d", n)
	}
	return s
}

func reviewQueueLoadQueued() []string {
	var keys []string
	if v, _ := db.GetSetting(reviewQueueQueuedKey); v != "" {
		_ = json.Unmarshal([]byte(v), &keys)
	}
	return keys
}

func reviewQueueSaveQueued(keys []string) {
	if len(keys) > reviewQueueQueuedCap {
		keys = keys[len(keys)-reviewQueueQueuedCap:]
	}
	if b, err := json.Marshal(keys); err == nil {
		_ = db.SetSetting(reviewQueueQueuedKey, string(b))
	}
}

// reviewQueueAdd adds the items not queued before to today's card of the
// kind, making the card when there is none yet. A card that is done or full
// gets a sibling ("#2") instead. It returns how many steps were added.
func reviewQueueAdd(kind string, items []reviewItem) (int, error) {
	card, ok := reviewQueueCards[kind]
	if !ok {
		return 0, fmt.Errorf("unknown review queue %q", kind)
	}
	if len(items) == 0 || !reviewQueueEnabled() {
		return 0, nil
	}
	reviewQueueMu.Lock()
	defer reviewQueueMu.Unlock()

	queued := reviewQueueLoadQueued()
	had := make(map[string]bool, len(queued))
	for _, k := range queued {
		had[k] = true
	}
	var todo []reviewItem
	for _, it := range items {
		if it.Key == "" || had[it.Key] || strings.TrimSpace(it.Text) == "" {
			continue
		}
		had[it.Key] = true
		todo = append(todo, it)
	}
	if len(todo) == 0 {
		return 0, nil
	}

	day := taskNow().Format("2006-01-02")
	added := 0
	for n := 1; len(todo) > 0 && n <= 20; n++ {
		src := reviewQueueSource(kind, day, n)
		tasksMu.Lock()
		list, err := loadTasks()
		tasksMu.Unlock()
		if err != nil {
			return added, err
		}
		var cur *TaskEngagement
		for i := range list {
			if list[i].Source == src {
				cur = &list[i]
				break
			}
		}
		if cur != nil && (cur.Status == "done" || len(cur.Checklist) >= tasksMaxChecklist) {
			continue
		}
		id := ""
		if cur != nil {
			id = cur.ID
		} else {
			name := card.Name + " · " + day
			if n > 1 {
				name += fmt.Sprintf(" (%d)", n)
			}
			kindTask, plat, prio, tags := "task", "other", card.Priority, append([]string(nil), card.Tags...)
			created, err := taskCreate(taskPatch{Kind: &kindTask, Name: &name, Platform: &plat, Priority: &prio, Tags: &tags})
			if err != nil {
				return added, err
			}
			id = created.ID
		}
		var rest []reviewItem
		_, err = taskMutate(id, func(e *TaskEngagement, _ time.Time) error {
			e.Source = src
			for i, it := range todo {
				if len(e.Checklist) >= tasksMaxChecklist {
					rest = todo[i:]
					break
				}
				step := TaskCheckItem{ID: taskNewID(), Text: taskClip(oneLine(it.Text), 300), Priority: it.Priority, Note: oneLine(it.Note)}
				if err := taskStepClean(&step); err != nil {
					step.Priority = "" // the only field it can reject here
					_ = taskStepClean(&step)
				}
				e.Checklist = append(e.Checklist, step)
				queued = append(queued, it.Key)
				added++
			}
			return nil
		})
		if err != nil {
			return added, err
		}
		todo = rest
	}
	reviewQueueSaveQueued(queued)
	return added, nil
}

// reviewQueueAddLogged is reviewQueueAdd for the background loops: errors are
// logged, never returned, so a full board cannot stall a watcher.
func reviewQueueAddLogged(kind string, items []reviewItem) {
	n, err := reviewQueueAdd(kind, items)
	if err != nil {
		logger.GetLogger().Infof("[REVIEW-QUEUE] %s: %v (%d step(s) added before it)", kind, err, n)
		return
	}
	if n > 0 {
		logger.GetLogger().Infof("[REVIEW-QUEUE] %d new %s step(s) in Tasks", n, kind)
	}
}

// oneLine collapses whitespace, so third-party text stays on one line.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// ─── Templates ────────────────────────────────────────────────────────────────

// nucleiSeverityRank orders nuclei severities; unknown is below info.
func nucleiSeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	}
	return 0
}

// nucleiTemplateAutoRunMinSeverity is the lowest severity the watcher runs by
// itself: medium unless NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY (setting, then
// env) names another.
func nucleiTemplateAutoRunMinSeverity() string {
	v, _ := db.GetSetting("NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY")
	if strings.TrimSpace(v) == "" {
		v = os.Getenv("NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY")
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if nucleiSeverityRank(v) == 0 {
		return "medium"
	}
	return v
}

// nucleiTemplateAutoRunDrafts reports whether the operator asked for
// community pull requests not yet merged into nuclei-templates to run by
// themselves too (off unless NUCLEI_TEMPLATE_AUTORUN_DRAFTS=on).
func nucleiTemplateAutoRunDrafts() bool {
	v, _ := db.GetSetting("NUCLEI_TEMPLATE_AUTORUN_DRAFTS")
	if strings.TrimSpace(v) == "" {
		v = os.Getenv("NUCLEI_TEMPLATE_AUTORUN_DRAFTS")
	}
	return strings.EqualFold(strings.TrimSpace(v), "on")
}

// nucleiWatchDraftsRun reports whether unmerged pull-request templates may run
// by themselves: only when NUCLEI_TEMPLATE_AUTORUN_DRAFTS=on and the
// CVE_SCAN_APPROVAL gate is off, since nobody upstream has reviewed them.
func nucleiWatchDraftsRun() bool {
	return nucleiTemplateAutoRunDrafts() && nucleiAutoRunAllowed()
}

// nucleiWatchHoldReason says why the watcher does not run a new template by
// itself ("" = it runs). The ignore list is not a hold: those templates are
// known broken and are dropped, not queued.
func nucleiWatchHoldReason(t pdcpTemplate, autorun bool) string {
	if !autorun {
		return "auto-run is off"
	}
	if !t.merged() && !nucleiWatchDraftsRun() {
		return "community PR, not merged yet"
	}
	min := nucleiTemplateAutoRunMinSeverity()
	if nucleiSeverityRank(t.Severity) < nucleiSeverityRank(min) {
		sev := nucleiSafeToken(strings.ToLower(t.Severity)) // third-party text, shown in Discord too
		if sev == "" {
			return "no severity set"
		}
		return sev + " severity, below " + min
	}
	if why := nucleiWatchAutoRunBlock(t); why != "" {
		return "held: " + why
	}
	return ""
}

// nucleiWatchLink links a template: the file on the main branch once merged,
// a code search for its ID while it is still a pull request.
func nucleiWatchLink(t pdcpTemplate) string {
	id := nucleiSafeToken(t.ID)
	if !t.merged() {
		return "https://github.com/search?q=repo%3Aprojectdiscovery%2Fnuclei-templates+" + id + "&type=code"
	}
	if !nucleiSafeURIRE.MatchString(t.URI) || t.URI == "" {
		return nucleiWatchRepoURL
	}
	return nucleiWatchRepoURL + "/blob/main/" + t.URI
}

// nucleiWatchReviewItem is the step for a held template.
func nucleiWatchReviewItem(t pdcpTemplate, why string) reviewItem {
	sev := strings.ToUpper(strings.TrimSpace(t.Severity))
	if sev == "" {
		sev = "NO SEVERITY"
	}
	name := oneLine(t.Name)
	if name == "" {
		name = t.ID
	}
	text := fmt.Sprintf("%s · %s [%s]", nucleiSafeToken(t.ID), name, sev)
	var cves []string
	for _, c := range t.Class.CVEs {
		if m := cveRE.FindString(c); m != "" && !strings.Contains(text, m) {
			cves = append(cves, m)
		}
	}
	if len(cves) > 0 {
		text += " · " + strings.Join(cves, ", ")
	}
	prio := "low"
	switch r := nucleiSeverityRank(t.Severity); {
	case r >= 4:
		prio = "high"
	case r == 3:
		prio = "normal"
	}
	return reviewItem{Key: "tpl:" + t.seenKey(), Text: text, Priority: prio, Note: why + " · " + nucleiWatchLink(t)}
}

// nucleiWatchQueueHeld adds the held templates of a batch to Tasks.
func nucleiWatchQueueHeld(held []pdcpTemplate, reasons map[string]string) {
	if len(held) == 0 {
		return
	}
	items := make([]reviewItem, 0, len(held))
	for _, t := range held {
		why := reasons[t.seenKey()]
		if !t.merged() || !nucleiWatchRenoteStep(t, why) {
			items = append(items, nucleiWatchReviewItem(t, why))
		}
	}
	reviewQueueAddLogged(reviewQueueTemplates, items)
}

// nucleiWatchRenoteStep gives the open step that a merged template got as a pull
// request the note it has now. A note a person wrote stays. false: there is no
// such step.
func nucleiWatchRenoteStep(t pdcpTemplate, why string) bool {
	draft := t
	draft.IsDraft = true
	was, now := nucleiWatchReviewItem(draft, ""), nucleiWatchReviewItem(t, why)
	reviewQueueMu.Lock()
	defer reviewQueueMu.Unlock()
	queued := reviewQueueLoadQueued()
	i := slices.Index(queued, was.Key)
	if i < 0 || !reviewQueueEnabled() {
		return false
	}
	tasksMu.Lock()
	list, err := loadTasks()
	tasksMu.Unlock()
	if err != nil {
		return false
	}
	open := func(s TaskCheckItem) bool {
		return !s.Done && strings.HasPrefix(s.Text, nucleiSafeToken(t.ID)+" · ")
	}
	for _, card := range list {
		if !strings.HasPrefix(card.Source, "auto:"+reviewQueueTemplates+":") || card.Status == "done" || !slices.ContainsFunc(card.Checklist, open) {
			continue
		}
		if _, err := taskMutate(card.ID, func(e *TaskEngagement, _ time.Time) error {
			if n := slices.IndexFunc(e.Checklist, open); n >= 0 && strings.HasSuffix(e.Checklist[n].Note, was.Note) {
				e.Checklist[n].Note = now.Note
			}
			return nil
		}); err != nil {
			return false
		}
		queued[i] = now.Key // a later pull request of it gets a step of its own
		reviewQueueSaveQueued(queued)
		return true
	}
	return false
}

// ─── CVE PoCs ─────────────────────────────────────────────────────────────────

// cveRadarVerifiedPoC reports whether the AI provider read the PoC material
// and found it real: runnable exploit code or an active, harmless check.
func cveRadarVerifiedPoC(t cveRadarTags) bool {
	return t.AI && (t.PoC == "exploit" || t.PoC == "detect")
}

// cveRadarReviewItem is the step for a CVE with a verified PoC.
func cveRadarReviewItem(it cveRadarItem) reviewItem {
	desc := oneLine(it.Desc)
	if r := []rune(desc); len(r) > 160 {
		desc = string(r[:160]) + "…"
	}
	text := fmt.Sprintf("%s · CVSS %.1f · %s · %s", it.ID, it.CVSS, it.Tags.Surface, it.Tags.PoC)
	if it.Tags.KEV {
		text += " · KEV"
	}
	if desc != "" {
		text += " — " + desc
	}
	note := oneLine(it.Tags.Note)
	if links := cveRadarProofLinks(it.Proof); len(links) > 0 {
		if note != "" {
			note += " · "
		}
		note += "PoC: " + links[0].Link
	}
	prio := "normal"
	if it.Tags.PoC == "exploit" || it.Tags.KEV || it.CVSS >= 9 {
		prio = "high"
	}
	return reviewItem{Key: "cve:" + it.ID, Text: text, Priority: prio, Note: note}
}

// cveRadarQueueVerified adds the confirmed CVEs whose PoC the AI verified.
func cveRadarQueueVerified(items []cveRadarItem) {
	var out []reviewItem
	for _, it := range items {
		if cveRadarVerifiedPoC(it.Tags) {
			out = append(out, cveRadarReviewItem(it))
		}
	}
	reviewQueueAddLogged(reviewQueueCVEPoCs, out)
}
