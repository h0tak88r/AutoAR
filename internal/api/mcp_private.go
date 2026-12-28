package api

// Private scans for MCP and the AI agent: an admin's private scan, and every
// finding it produced, does not exist as far as a member token or a member's
// agent can tell. Lists filter them out (FindingFilter.ExcludePrivate); a call
// that names one by id is answered "not found", the same as a missing one.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// mcpFindingIDTools take finding ids in id/ids/finding_id/finding_ids.
// Other tools use "id" for other things (task ids, monitor targets), so the
// finding check is limited to these.
var mcpFindingIDTools = map[string]bool{
	"get_finding": true, "update_finding": true, "set_finding_label": true, "set_finding_reminder": true,
	"retest_finding": true, "fix_pr": true,
	"send_finding_to_discord": true, "write_finding_report": true,
	"engagements": true, "engagement_observe": true, "engagement_fact": true,
	"tasks": true, "tasks_add": true, "tasks_update": true, "tasks_link_findings": true, "tasks_edit_step": true,
	"programs": true, // accounts and add
}

// mcpFileTools read the file on AutoAR's own server that "path" names.
var mcpFileTools = map[string]bool{"apk_recon": true, "binary_recon": true}

// mcpMemberFile reports whether a member's tool may read path: a result file of a
// scan the member sees (member_files.go). The environment and the database next
// to those files hold every stored key.
func mcpMemberFile(path string) bool {
	root, err := filepath.Abs(utils.GetResultsDir())
	if err == nil {
		root, err = filepath.EvalSymlinks(root)
	}
	if err != nil {
		return false
	}
	if path, err = filepath.Abs(path); err == nil {
		path, err = filepath.EvalSymlinks(path)
	}
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) {
		return false
	}
	hidden, err := memberHiddenFile()
	return err == nil && !hidden("new-results/"+filepath.ToSlash(rel))
}

// mcpMemberPrivateGuard refuses a member's call that names a private scan or
// a finding from one, or an action that members do not have (mcpMemberClosed);
// nil lets the call through.
func mcpMemberPrivateGuard(name string, args map[string]any) map[string]any {
	if act := strings.ToLower(argStr(args, "action")); mcpMemberClosed(name, act) {
		return mcpErr(fmt.Errorf("%s action=%s is not available to this MCP token (member access)", name, act))
	}
	// A member controls any shared scan like the admin; a private scan does
	// not exist for them.
	if s, _ := args["scan_id"].(string); s != "" && db.IsScanPrivate(strings.TrimSpace(s)) {
		return mcpErr(fmt.Errorf("scan not found"))
	}
	if p, _ := args["path"].(string); mcpFileTools[name] && strings.TrimSpace(p) != "" && !mcpMemberFile(strings.TrimSpace(p)) {
		return mcpErr(fmt.Errorf("path must be a result file of a scan; other files on the server are the admin's"))
	}
	if !mcpFindingIDTools[name] {
		return nil
	}
	var ids []int64
	for _, k := range []string{"id", "finding_id"} {
		if n, ok := args[k].(float64); ok && n > 0 {
			ids = append(ids, int64(n))
		}
	}
	for _, k := range []string{"ids", "finding_ids"} {
		ids = append(ids, mcpIDs(args[k])...)
	}
	if len(ids) == 0 {
		return nil
	}
	priv, err := db.PrivateFindingIDs(ids)
	if err != nil {
		return mcpErr(fmt.Errorf("finding not found"))
	}
	for _, id := range ids {
		if priv[id] {
			return mcpErr(fmt.Errorf("finding %d not found", id))
		}
	}
	return nil
}

// mcpScanRows drops private scans from a member's scan list and marks them
// for an admin.
func mcpScanRows(role string, rows []*db.ScanRecord) []*db.ScanRecord {
	priv, err := db.PrivateScanIDs()
	if err != nil && role != mcpRoleAdmin {
		return []*db.ScanRecord{} // fail closed
	}
	out := rows[:0:0]
	for _, r := range rows {
		if r == nil {
			continue
		}
		if priv[r.ScanID] {
			if role != mcpRoleAdmin {
				continue
			}
			r.Private = true
		}
		out = append(out, r)
	}
	return out
}

// taskLinkedEventPrefix starts the timeline event taskApply records when
// findings are linked to a card ("Linked finding #12, #14").
const taskLinkedEventPrefix = "Linked finding "

var taskLinkedIDRE = regexp.MustCompile(`#(\d+)`)

// taskLinkedEventIDs returns the finding ids a "Linked finding" event names.
func taskLinkedEventIDs(x TaskEntry) []int64 {
	if x.Kind != "event" || !strings.HasPrefix(x.Text, taskLinkedEventPrefix) {
		return nil
	}
	var ids []int64
	for _, m := range taskLinkedIDRE.FindAllStringSubmatch(x.Text, -1) {
		if id, err := strconv.ParseInt(m[1], 10, 64); err == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

// taskHidePrivate returns e without the findings that came from private
// scans, in the finding list and in the "Linked finding" timeline events (a
// member's view; the stored task is unchanged). On a lookup error it fails
// closed: no findings and no link events.
func taskHidePrivate(e TaskEngagement, hide bool) TaskEngagement {
	if !hide {
		return e
	}
	ids := append([]int64(nil), e.FindingIDs...)
	for _, x := range e.Entries {
		ids = append(ids, taskLinkedEventIDs(x)...)
	}
	for _, it := range e.Checklist {
		ids = append(ids, it.Findings...)
	}
	if len(ids) == 0 {
		return e
	}
	priv, err := db.PrivateFindingIDs(ids)
	hidden := func(id int64) bool { return err != nil || priv[id] }
	keep := make([]int64, 0, len(e.FindingIDs))
	for _, id := range e.FindingIDs {
		if !hidden(id) {
			keep = append(keep, id)
		}
	}
	e.FindingIDs = keep
	e.Checklist = slices.Clone(e.Checklist) // the stored card keeps its own
	for i, it := range e.Checklist {
		e.Checklist[i].Findings = slices.DeleteFunc(slices.Clone(it.Findings), hidden)
	}
	entries := make([]TaskEntry, 0, len(e.Entries))
	for _, x := range e.Entries {
		linked := taskLinkedEventIDs(x)
		if len(linked) == 0 {
			entries = append(entries, x)
			continue
		}
		var shown []string
		for _, id := range linked {
			if !hidden(id) {
				shown = append(shown, "#"+strconv.FormatInt(id, 10))
			}
		}
		if len(shown) == 0 {
			continue
		}
		x.Text = taskLinkedEventPrefix + strings.Join(shown, ", ")
		entries = append(entries, x)
	}
	e.Entries = entries
	return e
}

// taskMemberFindingIDs is the finding list to store when a member sets a
// card's findings: the member's own list, none of which may come from a
// private scan (such an id answers "no such finding", like a missing one),
// plus the private findings already on the card, which the member never saw
// and so could not have meant to unlink.
func taskMemberFindingIDs(stored, requested []int64) ([]int64, error) {
	priv, err := db.PrivateFindingIDs(append(append([]int64(nil), stored...), requested...))
	if err != nil {
		return nil, err
	}
	out := make([]int64, 0, len(requested)+len(stored))
	var refused []string
	for _, id := range requested {
		if priv[id] {
			refused = append(refused, "#"+strconv.FormatInt(id, 10))
			continue
		}
		out = append(out, id)
	}
	if len(refused) > 0 {
		return nil, taskBad("no such finding: %s", strings.Join(refused, ", "))
	}
	for _, id := range stored {
		if priv[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

// taskMemberPatch rewrites a member's finding list (taskMemberFindingIDs)
// against the stored card e; other fields pass through.
func taskMemberPatch(e *TaskEngagement, p taskPatch) (taskPatch, error) {
	if p.FindingIDs == nil {
		return p, nil
	}
	var stored []int64
	if e != nil {
		stored = e.FindingIDs
	}
	ids, err := taskMemberFindingIDs(stored, *p.FindingIDs)
	if err != nil {
		return p, err
	}
	p.FindingIDs = &ids
	return p, nil
}

func taskListHidePrivate(list []TaskEngagement, hide bool) []TaskEngagement {
	if !hide {
		return list
	}
	out := make([]TaskEngagement, len(list))
	for i, e := range list {
		out[i] = taskHidePrivate(e, true)
	}
	return out
}

// memberHiddenNotificationKinds are notifications a member never sees: money, and the
// schedules that an admin keeps private.
var memberHiddenNotificationKinds = []string{"money_statement", "money_budget", privateScheduleNotifKind}

// notifFindingLinkRE matches the addresses that open a finding of AutoAR. Hunts
// and other pages have an id of their own.
var notifFindingLinkRE = regexp.MustCompile(`^(?:https?://[^/?#]+)?/?(?:ui/)?(?:findings|triage)(?:/|/?\?(?:[^#]*&)?id=)(\d+)`)

// notificationsFor is the notification feed of an admin or a member, for the
// bell and for MCP. A member's has no money notices and
// none about findings from private scans, nor about a deleted finding: nothing
// says any more whether that one was private.
func notificationsFor(admin bool) (db.NotificationView, error) {
	if admin {
		return db.NotificationView{}, nil
	}
	v := db.NotificationView{HideKinds: memberHiddenNotificationKinds}
	links, err := db.NotificationLinks()
	if err != nil {
		return v, err
	}
	byLink := map[string]int64{}
	var ids []int64
	for _, l := range links {
		if m := notifFindingLinkRE.FindStringSubmatch(l); m != nil {
			if id, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				byLink[l] = id
				ids = append(ids, id)
			}
		}
	}
	shared, err := db.SharedFindingIDs(ids)
	for l, id := range byLink {
		if err != nil || !shared[id] {
			v.HideLinks = append(v.HideLinks, l)
		}
	}
	return v, nil
}

// mcpAutopilotRunsView drops, for a member, autopilot runs whose scan an admin
// made private (the run carries the AI's read of that scan's results). Fails
// closed: on a lookup error only runs without a scan are kept.
func mcpAutopilotRunsView(runs []*db.AutopilotRun) []*db.AutopilotRun {
	priv, err := db.PrivateScanIDs()
	out := make([]*db.AutopilotRun, 0, len(runs))
	for _, r := range runs {
		if r == nil || (r.ScanID != "" && (err != nil || priv[r.ScanID])) {
			continue
		}
		out = append(out, r)
	}
	return out
}
