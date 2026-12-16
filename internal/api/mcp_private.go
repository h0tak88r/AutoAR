package api

// Private scans for MCP and the AI agent: an admin's private scan, and every
// finding it produced, does not exist as far as a member token or a member's
// agent can tell. Lists filter them out (FindingFilter.ExcludePrivate); a call
// that names one by id is answered "not found", the same as a missing one.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// mcpFindingIDTools take finding ids in id/ids/finding_id/finding_ids.
// Other tools use "id" for other things (task ids, monitor targets), so the
// finding check is limited to these.
var mcpFindingIDTools = map[string]bool{
	"get_finding": true, "update_finding": true, "set_finding_label": true, "set_finding_reminder": true,
	"send_finding_to_discord": true, "write_finding_report": true, "review_findings": true,
	"ai_review_finding": true, "validate_findings": true, "sync_platform_reports": true,
	"tasks": true, "tasks_add": true, "tasks_update": true, "tasks_link_findings": true,
}

// mcpMemberPrivateGuard refuses a member's call that names a private scan or
// a finding from one, or an admin-only action behind a member umbrella tool;
// nil lets the call through.
func mcpMemberPrivateGuard(name string, args map[string]any) map[string]any {
	// Reached through review_findings: agent validation runs an agent with a
	// shell (a finding's text reaches its prompt), and the report sync uses
	// the admin's platform accounts. Neither is a member's.
	if name == "validate_findings" || name == "sync_platform_reports" {
		return mcpErr(fmt.Errorf("%s is admin only", name))
	}
	if s, _ := args["scan_id"].(string); s != "" && db.IsScanPrivate(s) {
		return mcpErr(fmt.Errorf("scan not found"))
	}
	if mcpScanControlTools[name] {
		// A member reads every shared scan but changes only its own. A member
		// token has no dashboard user, so "its own" is a scan started through
		// the MCP (CreatedBy "mcp"), as the dashboard limits a member to the
		// scans they started.
		id, _ := args["scan_id"].(string)
		rec, err := db.GetScan(strings.TrimSpace(id))
		if err != nil || rec == nil {
			return mcpErr(fmt.Errorf("scan not found"))
		}
		if rec.CreatedBy != mcpScanActor {
			return mcpErr(fmt.Errorf("a member token can only control scans started through the MCP; scan %s was started by %s", rec.ScanID, nonEmptyStr(rec.CreatedBy, "the system")))
		}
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

// mcpScanControlTools change a scan (scan_control's actions).
var mcpScanControlTools = map[string]bool{"cancel_scan": true, "pause_scan": true, "resume_scan": true, "edit_scan": true}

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

// mcpMemberNotificationKinds are notifications a member never sees: money
// statements and platform credentials are the admin's.
var mcpMemberNotificationKinds = map[string]bool{"money_statement": true, "credentials": true}

var notifFindingLinkRE = regexp.MustCompile(`[?&]id=(\d+)`)

// mcpMemberNotifications filters a member's notification list: no money or
// credential notices, no reminders about findings from private scans. The
// unread count is recomputed over what is left.
func mcpMemberNotifications(list []db.Notification) ([]db.Notification, int) {
	out := make([]db.Notification, 0, len(list))
	unread := 0
	for _, n := range list {
		if mcpMemberNotificationKinds[n.Kind] {
			continue
		}
		if m := notifFindingLinkRE.FindStringSubmatch(n.Link); m != nil {
			if id, err := strconv.ParseInt(m[1], 10, 64); err == nil && db.FindingIsPrivate(id) {
				continue
			}
		}
		if n.ReadAt == 0 {
			unread++
		}
		out = append(out, n)
	}
	return out, unread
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
