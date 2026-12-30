package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"slices"

	"github.com/Autumn-27/artex/db"
)

// sameName stands in for the fingerprint of a finding that sameFinding found.
const sameName = "same class and name"

// knownFinding is ARTEX's own duplicate check, and after it sameFinding.
func (t *ToolSet) knownFinding(in db.RecordFindingInput) (findingFingerprintMatch, bool) {
	if m, ok := t.fingerprintDuplicate(in); ok {
		return m, true
	}
	return t.sameFinding(in)
}

// sameFinding is the open finding of this hunt that a report repeats word for word: the same
// class and the same name, which says where the bug is. prove_goal sends the planner back to
// report_finding when a finding has no asset or no traffic yet. ARTEX's check compares the
// assets and one single path, so the report that brings the missing asset did not match, and
// the bug was recorded again.
func (t *ToolSet) sameFinding(in db.RecordFindingInput) (findingFingerprintMatch, bool) {
	none := findingFingerprintMatch{}
	in.Name = db.ResolveFindingName(in.Name, in.Summary, in.VulnClass)
	class, name := normalizeFingerprintToken(in.VulnClass), normalizeFingerprintToken(in.Name)
	if t.ts == nil || class == "" || !namesPlace(in.Name) {
		return none, false
	}
	nodes, err := t.ts.ListByKind(db.KindFinding, 500)
	if err == nil {
		err = t.ts.PopulateFindingTrafficIDs(nodes)
	}
	var ids []int64
	for _, n := range nodes {
		ids = append(ids, n.FindingID)
	}
	meta := map[int64]db.FindingDedupMeta{}
	if err == nil {
		meta, err = t.ts.FindingDedupMetadata(ids)
	}
	if err != nil {
		slog.Warn("[dedup] findings of the same name not compared", "err", err)
		return none, false
	}
	for _, n := range nodes { // the newest first
		var was struct {
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Summary   string `json:"summary"`
			Status    string `json:"status"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
		}
		m, known := meta[n.FindingID]
		if !known || json.Unmarshal(n.Payload, &was) != nil || isDismissedFindingStatus(m.Status) || isDismissedFindingStatus(was.Status) {
			continue
		}
		if normalizeFingerprintToken(was.VulnClass) != class || normalizeFingerprintToken(was.Name) != name ||
			apart(in.AssetIDs, m.AssetIDs) || otherHost(namedHosts(in.Summary+"\n"+in.Evidence), namedHosts(was.Summary+"\n"+was.Evidence.PoC)) {
			continue
		}
		slog.Info("[dedup] the report repeats a finding of the same class and name", "finding_id", n.FindingID, "node_id", n.ID)
		return findingFingerprintMatch{FindingID: n.FindingID, NodeID: n.ID, Fingerprint: sameName}, true
	}
	return none, false
}

// namesPlace tells whether a name says where the bug is. "Reflected XSS" can be two bugs.
func namesPlace(name string) bool {
	return fpURLRe.MatchString(name) || fpMethodPathRe.MatchString(name) || fpBarePathRe.MatchString(name)
}

// apart tells whether both sides name assets and none of them is the same.
func apart(a, b []int64) bool {
	return len(a) > 0 && len(b) > 0 && !slices.ContainsFunc(a, func(id int64) bool { return slices.Contains(b, id) })
}

// otherHost tells whether two texts are about two hosts. The first one named counts: a second
// one can be a login page or the hunter's own server, which two bugs have in common.
func otherHost(a, b []string) bool {
	return len(a) > 0 && len(b) > 0 && (!slices.Contains(b, a[0]) || !slices.Contains(a, b[0]))
}

func namedHosts(text string) (hosts []string) {
	for _, raw := range fpURLRe.FindAllString(text, -1) {
		if u, err := url.Parse(raw); err == nil && canonicalURLHost(u) != "" {
			hosts = append(hosts, canonicalURLHost(u))
		}
	}
	return hosts
}

// joinFinding gives the finding that a report repeats the assets it did not name yet. The note
// of the original names a tool that only the report writer has.
func (t *ToolSet) joinFinding(ctx context.Context, res map[string]any, dup findingFingerprintMatch, in db.RecordFindingInput) {
	added, err := t.ts.AddFindingAssets(ctx, t.taskID, dup.FindingID, in.AssetIDs)
	if err != nil {
		slog.Warn("[dedup] assets not added to the finding", "finding_id", dup.FindingID, "err", err)
		res["assets_note"] = "The assets of this report were not added to the finding: " + err.Error()
	} else if len(added) > 0 {
		res["assets_added"] = added
	}
	if dup.Fingerprint == sameName {
		res["note"] = fmt.Sprintf("Finding %d of this hunt has the same class and name, so no second one was recorded. The assets and traffic_refs of this report go to that finding. "+
			"Use finding_id=%d from now on, also for prove_goal. If this is another defect, call report_finding again with force_register=true.", dup.NodeID, dup.NodeID)
	}
}
