package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Bounds of one batched read of the task's history. The byte bound stays below
// the harness cap on a tool result (30000 bytes less its framing): past that cap
// the JSON is cut in the middle and the reader has to ask again.
const (
	maxNodeDetailIDs    = 15
	maxTraceStepIDs     = 12
	maxHistoryReadBytes = 24000
)

// batchIDs drops repeated ids, keeps the order, and splits off what is over limit.
func batchIDs(requested []int64, limit int) (ids, omitted []int64) {
	seen := make(map[int64]bool, len(requested))
	for _, id := range requested {
		if seen[id] {
			continue
		}
		seen[id] = true
		if len(ids) < limit {
			ids = append(ids, id)
		} else {
			omitted = append(omitted, id)
		}
	}
	return ids, omitted
}

// nodeDetails answers node_detail with ids: the full nodes in the order asked
// for, and by id what was not found or did not fit. A node is never cut. The
// first one is always returned, so asking again for the rest always progresses.
func (t *ToolSet) nodeDetails(requested []int64) (actool.Result, error) {
	ids, over := batchIDs(requested, maxNodeDetailIDs)
	found, err := t.ts.NodesByIDsWithSources(ids)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	var nodes []*db.Node
	var notFound []int64
	for _, id := range ids {
		if n := found[id]; n != nil {
			nodes = append(nodes, n)
		} else {
			notFound = append(notFound, id)
		}
	}
	if err := t.ts.PopulateFindingTrafficIDs(nodes); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	out, omitted, err := wholeNodes(nodes, true)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	omitted = append(omitted, over...)

	result := map[string]any{"nodes": out}
	var notice []string
	if len(notFound) > 0 {
		result["not_found"] = notFound
		notice = append(notice, "The ids in not_found are not exploration nodes of this task or its directly related tasks. If you meant assets, use list_assets.")
	}
	if len(omitted) > 0 {
		result["omitted_ids"] = omitted
		notice = append(notice, fmt.Sprintf("One call returns at most %d nodes and about %d bytes. If a decision needs the nodes in omitted_ids, call again with those ids.", maxNodeDetailIDs, maxHistoryReadBytes))
	}
	if len(notice) > 0 {
		result["notice"] = strings.Join(notice, " ")
	}
	return jsonResult(result)
}

// wholeNodes returns the nodes that fit maxHistoryReadBytes together, and the ids
// of the others. A node is never cut. keepFirst returns the first one whatever its
// size.
func wholeNodes(nodes []*db.Node, keepFirst bool) (out []json.RawMessage, omitted []int64, err error) {
	out = []json.RawMessage{}
	used := 0
	for _, n := range nodes {
		raw, err := json.Marshal(n)
		if err != nil {
			return nil, nil, err
		}
		if used+len(raw) > maxHistoryReadBytes && (len(out) > 0 || !keepFirst) {
			omitted = append(omitted, n.ID)
			continue
		}
		used += len(raw)
		out = append(out, raw)
	}
	return out, omitted, nil
}

// shortenStepDetails keeps the details of several trace steps within
// maxHistoryReadBytes together: short ones stay whole, the longest are cut to an
// equal share. It marks each cut step and returns their ids. One step alone is
// never cut, which is how a reader gets a long one in full.
func shortenStepDetails(steps []map[string]any) (cut []int64) {
	if len(steps) < 2 {
		return nil
	}
	sizes := make([]int, len(steps))
	for i, step := range steps {
		sizes[i] = jsonLen(step["detail"].(string))
	}
	share := fairShare(sizes, maxHistoryReadBytes)
	for i, step := range steps {
		if sizes[i] <= share {
			continue
		}
		detail := step["detail"].(string)
		step["detail"], step["detail_cut"], step["detail_bytes"] = headWithin(detail, share), true, len(detail)
		cut = append(cut, step["step_id"].(int64))
	}
	return cut
}

// fairShare returns the largest size each item may keep so that all of them fit
// in budget together, when the items below it are kept whole.
func fairShare(sizes []int, budget int) int {
	sorted := slices.Sorted(slices.Values(sizes))
	for i, size := range sorted {
		if share := budget / (len(sorted) - i); size > share {
			return share
		}
		budget -= size
	}
	return math.MaxInt
}

// jsonLen is the size of s inside a tool result: markup and control characters
// take up to six bytes each there.
func jsonLen(s string) int {
	b, _ := json.Marshal(s)
	return len(b)
}

// headWithin returns the longest beginning of s that takes at most limit bytes
// inside a tool result.
func headWithin(s string, limit int) string {
	s = s[:min(len(s), limit)]
	head := func(n int) string { return strings.ToValidUTF8(s[:n], "") } // drops a character cut in half
	return head(sort.Search(len(s), func(i int) bool { return jsonLen(head(i+1)) > limit }))
}

const (
	nodeDetailDescription = "Fetch the full content of [exploration graph nodes] from this task or a directly related task: one with id, or several in one call with ids. Inherited nodes carry source_task_id/inherited=true and are read-only. Only for exploration node ids returned by list_facts/list_findings/graph_overview; for assets use list_assets."

	// Earlier default texts of node_detail, still stored in existing databases.
	legacyNodeDetailDescription       = "Fetch the full content of an [exploration graph node] by id from this task or a directly related task. Inherited nodes carry source_task_id/inherited=true and are read-only. Only for exploration node ids returned by list_facts/list_findings/graph_overview; for assets use list_assets."
	legacyNodeDetailDescriptionAssets = "Fetch the full content of an [exploration graph node] by id from this task or a directly related task. Inherited nodes carry source_task_id/inherited=true and are read-only. Only for exploration node ids returned by list_facts/list_findings/graph_overview; for assets use list_assets/asset_neighbors."
)

func nodeDetailSchema() map[string]any {
	return obj(map[string]any{
		"id":  idp("exploration graph node id (not an asset id)"),
		"ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": fmt.Sprintf("several exploration graph node ids, read in one call (max %d). Prefer this over one call per node", maxNodeDetailIDs)},
	})
}

// repairNodeDetailSchema adds ids to a schema stored before it existed and stops
// requiring id, which the harness would otherwise enforce on a call with ids.
func repairNodeDetailSchema(stored map[string]any) map[string]any {
	old, _ := stored["properties"].(map[string]any)
	props := map[string]any{"ids": nodeDetailSchema()["properties"].(map[string]any)["ids"]}
	maps.Copy(props, old)
	schema := maps.Clone(stored)
	schema["properties"] = props
	delete(schema, "required")
	return schema
}

// traceStepLimit corrects the number of steps in the texts of get_worker_trace
// stored before maxTraceStepIDs, which would keep a reader at five.
var traceStepLimit = strings.NewReplacer(
	"at most 5 per call", fmt.Sprintf("at most %d per call", maxTraceStepIDs),
	"after the first 5", fmt.Sprintf("after the first %d", maxTraceStepIDs),
	"beyond the first 5", fmt.Sprintf("beyond the first %d", maxTraceStepIDs),
)

func repairWorkerTraceSchema(stored map[string]any) map[string]any {
	old, _ := stored["properties"].(map[string]any)
	field, _ := old["step_ids"].(map[string]any)
	desc, _ := field["description"].(string)
	if traceStepLimit.Replace(desc) == desc {
		return stored
	}
	field = maps.Clone(field)
	field["description"] = traceStepLimit.Replace(desc)
	props := maps.Clone(old)
	props["step_ids"] = field
	schema := maps.Clone(stored)
	schema["properties"] = props
	return schema
}
