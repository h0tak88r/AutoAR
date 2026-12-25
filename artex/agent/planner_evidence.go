package agent

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// maxTriggerNodes bounds the nodes attached to a wake-up; maxHistoryReadBytes
// bounds their size together.
const maxTriggerNodes = 4

// triggerNodeIDs names the nodes behind a wake-up, most useful first: the
// findings just reported, then the newest facts of the intents that just
// finished (one of each intent before a second of any), then those intents.
// Other triggers carry their whole content already.
func triggerNodeIDs(evs []TriggerEvent, finding func(summary string) (int64, error), facts func(intentID int64) ([]int64, error)) ([]int64, error) {
	var ids, done []int64
	for _, ev := range evs {
		switch ev.Kind {
		case "finding":
			id, err := finding(ev.Detail)
			if err != nil {
				return nil, err
			}
			if id > 0 {
				ids = append(ids, id)
			}
		case "done":
			done = append(done, ev.IntentID)
		}
	}
	yielded := make([][]int64, len(done))
	for i, intent := range done {
		var err error
		if yielded[i], err = facts(intent); err != nil {
			return nil, err
		}
	}
	for back := 1; back <= maxTriggerNodes; back++ {
		for _, list := range yielded { // oldest first
			if back <= len(list) {
				ids = append(ids, list[len(list)-back])
			}
		}
	}
	ids, _ = batchIDs(append(ids, done...), maxTriggerNodes)
	return ids, nil
}

// triggerNodesBlock attaches what node_detail returns for the nodes behind this
// wake-up, which the planner would otherwise spend its first turn on. Empty when
// no trigger points at a node of this exploration, or when a read fails: the
// planner can still ask for the nodes itself.
func triggerNodesBlock(ts *db.ExplorationStore, evs []TriggerEvent, env dataEnvelope) string {
	if ts == nil {
		return ""
	}
	nodes, err := triggerNodes(ts, evs)
	if err != nil {
		slog.Warn("[planner] could not attach the nodes behind this wake-up", "err", err)
		return ""
	}
	return renderTriggerNodes(nodes, env)
}

func triggerNodes(ts *db.ExplorationStore, evs []TriggerEvent) ([]*db.Node, error) {
	ids, err := triggerNodeIDs(evs, ts.LatestFindingWithSummary, ts.FactsYielded)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	found, err := ts.NodesByIDs(ids)
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]*db.Node, len(found))
	for _, n := range found {
		byID[n.ID] = n
	}
	var nodes []*db.Node
	for _, id := range ids {
		if n := byID[id]; n != nil {
			nodes = append(nodes, n)
		}
	}
	return nodes, ts.PopulateFindingTrafficIDs(nodes)
}

func renderTriggerNodes(nodes []*db.Node, env dataEnvelope) string {
	whole, omitted, err := wholeNodes(nodes, false)
	if err != nil {
		slog.Warn("[planner] could not attach the nodes behind this wake-up", "err", err)
		return ""
	}
	if len(whole) == 0 {
		if len(omitted) == 0 {
			return ""
		}
		return fmt.Sprintf("\n\nToo large to attach, read them with node_detail if a decision needs them: %s", strings.Trim(fmt.Sprint(omitted), "[]"))
	}
	raw, err := json.Marshal(map[string]any{"nodes": whole})
	if err != nil {
		slog.Warn("[planner] could not attach the nodes behind this wake-up", "err", err)
		return ""
	}
	block := "\n\n[Full nodes behind these changes, as node_detail returns them (already read: no need to call node_detail for these ids)]:\n" + env.wrap("trigger_nodes", string(raw))
	if len(omitted) > 0 {
		block += fmt.Sprintf("\nToo large to attach, read them with node_detail if a decision needs them: %s", strings.Trim(fmt.Sprint(omitted), "[]"))
	}
	return block
}
