package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// WorkerFullOverviewEnv restores the legacy full-graph worker launch overview
// when set to 1/true/on/yes, allowing direct A/B comparison against the
// default intent-scoped projection.
const WorkerFullOverviewEnv = "ARTEX_WORKER_FULL_OVERVIEW"

func workerFullOverviewEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(WorkerFullOverviewEnv))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

const (
	workerProjectionMaxFacts        = 12
	workerProjectionMaxFindings     = 8
	workerProjectionMaxFrontier     = 12
	workerProjectionMaxCapabilities = 8
	workerProjectionFallbackFacts   = 5
)

// WorkerIntentProjection is the host- and lineage-scoped subgraph delivered to
// a worker at launch in place of the full task graph_overview, bounding
// long-horizon context growth while keeping graph_overview and list_facts
// available as pull tools.
type WorkerIntentProjection struct {
	IntentID             int64             `json:"intent_id"`
	TargetHosts          []string          `json:"target_hosts,omitempty"`
	TargetFacts          []map[string]any  `json:"target_facts"`
	TargetFindings       []map[string]any  `json:"target_findings"`
	HeldCapabilities     []map[string]any  `json:"held_capabilities,omitempty"`
	FrontierCells        []db.FrontierCell `json:"frontier_cells,omitempty"`
	OmittedFacts         int               `json:"omitted_facts,omitempty"`
	OmittedFindings      int               `json:"omitted_findings,omitempty"`
	OmittedFrontierCells int               `json:"omitted_frontier_cells,omitempty"`
	// TaskFields are the graph_overview fields that do not depend on the intent's
	// host (see overviewTaskFields). They are not part of the projection frame:
	// renderOverviewSections renders them, which keeps what the operator wrote
	// outside the data envelope as in the full overview.
	TaskFields map[string]any `json:"-"`
}

func (t *ToolSet) extractIntentHostsFromNode(intent *db.Node) []string {
	if intent == nil {
		return nil
	}
	var payload struct {
		Summary  string            `json:"summary"`
		AssetIDs []json.RawMessage `json:"asset_ids"`
	}
	_ = json.Unmarshal(intent.Payload, &payload)
	hosts := t.extractIntentTargetHosts(intentItem{
		Summary:  payload.Summary,
		AssetIDs: payload.AssetIDs,
	})
	if len(hosts) == 0 && payload.Summary != "" {
		// Also pick up bare host-like tokens from payload.summary (e.g. "api.example.com/v1").
		for _, tok := range strings.Fields(payload.Summary) {
			tok = strings.Trim(tok, ".,;:'\"()[]{}")
			if strings.Contains(tok, "://") {
				if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
					h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
					if !containsStr(hosts, h) {
						hosts = append(hosts, h)
					}
				}
			}
		}
	}
	return hosts
}

func containsStr(slice []string, want string) bool {
	for _, s := range slice {
		if s == want {
			return true
		}
	}
	return false
}

func hostMatchesText(hosts []string, text string) bool {
	if len(hosts) == 0 || text == "" {
		return false
	}
	lower := strings.ToLower(text)
	for _, h := range hosts {
		if h != "" && strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

func assetIDsOverlap(anchors []int64, targetSet map[int64]struct{}) bool {
	if len(anchors) == 0 || len(targetSet) == 0 {
		return false
	}
	for _, id := range anchors {
		if _, ok := targetSet[id]; ok {
			return true
		}
	}
	return false
}

func compactHeldCapability(n *db.Node, cap capabilityPayload) map[string]any {
	m := map[string]any{
		"id":         n.ID,
		"holder":     cap.Holder,
		"verb":       cap.Verb,
		"object":     cap.Object,
		"verified":   cap.Verified,
		"confidence": cap.Confidence,
	}
	if cap.Precondition != "" {
		m["precondition"] = cap.Precondition
	}
	if cap.Evidence != "" {
		m["evidence"] = cap.Evidence
	}
	return m
}

func (t *ToolSet) buildWorkerIntentProjection(ctx context.Context, intent *db.Node) WorkerIntentProjection {
	proj := WorkerIntentProjection{
		TargetFacts:    []map[string]any{},
		TargetFindings: []map[string]any{},
	}
	targetAssetSet := map[int64]struct{}{}
	if intent != nil {
		proj.IntentID = intent.ID
		proj.TargetHosts = t.extractIntentHostsFromNode(intent)
		for _, id := range intentAssetIDs(intent) {
			if id > 0 {
				targetAssetSet[id] = struct{}{}
			}
		}
	}
	if t.ts == nil {
		return proj
	}

	// Collect explicitly linked parent/reference node IDs and asset-anchored
	// fact/finding IDs for this intent so upstream lineage and asset-anchored
	// observations are retained even when hostnames are not repeated in prose.
	refSet := map[int64]bool{}
	if intent != nil && intent.ID > 0 {
		if ids, _, _, err := t.ts.IntentReferenceIDs(ctx, intent.ID, 0, 32); err == nil {
			for _, id := range ids {
				refSet[id] = true
			}
		}
	}
	anchoredNodes := map[int64]bool{}
	if len(targetAssetSet) > 0 {
		ids := make([]int64, 0, len(targetAssetSet))
		for id := range targetAssetSet {
			ids = append(ids, id)
		}
		if m, err := t.ts.NodeIDsAnchoredToAssets(ids); err == nil {
			anchoredNodes = m
		}
	}

	hasTargetScope := len(proj.TargetHosts) > 0 || len(targetAssetSet) > 0

	// 1. Facts: prioritize lineage refs, target-host/asset gate_constant facts,
	// and target-host/asset facts. Retain held capability nodes across hosts in
	// HeldCapabilities so cross-host state remains visible without pulling in
	// unrelated host facts. When no target hosts or assets can be extracted,
	// fall back to a small bounded window of the latest facts.
	if facts, err := t.ts.ListByKind(db.KindFact, 200); err == nil {
		var lineage, gateConsts, matched, fallback []map[string]any
		omitted := 0
		for _, f := range facts {
			if f.State == "origin" {
				continue
			}
			if _, ok := isHypothesisNode(f); ok {
				continue
			}
			if cap, ok := isCapabilityNode(f); ok {
				if cap.Status == "held" && len(proj.HeldCapabilities) < workerProjectionMaxCapabilities {
					proj.HeldCapabilities = append(proj.HeldCapabilities, compactHeldCapability(f, cap))
				}
				continue
			}
			cf := compactFact(f)
			if refSet[f.ID] {
				lineage = append(lineage, cf)
				continue
			}
			assetHit := anchoredNodes[f.ID] || assetIDsOverlap(f.Anchors, targetAssetSet)
			if gc, ok := isGateConstantNode(f); ok {
				if !hasTargetScope || assetHit || hostMatchesText(proj.TargetHosts, gc.Host+" "+gc.Path+" "+string(f.Payload)) {
					gateConsts = append(gateConsts, cf)
					continue
				}
				omitted++
				continue
			}
			if hasTargetScope {
				if assetHit || hostMatchesText(proj.TargetHosts, string(f.Payload)) {
					matched = append(matched, cf)
				} else {
					omitted++
				}
			} else if len(fallback) < workerProjectionFallbackFacts {
				fallback = append(fallback, cf)
			} else {
				omitted++
			}
		}
		appendCapped := func(dst, src []map[string]any, capN int) ([]map[string]any, int) {
			dropped := 0
			for _, item := range src {
				if len(dst) < capN {
					dst = append(dst, item)
				} else {
					dropped++
				}
			}
			return dst, dropped
		}
		var extraDrop int
		proj.TargetFacts, extraDrop = appendCapped(proj.TargetFacts, lineage, workerProjectionMaxFacts)
		omitted += extraDrop
		proj.TargetFacts, extraDrop = appendCapped(proj.TargetFacts, gateConsts, workerProjectionMaxFacts)
		omitted += extraDrop
		if hasTargetScope {
			proj.TargetFacts, extraDrop = appendCapped(proj.TargetFacts, matched, workerProjectionMaxFacts)
		} else {
			proj.TargetFacts, extraDrop = appendCapped(proj.TargetFacts, fallback, workerProjectionMaxFacts)
		}
		omitted += extraDrop
		proj.OmittedFacts = omitted
	}

	// 2. Findings: retain findings matching target hosts or asset anchors
	// (or latest 8 if hostless/assetless) so workers avoid filing duplicates.
	if findings, err := t.ts.ListByKind(db.KindFinding, 100); err == nil {
		omitted := 0
		for _, fd := range findings {
			matched := !hasTargetScope || refSet[fd.ID] || anchoredNodes[fd.ID] || assetIDsOverlap(fd.Anchors, targetAssetSet) || hostMatchesText(proj.TargetHosts, string(fd.Payload))
			if !matched {
				omitted++
				continue
			}
			if len(proj.TargetFindings) < workerProjectionMaxFindings {
				proj.TargetFindings = append(proj.TargetFindings, compactFinding(fd))
			} else {
				omitted++
			}
		}
		proj.OmittedFindings = omitted
	}

	// 3. Open coverage frontier cells matching this intent's assets or target
	// hosts (when the task runs in coverage mode), so the worker knows the exact
	// surface, risk_area, and actor keys to record via record_coverage.
	// Load up to the task's hard frontier cap so large tasks never drop an
	// intent's own asset cells, and prioritize exact asset_id matches before
	// broader host matches.
	if !t.coverageDisabled {
		if rep, err := t.loadCoverageFrontier(db.MaxFrontierCellsPerTask); err == nil && rep != nil && rep.TaskMode == db.TaskModeCoverage {
			var assetCells, hostCells []db.FrontierCell
			for _, cell := range rep.TopUncovered {
				_, assetMatch := targetAssetSet[cell.AssetID]
				if cell.AssetID > 0 && assetMatch {
					assetCells = append(assetCells, cell)
					continue
				}
				if !hasTargetScope || hostMatchesText(proj.TargetHosts, cell.Surface) {
					hostCells = append(hostCells, cell)
				}
			}
			totalMatched := len(assetCells) + len(hostCells)
			for _, cell := range assetCells {
				if len(proj.FrontierCells) >= workerProjectionMaxFrontier {
					break
				}
				proj.FrontierCells = append(proj.FrontierCells, cell)
			}
			for _, cell := range hostCells {
				if len(proj.FrontierCells) >= workerProjectionMaxFrontier {
					break
				}
				proj.FrontierCells = append(proj.FrontierCells, cell)
			}
			if totalMatched > len(proj.FrontierCells) {
				proj.OmittedFrontierCells = totalMatched - len(proj.FrontierCells)
			}
		}
	}

	// 4. The task and its goal, the goal nodes, the hints and the task
	// credentials, as the full overview gives them. Credentials are not filtered
	// by host: an account declared for a parent domain serves its subdomains.
	proj.TaskFields = t.overviewTaskFields(ctx)

	return proj
}

// renderWorkerIntentProjection formats the intent-scoped subgraph projection
// for the worker's launch user message. The operator's own text keeps its place
// outside env's data envelope; all agent/target-derived content is framed inside
// it (#124).
func renderWorkerIntentProjection(proj WorkerIntentProjection, env dataEnvelope) string {
	b, err := json.Marshal(proj)
	if err != nil {
		return ""
	}
	omissionNote := ""
	if proj.OmittedFacts > 0 || proj.OmittedFindings > 0 {
		omissionNote = fmt.Sprintf(" (%d unrelated-host fact(s) and %d finding(s) omitted; call graph_overview or list_facts if cross-host context is needed)", proj.OmittedFacts, proj.OmittedFindings)
	}
	return env.intro() +
		renderOverviewSections(proj.TaskFields, env) +
		"\n\n[Intent-scoped context projection for AWARENESS ONLY - execute ONLY your assigned intent" + omissionNote + "]:\n" +
		env.wrap("intent_projection", string(b))
}
