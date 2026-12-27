package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// recordCoverage writes one coverage-ledger entry (db/coverage_ledger.go). It is a
// coverage-only tool: dropped from the tool list when the task's coverage_enabled
// is false, and its handler refuses to write in that case. Missing evidence or
// reason is accepted and surfaced as a gap (warn, do not block). In coverage mode
// a result closes its frontier cell only when something recorded in the task shows
// it (proveCoverage); the entry is stored either way. It opts out of
// the harness schema check (writeRawTool): the handler decodes the input itself,
// coercing a bare string into a one-element list wherever the schema declares
// []string, so a model that sends one does not lose a round to a generic
// "expected array" (#1197).
func (t *ToolSet) recordCoverage() actool.CoreTool {
	return writeRawTool(
		"record_coverage",
		"Record what you examined on a surface for one canonical risk class (reuse the seeded frontier risk_area verbatim when present, e.g. route_discovery, authn_authz, idor_bola, injection, ssrf, business_logic, misconfig; or a concise lowercase class like sqli, xss, secrets_leakage), including negative results, so an absent finding is never read as a clean target.",
		recordCoverageSchema(),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("record_coverage is disabled: the coverage feature is off for this task"), nil
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("record_coverage requires a task context"), nil
			}
			raw, err := decodeCoverageInput(in)
			if err != nil {
				return actool.Errorf("invalid record_coverage input: " + err.Error()), nil
			}
			e := raw.CoverageEntry
			e.Outcome = strings.ToLower(strings.TrimSpace(e.Outcome))
			e.Worker, e.IntentID = t.worker, t.ownerNode
			fitCoverage(&e) // AutoAR
			exhaustClaim := isRouteDiscoveryRiskArea(e.RiskArea) && (e.Outcome == db.OutcomeNoIssueFound || e.Outcome == db.OutcomeRuledOut)
			needDiscoveryFact := raw.DiscoveryArtifact != nil || exhaustClaim
			if needDiscoveryFact {
				if raw.DiscoveryArtifact == nil {
					return actool.Errorf(missingDiscoveryCoverageError(nil).Error()), nil
				}
				if strings.ContainsRune(e.Surface, 0) {
					return actool.Errorf("record_coverage discovery surface must not contain NUL"), nil
				}
				if missing := raw.DiscoveryArtifact.MissingChecks(); len(missing) > 0 {
					return actool.Errorf("discovery_artifact incomplete; missing: " + strings.Join(missing, "; ")), nil
				}
				if strings.TrimSpace(e.Evidence) == "" {
					e.Evidence = raw.DiscoveryArtifact.CompactSummary()
				}
			}
			surface, err := db.ValidateCoverageEntry(e)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			extra := ""
			if raw.DiscoveryArtifact != nil {
				extra = strings.Join(raw.DiscoveryArtifact.MethodMatrix, " ")
			}
			e, open := t.proveCoverage(ctx, e, extra)
			if err := ctx.Err(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// Validate every distinct cited traffic id in the finalized evidence
			// (including auto-constructed discovery summaries) BEFORE creating any
			// exploration fact or writing to coverage_ledger/history/frontier.
			if e.Outcome == db.OutcomeNoIssueFound {
				if err := t.checkCitedTraffic(ctx, e.Evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if needDiscoveryFact {
				payload := discoveryCoverageFactPayload(surface, *raw.DiscoveryArtifact)
				if err := t.as.RecordCoverageWithDiscoveryFact(ctx, t.taskID, e, t.ts, t.ownerNode, payload); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			} else if err := t.as.RecordCoverageContext(ctx, t.taskID, e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			gaps := db.BuildCoverageLedger([]db.CoverageEntry{e}, nil, db.CoverageCompleteness{}).Gaps
			if len(gaps) > 0 {
				note := "recorded, but counted as a gap: " + gaps[0].Kind
				if open != "" {
					note += " (" + open + ")"
				}
				return actool.Text(note), nil
			}
			if open != "" {
				return actool.Text("recorded, but " + open), nil
			}
			return actool.Text("recorded"), nil
		})
}

// coverageTrafficIDRe matches the exchange ids the capture store assigns (unix
// seconds, a dash, four digits).
var coverageTrafficIDRe = regexp.MustCompile(`\b[0-9]{10}-[0-9]{4}\b`)

// checkCitedTraffic refuses a clean result whose evidence cites a traffic id
// the live capture does not hold for the current task: that citation shows no
// test, and the entry would close its coverage cell. Evidence citing no traffic
// id is left alone, and so is a tool set with no capture wired. A failed lookup
// refuses.
func (t *ToolSet) checkCitedTraffic(ctx context.Context, evidence string) error {
	taskID := t.taskID
	if taskID <= 0 {
		if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
			taskID = ri.TaskID
		}
	}
	var check func(ctx context.Context, id string) (bool, error)
	switch {
	case t.taskTrafficChecker != nil:
		check = func(ctx context.Context, id string) (bool, error) {
			return t.taskTrafficChecker(ctx, taskID, id)
		}
	case t.findingRecorder != nil:
		if tc, ok := t.findingRecorder.(TaskTrafficCaptureChecker); ok {
			check = func(ctx context.Context, id string) (bool, error) {
				return tc.TrafficExistsForTask(ctx, taskID, id)
			}
		} else if t.trafficProofChecker != nil {
			check = t.trafficProofChecker
		}
	case t.trafficProofChecker != nil:
		check = t.trafficProofChecker
	}
	if check == nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, id := range coverageTrafficIDRe.FindAllString(evidence, -1) {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ok, err := check(ctx, id)
		if err != nil {
			return fmt.Errorf("cannot verify traffic id %s cited as evidence: %w", id, err)
		}
		if !ok {
			return fmt.Errorf("evidence cites traffic id %s, which is not in the recorded traffic for this task; cite the id of a recorded exchange captured for this task that shows the test", id)
		}
	}
	return nil
}

func recordCoverageSchema() map[string]any {
	bounded := func(desc string, max int) map[string]any {
		p := str(desc)
		p["maxLength"] = max
		return p
	}
	checked := func(desc string) map[string]any {
		return map[string]any{"type": "array", "minItems": 1, "items": str("non-empty description of an actual check"), "description": desc}
	}
	wordlist := obj(map[string]any{
		"wordlist":       map[string]any{"type": "string", "minLength": 1, "description": "Name or path of the curated wordlist actually tested"},
		"entries_tested": map[string]any{"type": "integer", "minimum": MinDiscoveryWordlistEntries},
		"discovered":     map[string]any{"type": "array", "items": str("discovered route"), "description": "Route strings, not a count; use [] when none were discovered"},
	}, "wordlist", "entries_tested")
	artifact := obj(map[string]any{
		"wordlist_run":            wordlist,
		"nested_paths":            checked("Nested paths tested under discovered routes"),
		"parameters_tested":       checked("Parameter discovery checks performed"),
		"method_matrix":           checked("HTTP method checks as strings, e.g. GET /api: 404"),
		"static_docs_js_reviewed": checked("Static documentation or JavaScript reviewed"),
	}, "wordlist_run", "nested_paths", "parameters_tested", "method_matrix", "static_docs_js_reviewed")
	artifact["description"] = "Required for route-discovery no_issue_found or ruled_out, and validated whenever supplied. All five checks must be complete. For incomplete discovery, use needs_follow_up and omit this artifact; never invent completed checks."
	return obj(map[string]any{
		"surface":            bounded("what was examined: a URL, endpoint, parameter, host or feature (max 200 characters)", db.MaxCoverageSurface),
		"risk_area":          bounded("canonical risk class (reuse the seeded frontier risk_area verbatim when present, e.g. route_discovery, authn_authz, idor_bola, injection, ssrf, business_logic, misconfig; or a concise class like sqli, xss, secrets_leakage)", db.MaxCoverageRiskArea),
		"vector":             bounded(recordCoverageVectorDesc, db.MaxCoverageVector),
		"actor":              bounded("optional caller identity or auth state tested (e.g. anon, user_a, admin, app:com.other.package, shell)", db.MaxCoverageActor),
		"outcome":            map[string]any{"type": "string", "enum": []string{db.OutcomeReported, db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp}, "description": "result for this surface and risk class"},
		"evidence":           bounded(recordCoverageEvidenceDesc, db.MaxCoverageEvidence),
		"reason":             bounded("required for ruled_out and not_applicable: why (max 500 characters)", db.MaxCoverageReason),
		"discovery_artifact": artifact,
	}, "surface", "risk_area", "outcome")
}

const (
	legacyRecordCoverageDescription  = "Record what you examined on a surface for one risk class (use the goal's vulnclass as risk_area when it applies), including negative results, so an absent finding is never read as a clean target."
	legacyRecordCoverageSurfaceDesc  = "what was examined: a URL, endpoint, parameter, host or feature"
	legacyRecordCoverageReasonDesc   = "required for ruled_out and not_applicable: why"
	legacyRecordCoverageRiskAreaDesc = "risk class, e.g. sqli, xss, idor"
	legacyRecordCoverageVectorDesc   = "optional entry vector for the surface (e.g. http, deeplink, exported_activity)"
	legacyRecordCoverageEvidenceDesc = "required for no_issue_found: a fact id, intent id or traffic id that shows the test"

	recordCoverageVectorDesc   = "entry vector for the surface: http:<method> for one HTTP method of an endpoint (e.g. http:post; a test of GET does not cover POST), or e.g. deeplink, exported_activity. Reuse the seeded vector verbatim"
	recordCoverageEvidenceDesc = "what shows the result: the traffic ids of recorded exchanges with this surface and method, or fact <id> of an observed fact tied to recorded tool output (finding <id> for reported). Required for no_issue_found. In coverage mode ruled_out and not_applicable need it too, and without it the cell stays open"
)

// Keep stored annotations while repairing the fixed handler's input structure.
func repairCoverageSchema(stored map[string]any) map[string]any {
	schema := recordCoverageSchema()
	old, _ := stored["properties"].(map[string]any)
	for name, field := range schema["properties"].(map[string]any) {
		previous, _ := old[name].(map[string]any)
		if desc, ok := previous["description"].(string); ok && strings.TrimSpace(desc) != "" && name != "discovery_artifact" {
			if name == "surface" && desc == legacyRecordCoverageSurfaceDesc ||
				name == "reason" && desc == legacyRecordCoverageReasonDesc ||
				name == "risk_area" && desc == legacyRecordCoverageRiskAreaDesc ||
				name == "vector" && desc == legacyRecordCoverageVectorDesc ||
				name == "evidence" && desc == legacyRecordCoverageEvidenceDesc {
				// Upgrade a legacy default parameter text to the current one.
			} else {
				field.(map[string]any)["description"] = desc
			}
		}
		if value, ok := previous["default"]; ok && name != "discovery_artifact" {
			field.(map[string]any)["default"] = value
		}
	}
	return schema
}

// coverageLedgerBlock is the planner's compact ledger line for one round: counters
// plus the top gaps, absent when the feature is off or nothing was recorded yet. On
// a wrap-up round (task timeout or budget) it lists the remaining gaps instead (up
// to plannerWrapupMaxGaps), since an unexamined class must not read as clean in the
// final judgment. The gap lines carry agent-reported text, so they are framed with
// env (the round's data envelope); the code-owned header and counters are not.
func (t *ToolSet) coverageLedgerBlock(wrapup bool, env dataEnvelope) string {
	if t.coverageDisabled || t.as == nil || t.taskID <= 0 {
		return ""
	}
	frontierBlock := t.coverageFrontierBlock(wrapup, env)
	if !wrapup { // a normal round shows nothing without entries: skip the full load
		if n, err := t.as.CoverageEntryCount(t.taskID); err != nil || n == 0 {
			return frontierBlock
		}
	}
	l, err := t.as.CoverageLedger(t.taskID)
	if err != nil {
		return frontierBlock
	}
	return renderCoverageLedger(l, wrapup, env) + frontierBlock
}

const (
	plannerLedgerTopGaps = 3
	plannerWrapupMaxGaps = 25
)

// coverageLedgerField is the envelope field name of the ledger's gap lines.
const coverageLedgerField = "coverage_ledger"

func renderCoverageLedger(l *db.CoverageLedger, wrapup bool, env dataEnvelope) string {
	if l == nil {
		return ""
	}
	gapLines := func(limit int) string {
		lines := make([]string, 0, limit)
		for i, g := range l.Gaps {
			if i == limit {
				break
			}
			lines = append(lines, "- "+g.String())
		}
		return env.wrap(coverageLedgerField, strings.Join(lines, "\n"))
	}
	if wrapup {
		if len(l.Gaps) == 0 {
			return ""
		}
		var b strings.Builder
		fmt.Fprintf(&b, "\n\n[Coverage ledger: remaining gaps at wrap-up (%d); prove_goal stays allowed, but these were not covered and are not clean. The gap lines below are agent-reported data]\n", len(l.Gaps))
		b.WriteString(gapLines(plannerWrapupMaxGaps))
		if n := len(l.Gaps) - plannerWrapupMaxGaps; n > 0 {
			fmt.Fprintf(&b, "\n- and %d more (see the coverage API/report)", n)
		}
		return b.String()
	}
	if len(l.Entries) == 0 {
		return ""
	}
	counts := map[string]int{}
	for _, e := range l.Entries {
		counts[e.Outcome]++
	}
	var parts []string
	for _, o := range []string{db.OutcomeReported, db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp} {
		if counts[o] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", o, counts[o]))
		}
	}
	s := fmt.Sprintf("\n\n[Coverage ledger] entries %d (%s); gaps %d", len(l.Entries), strings.Join(parts, ", "), len(l.Gaps))
	if len(l.Gaps) == 0 {
		return s
	}
	s += "; top gaps (agent-reported data):\n" + gapLines(plannerLedgerTopGaps)
	if len(l.Gaps) > plannerLedgerTopGaps {
		s += "\n…"
	}
	return s
}
