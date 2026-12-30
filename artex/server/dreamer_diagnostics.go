package server

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
)

var dreamerOutcomeValues = map[string]struct{}{
	"published": {}, "duplicate": {}, "no_sources": {}, "reflection_failed": {}, "canceled": {},
	"model_unavailable": {}, "source_error": {}, "commit_unknown": {}, "storage_error": {}, "other": {},
}

var dreamerFailureValues = map[string]struct{}{
	"none": {}, "unknown": {}, "other": {},
	"provider_timeout": {}, "provider_rate_limit": {}, "provider_rejected": {}, "provider_transport": {}, "provider_error": {},
	"deadline": {}, "canceled": {}, "output_truncated": {}, "unexpected_stop": {}, "tool_call": {},
	"invalid_json": {}, "invalid_schema": {}, "invalid_encoding": {}, "size_limit": {}, "quote_mismatch": {},
	"citation_invalid": {}, "advice_limit": {}, "relation_invalid": {}, "invalid_source": {},
	"provider_missing": {}, "internal_error": {},
	"model_unavailable": {}, "source_error": {}, "reflection_failed": {}, "commit_unknown": {}, "storage_error": {},
}

var dreamerAttemptCategoryValues = map[string]struct{}{
	"ok":               {},
	"provider_timeout": {}, "provider_rate_limit": {}, "provider_rejected": {}, "provider_transport": {}, "provider_error": {},
	"deadline": {}, "canceled": {}, "output_truncated": {}, "unexpected_stop": {}, "tool_call": {},
	"invalid_json": {}, "invalid_schema": {}, "invalid_encoding": {}, "size_limit": {}, "quote_mismatch": {},
	"citation_invalid": {}, "advice_limit": {}, "relation_invalid": {}, "invalid_source": {},
	"provider_missing": {}, "internal_error": {}, "unknown": {}, "other": {},
}

var dreamerStopValues = map[string]struct{}{
	"end_turn": {}, "stop": {}, "max_tokens": {}, "tool_use": {}, "none": {}, "other": {},
}

func allowlistedDreamerValue(value, fallback string, allowed map[string]struct{}) string {
	if _, ok := allowed[value]; ok {
		return value
	}
	return fallback
}

// dreamerPassDiagnostic is a bounded, content-free summary of one claimed
// Dreamer pass. It intentionally contains only numeric counters, booleans,
// and allowlisted outcome/category/stop values.
type dreamerPassDiagnostic struct {
	started         time.Time
	activitySources int
	factSources     int
	snapshotBytes   int
	fallbackUsed    bool
	attempts        []agent.DreamerAttemptDiagnostic
	failure         string
	proposals       int
	batchInserted   bool
}

func (d *dreamerPassDiagnostic) addAgentDiagnostics(diag agent.DreamerDiagnostics) {
	d.attempts = append(d.attempts, diag.Attempts...)
	// The latest Reflect outcome owns the final failure category; earlier
	// failures remain visible in Attempts.
	d.failure = diag.FailureCategory
	if diag.ActivitySources > 0 || diag.FactSources > 0 {
		d.activitySources = diag.ActivitySources
		d.factSources = diag.FactSources
	}
	if diag.SnapshotBytes > 0 {
		d.snapshotBytes = diag.SnapshotBytes
	}
}

func (d *dreamerPassDiagnostic) logSummary(code string, noSources bool) {
	log.Print(d.summary(code, noSources))
}

func (d *dreamerPassDiagnostic) summary(code string, noSources bool) string {
	outcome := code
	if outcome == "" {
		switch {
		case noSources:
			outcome = "no_sources"
		case d.batchInserted:
			outcome = "published"
		default:
			outcome = "duplicate"
		}
	}
	outcome = allowlistedDreamerValue(outcome, "other", dreamerOutcomeValues)
	failure := d.failure
	if failure == "" {
		switch outcome {
		case "published", "duplicate", "no_sources":
			failure = "none"
		case "reflection_failed":
			failure = "unknown"
		default:
			failure = outcome
		}
	}
	failure = allowlistedDreamerValue(failure, "unknown", dreamerFailureValues)
	details := make([]string, 0, len(d.attempts))
	for i, a := range d.attempts {
		category := a.Category
		if category == "" {
			category = "ok"
		}
		category = allowlistedDreamerValue(category, "other", dreamerAttemptCategoryValues)
		stop := a.StopReason
		if stop == "" {
			stop = "none"
		}
		stop = allowlistedDreamerValue(stop, "other", dreamerStopValues)
		details = append(details, fmt.Sprintf("%d:%s/%s/in=%d/out=%d/bytes=%d/think=%t",
			i+1, category, stop, a.InputTokens, a.OutputTokens, a.AnswerBytes, a.HasThinking))
	}
	if len(details) == 0 {
		details = append(details, "none")
	}
	elapsed := time.Since(d.started).Milliseconds()
	if elapsed < 0 {
		elapsed = 0
	}
	return fmt.Sprintf("[dreamer] outcome=%s failure=%s elapsed_ms=%d sources=%d activities=%d facts=%d snapshot_bytes=%d fallback=%t proposals=%d attempts=%d attempt_detail=%s",
		outcome, failure, elapsed, d.activitySources+d.factSources,
		d.activitySources, d.factSources, d.snapshotBytes,
		d.fallbackUsed, d.proposals, len(d.attempts), strings.Join(details, ";"))
}
