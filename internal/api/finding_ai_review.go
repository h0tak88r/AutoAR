package api

// The Ai-Review of a hit that goes to Discord. The AI looks at a hit before its message goes
// out, and the message says what came of it: valid, DP or Not-Sure (triage.AIReviewLabel).
// It is the same look a hit in the queue gets, and it is stored the same way.

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
	"github.com/h0tak88r/AutoAR/internal/triage"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// How long a message waits for the AI. What has no answer by then is Not-Sure.
var aiReviewTimeout = 5 * time.Minute

const aiReviewWorkers = 3

// aiReviewSlots bounds the looks of all messages together.
var aiReviewSlots = make(chan struct{}, aiReviewWorkers)

// aiReviewFindings gives every hit of a new-findings message its Ai-Review value. Only the
// worst hits stand in the message; the log counts the others.
func aiReviewFindings(scanID string, worst []*db.Finding, total int) map[int64]string {
	reviews := make(map[int64]string, len(worst))
	if skipped := total - len(worst); skipped > 0 {
		log.Printf("[findings] %s: ai-review skipped %d of %d new findings; only the %d in the message are reviewed", scanID, skipped, total, len(worst))
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), aiReviewTimeout)
	defer cancel()
	type result struct {
		id    int64
		label string
	}
	results := make(chan result, len(worst))
	for _, f := range worst {
		go func() { results <- result{f.ID, aiReview(ctx, f)} }()
	}
	counts := map[string]int{}
	for range worst {
		r := <-results
		reviews[r.id] = r.label
		counts[r.label]++
	}
	if len(worst) > 0 {
		log.Printf("[findings] %s: ai-review %d findings in %s: valid=%d DP=%d Not-Sure=%d", scanID, len(worst),
			time.Since(start).Round(time.Millisecond), counts[triage.AIReviewValid], counts[triage.AIReviewDP], counts[triage.AIReviewNotSure])
	}
	return reviews
}

// aiReview is the Ai-Review value of a finding. What a person decided counts first, then a
// look that is stored. Without either the AI looks now, and when ctx ends first the finding
// waits in the queue for its turn.
func aiReview(ctx context.Context, f *db.Finding) string {
	if label := triage.AIReviewOf(f); label != "" {
		return label
	}
	done := make(chan string, 1)
	go func() {
		label := triage.AIReviewNotSure
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[findings] ai-review finding %d: %v", f.ID, r)
			}
			done <- label
		}()
		select {
		case aiReviewSlots <- struct{}{}:
			defer func() { <-aiReviewSlots }()
		case <-ctx.Done():
			return
		}
		w, err := db.ClaimFindingWriteup(f.ID, db.WriteupHit)
		switch {
		case err != nil:
			log.Printf("[findings] ai-review finding %d: %v", f.ID, err)
			return
		case w != nil:
			runWriteupWithin(ctx, w)
		default:
			waitWriteup(ctx, f.ID)
		}
		if now, err := db.GetFinding(f.ID); err == nil {
			if kept := triage.AIReviewOf(now); kept != "" {
				label = kept
			}
		}
	}()
	select {
	case label := <-done:
		return label
	case <-ctx.Done():
		return triage.AIReviewNotSure
	}
}

// waitWriteup waits for the worker that has the finding's report now.
func waitWriteup(ctx context.Context, id int64) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		if w, err := db.GetFindingWriteup(id); err == nil && (w == nil || w.State != "running") {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// ── The message about one hit ────────────────────────────────────────────────

const (
	// A node has no Findings: its message brings the hit along, and the AutoAR that sends the
	// message takes it out and has it reviewed.
	nodeHitField = "autoar-hit"
	nodeHitBytes = 24 << 10
)

// tellHit sends the message about a nuclei hit once the AI looked at it. The engine that
// calls it does not wait. send is what takes the message to its channel.
func tellHit(scanID string, event *output.ResultEvent, msg string, send func(utils.DiscordCard)) {
	card := utils.DiscordCardFrom(msg)
	var hit triage.Finding
	line, err := nuclei.EventLine(event)
	ok := err == nil
	if ok {
		hit, ok = triage.ParseNucleiLine(line, scanID)
	}
	if workingForNode.Load() != nil {
		if ok {
			if len(hit.Response) > nodeHitBytes {
				hit.Response = hit.Response[:nodeHitBytes]
			}
			raw, _ := json.Marshal(hit)
			card.Fields = append(card.Fields, utils.DiscordField{Name: nodeHitField, Value: string(raw)})
		}
		send(card)
		return
	}
	if !ok {
		send(withReview(card, triage.AIReviewNotSure))
		return
	}
	go sendReviewed(scanID, hit, card, send)
}

// sendReviewed records a hit, has it reviewed and sends its message.
func sendReviewed(scanID string, hit triage.Finding, card utils.DiscordCard, send func(utils.DiscordCard)) {
	label := triage.AIReviewNotSure
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[findings] %s: the message of a hit: %v", scanID, r)
		}
		send(withReview(card, label))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), aiReviewTimeout)
	defer cancel()
	rec, _, err := recordScanHit(scanID, hit)
	if err != nil { // the import of the same scan was faster
		rec, _, err = recordScanHit(scanID, hit)
	}
	if err == nil {
		rec, err = db.GetFinding(rec.ID)
	}
	if err != nil {
		log.Printf("[findings] %s: record %s: %v", scanID, hit.TemplateID, err)
		return
	}
	label = aiReview(ctx, rec)
}

func withReview(card utils.DiscordCard, label string) utils.DiscordCard {
	card.Fields = append(card.Fields, utils.DiscordField{Name: triage.AIReviewField, Value: label})
	return card
}

// nodeHit takes the hit out of a node's message.
func nodeHit(scanID string, card *utils.DiscordCard) (hit triage.Finding, ok bool) {
	for i, f := range card.Fields {
		if f.Name == nodeHitField {
			card.Fields = append(card.Fields[:i:i], card.Fields[i+1:]...)
			ok = json.Unmarshal([]byte(f.Value), &hit) == nil && hit.TemplateID != ""
			hit.ScanID = scanID
			return hit, ok
		}
	}
	return hit, false
}
