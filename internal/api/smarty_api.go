package api

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/scanner/smarty"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// smarty — native CVE-2026-82531 verifier, folded into the zerodays scan (see
// scanZerodays). runSmartyScan runs internal/scanner/smarty against a
// caller-supplied host list or, when none is given, every live host in the
// database: homepage fingerprint gate, then the warm→poison→trigger chain with a
// computed-output payload (arithmetic echo only — no commands, no data access;
// see the package doc). Hits webhook the findings channel with the catalog scope
// tag.

// smartyRunReq is the host/param selection the zerodays orchestrator passes in.
type smartyRunReq struct {
	Hosts  []string `json:"hosts"`
	Params []string `json:"params"`
	Paths  []string `json:"paths"`

	Name string `json:"name"`
}

// runSmartyScan runs the verifier under scanID and returns the number of
// vulnerable hosts. When aggregated is true it is a check inside a larger scan
// (zerodays): it skips its own scan-stat updates (the orchestrator totals them)
// but still writes per-hit webhooks and the JSON result file.
func runSmartyScan(scanID string, req smartyRunReq, aggregated bool) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Hour)
	defer cancel()

	hits := []smarty.Result{}
	var mu = make(chan struct{}, 1)
	mu <- struct{}{}

	// Read-only (Active false): the confirm chain writes a PHP payload into
	// the target's template cache, so scans only fingerprint and list
	// candidates. See smarty.Options.Active.
	var candidates []smarty.Result
	opts := smarty.Options{Params: req.Params, Paths: req.Paths}
	opts.OnCandidate = func(r smarty.Result) {
		<-mu
		candidates = append(candidates, r)
		mu <- struct{}{}
		logger.GetLogger().Infof("[SMARTY] candidate (read-only): %s — %s app", r.Host, r.App)
	}
	onHit := func(r smarty.Result) {
		<-mu
		hits = append(hits, r)
		mu <- struct{}{}

		tag := raceScopeTag(raceProgramsForHost(strings.TrimPrefix(strings.TrimPrefix(r.Host, "https://"), "http://")))
		msg := fmt.Sprintf("[CONFIRMED] **CVE-2026-82531 Smarty RCE CONFIRMED — %s** (`%s` · app %s · param `%s`)\n• Evidence: computed marker `%s` executed via poisoned cache\n• Scope: %s",
			r.Host, r.Host, r.App, r.Param, r.Evidence, tag)
		if err := utils.SendPurposeWebhookErr("findings", msg); err != nil {
			logger.GetLogger().Errorf("[SMARTY] hit webhook failed for %s: %v", r.Host, err)
		}
	}

	hostBatch := func(hosts []string) {
		smarty.Run(ctx, hosts, opts, onHit)
	}

	if len(req.Hosts) > 0 {
		hostBatch(req.Hosts)
	} else {
		// Keyset pages over live hosts — same stream the global nuclei runs use,
		// processed page-by-page so 400k+ hosts never sit in memory. Transient
		// page errors retry.
		var cursor int64
		pages, swept := 0, 0
		for {
			var (
				subs []db.GlobalSubdomain
				next int64
				err  error
			)
			for attempt := 0; attempt < 3; attempt++ {
				if subs, next, err = db.ListLiveSubdomainsAfter(cursor, 5000); err == nil {
					break
				}
				time.Sleep(time.Duration(attempt+1) * 3 * time.Second)
			}
			if err != nil {
				logger.GetLogger().Errorf("[SMARTY] live-host dump failed after cursor %d (page %d, %d hosts swept): %v", cursor, pages, swept, err)
				return len(hits), fmt.Errorf("live-host dump failed after cursor %d: %w", cursor, err)
			}
			if len(subs) == 0 {
				break
			}
			var hosts []string
			for _, s := range subs {
				if u := s.BestURL(); u != "" {
					hosts = append(hosts, u)
				}
			}
			hostBatch(hosts)
			cursor = next
			pages++
			swept += len(hosts)
			<-mu
			hitsSoFar := len(hits)
			mu <- struct{}{}
			logger.GetLogger().Infof("[SMARTY] %s: page %d — %d hosts swept, %d hit(s) so far", scanID, pages, swept, hitsSoFar)
			if !aggregated {
				_ = db.UpdateScanStats(scanID, hitsSoFar, 0)
			}
		}
	}

	<-mu
	n := len(hits)
	cands := append([]smarty.Result(nil), candidates...)
	mu <- struct{}{}
	if n > 0 {
		if err := utils.WriteJSONToScanDir(scanID, "smarty-cve-2026-82531.json", hits); err != nil {
			logger.GetLogger().Errorf("[SMARTY] results write failed: %v", err)
		}
	}
	if len(cands) > 0 {
		if err := utils.WriteJSONToScanDir(scanID, "smarty-cve-2026-82531-candidates.json", cands); err != nil {
			logger.GetLogger().Errorf("[SMARTY] candidates write failed: %v", err)
		}
	}
	logger.GetLogger().Infof("[SUMMARY] smarty CVE-2026-82531 (read-only): %d Smarty app candidate(s) to confirm by hand", len(cands))
	if !aggregated {
		_ = db.UpdateScanStats(scanID, n, 0)
	}
	logger.GetLogger().Infof("[SMARTY] scan %s completed: %d vulnerable host(s)", scanID, n)
	return n, nil
}
