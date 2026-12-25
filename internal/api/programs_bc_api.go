package api

// Bugcrowd programs through the Hacker API: used when the Bugcrowd account
// holds an API token instead of a session cookie (see bugcrowd.IsAPIToken).

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Seams for tests.
var (
	bcListEngagements = bugcrowd.ListEngagements
	bcEngagementScope = bugcrowd.EngagementScope
	bcEngagementBrief = bugcrowd.EngagementBrief
)

// bcEngagementsTTL is how long a token's engagement list (code → id) is
// reused to resolve a program handle for a scope lookup.
const bcEngagementsTTL = 30 * time.Minute

type bcEngagementIndex struct {
	at     time.Time
	byCode map[string]bugcrowd.Engagement
}

var (
	bcEngMu    sync.Mutex
	bcEngIndex = map[string]bcEngagementIndex{} // sha256(token) → index
)

func bcTokenKey(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func bcRememberEngagements(token string, engs []bugcrowd.Engagement) {
	idx := bcEngagementIndex{at: time.Now(), byCode: make(map[string]bugcrowd.Engagement, len(engs))}
	for _, e := range engs {
		idx.byCode[strings.ToLower(e.Code)] = e
	}
	bcEngMu.Lock()
	bcEngIndex[bcTokenKey(token)] = idx
	bcEngMu.Unlock()
}

// bcEngagementFor resolves a program handle (the engagement code) to its
// engagement, listing the token's engagements when the index is stale.
func bcEngagementFor(token, handle string) (bugcrowd.Engagement, bool) {
	key := bcTokenKey(token)
	bcEngMu.Lock()
	idx, ok := bcEngIndex[key]
	bcEngMu.Unlock()
	if !ok || time.Since(idx.at) > bcEngagementsTTL {
		engs, err := bcListEngagements(token)
		if err != nil && len(engs) == 0 {
			return bugcrowd.Engagement{}, false
		}
		bcRememberEngagements(token, engs)
		bcEngMu.Lock()
		idx = bcEngIndex[key]
		bcEngMu.Unlock()
	}
	e, ok := idx.byCode[strings.ToLower(strings.TrimSpace(handle))]
	return e, ok
}

// bcAccountToken is what an account asks Bugcrowd with, "" when Bugcrowd refuses it.
var bcAccountToken = func(a accounts.Account) string {
	token, _, _ := accounts.BugcrowdSession(a, false)
	return token
}

// bcProgramPolicy is the program's published brief. Only the Hacker API gives it:
// an account that signs in on the site has none.
func bcProgramPolicy(token, handle string) string {
	if !bugcrowd.IsAPIToken(token) {
		return ""
	}
	e, ok := bcEngagementFor(token, handle)
	if !ok {
		return ""
	}
	text, err := bcEngagementBrief(token, e.ID)
	if err != nil {
		log.Printf("[PROGRAMS] brief of bugcrowd/%s: %s", handle, bugcrowd.APIErrorHint(err))
	}
	return text
}

// bcPolicyEvery is how often the briefs are read again: a request for each program, at
// Bugcrowd's 60 a minute.
const bcPolicyEvery = 24 * time.Hour

var bcPoliciesAt atomic.Int64 // unix time of the last round

// refreshBCPolicies stores the briefs of the programs an API token sees.
func refreshBCPolicies(programs []ProgramSummary) {
	last, now := bcPoliciesAt.Load(), time.Now()
	if now.Sub(time.Unix(last, 0)) < bcPolicyEvery || !bcPoliciesAt.CompareAndSwap(last, now.Unix()) {
		return
	}
	var tokens []string
	for _, a := range accounts.For("bc") {
		if token := bcAccountToken(a); bugcrowd.IsAPIToken(token) {
			tokens = append(tokens, token)
		}
	}
	for _, p := range programs {
		if p.Platform != "bc" {
			continue
		}
		for _, token := range tokens {
			if text := bcProgramPolicy(token, p.Handle); text != "" {
				storeProgramPolicies("bc", []ProgramSummary{{Handle: p.Handle, Policy: text}})
				break
			}
		}
	}
}

// fetchBCProgramsAPI lists the engagements the token can see as programs.
func fetchBCProgramsAPI(token string, bbpOnly, includeScope bool) ([]ProgramSummary, error) {
	engs, err := bcListEngagements(token)
	if err != nil && len(engs) == 0 {
		if ae := (*bugcrowd.APIError)(nil); !errors.As(err, &ae) {
			return nil, fmt.Errorf("bugcrowd API: %w", err)
		}
		return nil, fmt.Errorf("bugcrowd API: %s", bugcrowd.APIErrorHint(err))
	}
	bcRememberEngagements(token, engs)
	now := time.Now().UTC().Format(time.RFC3339)
	var out []ProgramSummary
	for _, e := range engs {
		if e.IsDemo || (bbpOnly && !e.OffersBounty) || !validProgramHandle(e.Code) {
			continue
		}
		name := strings.TrimSpace(e.Name)
		if name == "" {
			name = e.Code
		}
		submission := "open"
		if strings.Contains(e.State, "paused") {
			submission = "paused"
		}
		out = append(out, ProgramSummary{
			ID: e.Code, Platform: "bc", Handle: e.Code, Name: name, URL: e.BriefURL,
			State: e.State, SubmissionState: submission, OffersBounties: e.OffersBounty,
			Currency: "usd", UpdatedAt: now,
		})
	}
	if includeScope {
		enrichBCScopeCountsAPI(out, token)
	}
	return out, nil
}

// enrichBCScopeCountsAPI fills scope counts and assets. Requests made with
// one token are paced inside the client (Bugcrowd allows 60 a minute), so two
// workers are enough.
func enrichBCScopeCountsAPI(programs []ProgramSummary, token string) {
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for i := range programs {
		wg.Add(1)
		sem <- struct{}{}
		go func(p *ProgramSummary) {
			defer utils.RecoverPanic("programs:bc-api-scope")
			defer wg.Done()
			defer func() { <-sem }()
			s := fetchBCScopeSummaryAPI(p.Handle, token)
			if s.ScopeTargets == 0 {
				return // failed or empty: keep what was stored
			}
			p.ScopeTargets, p.Assets, p.AssetTypes = s.ScopeTargets, s.Assets, s.AssetTypes
			p.LatestTarget, p.LatestTargetUpdatedAt, p.LatestTargetBrief = s.LatestTarget, s.LatestTargetUpdatedAt, s.LatestTargetBrief
			_ = db.UpsertProgramScope(db.PersistedProgramScope{
				Platform: p.Platform, Handle: p.Handle,
				ScopeTargets: p.ScopeTargets, LatestTarget: p.LatestTarget,
				LatestTargetUpdatedAt: p.LatestTargetUpdatedAt, LatestTargetBrief: p.LatestTargetBrief,
			})
		}(&programs[i])
	}
	wg.Wait()
}

// fetchBCScopeSummaryAPI reads one program's in-scope targets and stores its
// reward range. The API dates the scope, not each target, so no "latest
// target" is claimed.
func fetchBCScopeSummaryAPI(handle, token string) ProgramSummary {
	summary := ProgramSummary{Platform: "bc", Handle: handle}
	e, ok := bcEngagementFor(token, handle)
	if !ok {
		return summary
	}
	s, err := bcEngagementScope(token, e.ID)
	if err != nil || !s.Published {
		return summary
	}
	var minCents, maxCents int
	for _, t := range s.InScope {
		v := strings.TrimSpace(t.Value)
		if v == "" || v == "REDACTED" {
			continue
		}
		summary.ScopeTargets++
		summary.Assets = append(summary.Assets, v)
		summary.AssetTypes = append(summary.AssetTypes, t.Type)
		if t.RewardMaxCents > maxCents {
			maxCents = t.RewardMaxCents
		}
		if t.RewardMinCents > 0 && (minCents == 0 || t.RewardMinCents < minCents) {
			minCents = t.RewardMinCents
		}
	}
	if maxCents > 0 {
		if err := db.SaveProgramMetrics(db.ProgramMetrics{Platform: "bc", Handle: handle, Source: "bc-api",
			Currency: "USD", BountyMin: float64(minCents) / 100, BountyMax: float64(maxCents) / 100}); err != nil {
			utils.GetLogger().Infof("[WARN] storing Bugcrowd reward range for %s: %v", handle, err)
		}
	}
	return summary
}
