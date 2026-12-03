package api

// bugbounty.sa on the Programs page.
//
// Every other platform here is fetched from its own API. bugbounty.sa has
// none, so its programs come from the operator's Notion database
// (internal/bbsa) — one HTTP request per refresh, which is why this fetcher
// always runs with scope included: there is nothing cheaper to fetch first.
//
// A deployment without the Notion settings gets no rows and no error: the
// platform is simply not configured, exactly like a missing platform token.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bbsa"
)

// saFetchTimeout bounds one Notion read.
const saFetchTimeout = 60 * time.Second

// hasSASource reports whether bugbounty.sa can be fetched at all.
func hasSASource() bool { return bbsa.Configured() }

// fetchSAPrograms reads the Notion database and renders each bugbounty.sa
// program as a ProgramSummary. bbpOnly drops the programs with no bounty;
// scope is always included (see the package comment).
func fetchSAPrograms(bbpOnly bool) ([]ProgramSummary, error) {
	if !bbsa.Configured() {
		return nil, nil // not configured — not an error
	}
	ctx, cancel := context.WithTimeout(context.Background(), saFetchTimeout)
	defer cancel()
	progs, skipped, err := bbsa.FetchPrograms(ctx)
	if err != nil {
		return nil, err
	}
	if len(progs) == 0 {
		return nil, fmt.Errorf("the Notion database returned no %s programs (%d row(s) are on another platform or unnamed)", bbsa.PlatformName, skipped)
	}

	// Which of the operator's accounts can see these programs: all of them,
	// since one Notion database backs the whole platform. Recorded so the
	// Programs page shows the same accounts line it shows for every other source.
	var labels []string
	for _, a := range accounts.For(bbsa.Platform) {
		if l := strings.TrimSpace(a.Label); l != "" {
			labels = append(labels, l)
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	out := make([]ProgramSummary, 0, len(progs))
	for _, p := range progs {
		if bbpOnly && p.MaxBounty <= 0 {
			continue
		}
		state, submission := saProgramState(p.EndsAt)
		s := ProgramSummary{
			ID:              bbsa.Platform + ":" + p.Handle,
			Platform:        bbsa.Platform,
			Handle:          p.Handle,
			Name:            p.Name,
			URL:             p.URL,
			State:           state,
			SubmissionState: submission,
			OffersBounties:  p.MaxBounty > 0,
			Currency:        p.Currency,
			// Every program on the operator's list is one they were invited
			// to and accepted; the platform publishes no safe-harbour flag per
			// program, so this is left false rather than asserted.
			ScopeTargets: p.ScopeTotal(),
			// "Scope last changed" for this platform is when the operator last
			// edited the row — the only timestamp the source has.
			LatestTargetUpdatedAt: p.LastEditedAt,
			UpdatedAt:             now,
			Sources:               labels,
		}
		// The representative target: the first host, else the first mobile
		// app, else whatever the row listed.
		switch {
		case len(p.Hosts) > 0:
			s.LatestTarget = p.Hosts[0]
		case len(p.MobileAssets) > 0:
			s.LatestTarget = p.MobileAssets[0]
		case len(p.Unrepresentable) > 0:
			s.LatestTarget = p.Unrepresentable[0]
		}
		s.LatestTargetBrief = p.LabelFor(s.LatestTarget)

		// Assets drive scope-change monitoring and root extraction. Only the
		// host entries get a web asset type; a mobile app has no hostname and
		// must never be widened into an enumeration root.
		for _, h := range p.Hosts {
			s.Assets = append(s.Assets, h)
			s.AssetTypes = append(s.AssetTypes, "url")
		}
		for _, m := range p.MobileAssets {
			s.Assets = append(s.Assets, m)
			s.AssetTypes = append(s.AssetTypes, saMobileAssetType(m))
		}
		for _, u := range p.Unrepresentable {
			s.Assets = append(s.Assets, u)
			s.AssetTypes = append(s.AssetTypes, "other")
		}
		out = append(out, s)
	}
	return out, nil
}

// saProgramState derives the program's state from its end date, the only
// lifecycle signal the source carries. An unparseable or missing date means
// "no end recorded", which is reported as open rather than guessed closed.
func saProgramState(endsAt string) (state, submission string) {
	if endsAt == "" {
		return "open", "open"
	}
	// Notion dates are "2026-12-30" or a full RFC 3339 timestamp.
	var end time.Time
	var err error
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if end, err = time.Parse(layout, endsAt); err == nil {
			break
		}
	}
	if err != nil {
		return "open", "open"
	}
	// The end date is inclusive: a program ending today still takes reports.
	if time.Now().UTC().After(end.AddDate(0, 0, 1)) {
		return "closed", "closed"
	}
	return "open", "open"
}

// saMobileAssetType maps an "android:…"/"ios:…" asset to the platform asset
// type the scope layer understands.
func saMobileAssetType(asset string) string {
	switch {
	case strings.HasPrefix(asset, "android:"):
		return "android"
	case strings.HasPrefix(asset, "ios:"):
		return "ios"
	default:
		return "other"
	}
}
