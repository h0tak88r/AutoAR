package api

// Retroactive PoC-author blocklist for CVE Radar.
//
// Blocking a PoC author or link is RETROACTIVE: a CVE the author already
// confirmed must stop showing as confirmed the moment the author is blocked,
// and show as confirmed again the moment the author is unblocked. Both are
// derived from the LIVE blocklist against the proofs stored on the CVE row, so
// nothing is ever destroyed:
//
//   - Read-time filter (cveRadarFilterProofs): wherever a CVE record is served
//     (the /api/cves list + detail and the MCP cves tools), proofs whose GitHub
//     owner / X handle or host is currently blocked (pocBlockedLink) are dropped
//     from the served copy. When a confirmed CVE's proofs were ALL blocked it is
//     served as no-longer-confirmed. The database row — every proof included —
//     is untouched, so a later read with the author unblocked shows the proofs
//     and the confirmed flag again.
//
//   - Recompute on blocklist change (cveRadarRecomputeConfirmed): the stored
//     poc_published flag is the cached confirmation the SQL filters (poc=1/0)
//     and the PoC-day worklists read, so it is re-derived from the live
//     blocklist whenever an entry is added OR removed. A CVE whose only proofs
//     are now blocked is marked not-confirmed; one whose author was just
//     unblocked is confirmed again. Stored proofs are never deleted, so every
//     change here reverses on unblock.

import (
	"encoding/json"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
)

// cveRadarFilterProofs applies the live PoC blocklist to one served CVE record:
// it drops every stored proof whose author/owner or host is currently blocked
// and, when a confirmed CVE's proofs were all blocked, presents it as
// no-longer-confirmed. It mutates the in-memory record about to be serialized —
// the database row and every proof in it are left intact, so unblocking the
// author restores the proofs and the confirmed flag on the next read. Returns
// true when it changed anything.
//
// A row with no stored proof link is left exactly as it is: its confirmed flag
// then came from a source with no traceable author (e.g. a feed proof with no
// URL), and the block only ever applies to proofs it can trace to an author.
func cveRadarFilterProofs(rec *db.CVERecord) bool {
	if rec == nil {
		return false
	}
	var links []db.CVEPoCLink
	if s := strings.TrimSpace(rec.PoCLinks); s != "" {
		_ = json.Unmarshal([]byte(s), &links)
	}
	if len(links) == 0 {
		return false
	}
	kept := make([]db.CVEPoCLink, 0, len(links))
	for _, l := range links {
		if _, blocked := pocBlockedLink(l.Link); blocked {
			continue
		}
		kept = append(kept, l)
	}
	if len(kept) == len(links) {
		return false // nothing on this row is blocked
	}
	b, _ := json.Marshal(kept)
	rec.PoCLinks = string(b)
	if len(kept) == 0 {
		// Every proof that confirmed this CVE is now blocked → not confirmed.
		rec.PoCPublished = false
		rec.FirstPoCAt = 0
	} else {
		rec.FirstPoCAt = cveRadarEarliestPoC(kept)
	}
	return true
}

// cveRadarEarliestPoC returns the earliest seen_at among proof links (0 when
// none carry a timestamp).
func cveRadarEarliestPoC(links []db.CVEPoCLink) int64 {
	var min int64
	for _, l := range links {
		if l.SeenAt > 0 && (min == 0 || l.SeenAt < min) {
			min = l.SeenAt
		}
	}
	return min
}

// cveRadarRecomputeConfirmed re-derives the stored confirmed flag
// (poc_published) of every tracked CVE that has proof links from the live
// blocklist, so the cached flag the SQL filters and PoC-day worklists read
// matches what the read-time proof filter shows. It is driven whenever the
// blocklist changes (add OR remove). Stored proofs are never deleted, so every
// change here is reversible. Best-effort: a failure is logged and never blocks
// the blocklist edit.
//
// Every row with real proof links was confirmed by MarkCVEPoC (the only writer
// of proof links, which always set poc_published), so "confirmed = at least one
// non-blocked proof remains" is correct in both directions — including
// re-confirming a CVE this recompute previously hid.
func cveRadarRecomputeConfirmed() {
	rows, err := db.ListCVEsWithPoCLinks()
	if err != nil {
		logger.GetLogger().Infof("[CVE-RADAR] blocklist recompute: list failed: %v", err)
		return
	}
	changed := 0
	for _, r := range rows {
		var links []db.CVEPoCLink
		if json.Unmarshal([]byte(r.PoCLinks), &links) != nil || len(links) == 0 {
			continue
		}
		kept := links[:0:0]
		for _, l := range links {
			if _, blocked := pocBlockedLink(l.Link); !blocked {
				kept = append(kept, l)
			}
		}
		confirmed := len(kept) > 0
		firstPoC := r.FirstPoCAt
		if confirmed {
			if e := cveRadarEarliestPoC(kept); e > 0 {
				firstPoC = e
			}
		} else {
			firstPoC = 0
		}
		if confirmed == r.PoCPublished && firstPoC == r.FirstPoCAt {
			continue
		}
		if err := db.SetCVEPoCConfirmed(r.CVEID, confirmed, firstPoC); err != nil {
			logger.GetLogger().Infof("[CVE-RADAR] blocklist recompute: %s update failed: %v", r.CVEID, err)
			continue
		}
		changed++
	}
	if changed > 0 {
		logger.GetLogger().Infof("[CVE-RADAR] blocklist recompute: %d CVE confirmed-flag(s) updated", changed)
	}
}
