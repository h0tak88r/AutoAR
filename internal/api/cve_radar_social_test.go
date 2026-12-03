package api

import (
	"testing"
	"time"
)

func TestParseRSSTime(t *testing.T) {
	cases := map[string]bool{
		"Tue, 06 Oct 2026 10:40:59 +0000": true,
		"Tue, 6 Oct 2026 10:40:59 +0000":  true,
		"2026-10-06T10:40:59Z":            true,
		"not a date":                      false,
	}
	for in, wantOK := range cases {
		ts, err := parseRSSTime(in)
		if wantOK && err != nil {
			t.Errorf("parseRSSTime(%q) failed: %v", in, err)
		}
		if !wantOK && err == nil {
			t.Errorf("parseRSSTime(%q) = %v, want error", in, ts)
		}
	}
}

func TestSocialPoCGate(t *testing.T) {
	yes := []string{
		"PoC released for CVE-2026-21589",
		"New exploit for Atlassian bugs",
		"watchTowr: you won't hear about these",
		"actively exploited in the wild",
		"Pre-auth RCE chain",
	}
	no := []string{
		"October Patch Tuesday CVE roundup",
		"Atlassian ships security updates",
		"how to harden your Jira",
	}
	for _, s := range yes {
		if !socialPoCGate(s) {
			t.Errorf("socialPoCGate(%q) = false, want true", s)
		}
	}
	for _, s := range no {
		if socialPoCGate(s) {
			t.Errorf("socialPoCGate(%q) = true, want false", s)
		}
	}
}

const wtRSSFixture = `<?xml version="1.0"?>
<rss version="2.0"><channel>
<item>
  <title>You Wont Hear About These, Even In Myths (CVE-2026-21589)</title>
  <link>https://labs.watchtowr.com/you-wont-hear-cve-2026-21589/</link>
  <pubDate>Tue, 06 Oct 2026 10:40:59 +0000</pubDate>
  <description>&lt;p&gt;full PoCs for &lt;b&gt;CVE-2026-21589&lt;/b&gt; below&lt;/p&gt;</description>
</item>
<item>
  <title>Old post (CVE-2026-99999)</title>
  <link>https://labs.watchtowr.com/old/</link>
  <pubDate>Mon, 05 Oct 2026 08:00:00 +0000</pubDate>
  <description>stale</description>
</item>
</channel></rss>`

func TestParseWatchTowrRSS(t *testing.T) {
	wm := time.Date(2026, 10, 6, 0, 0, 0, 0, time.UTC)
	out, maxTs := parseWatchTowrRSS([]byte(wtRSSFixture), wm)
	if len(out) != 1 {
		t.Fatalf("got %d CVEs, want 1 (only the item after watermark): %v", len(out), out)
	}
	link, ok := out["CVE-2026-21589"]
	if !ok || link != "https://labs.watchtowr.com/you-wont-hear-cve-2026-21589/" {
		t.Fatalf("CVE-2026-21589 -> %q, %v", link, ok)
	}
	if want := "06 Oct 2026 10:40:59 +0000"; maxTs.Format("02 Jan 2006 15:04:05 -0700") != want {
		t.Errorf("maxTs = %s, want %s", maxTs.Format("02 Jan 2006 15:04:05 -0700"), want)
	}
}

const hnFixture = `{"hits":[
  {"objectID":"41000001","title":"CVE-2026-21589 exploit released for Atlassian","url":"https://github.com/x/y","created_at_i":1791288000},
  {"objectID":"41000002","title":"October Patch Tuesday roundup","url":"https://msrc.example","created_at_i":1791288100}
]}`

func TestParseHNHits(t *testing.T) {
	wm := time.Unix(1791280000, 0).UTC()
	out, maxTs := parseHNHits([]byte(hnFixture), wm)
	if len(out) != 1 {
		t.Fatalf("got %d CVEs, want 1 (patch-tuesday hit must be gated out): %v", len(out), out)
	}
	if out["CVE-2026-21589"] != "https://news.ycombinator.com/item?id=41000001" {
		t.Fatalf("CVE-2026-21589 -> %q", out["CVE-2026-21589"])
	}
	// Watermark must advance past BOTH hits (both were processed/decided).
	if maxTs.Unix() != 1791288100 {
		t.Errorf("maxTs = %d, want 1791288100", maxTs.Unix())
	}
}

func TestMergeFeedHitsPersists(t *testing.T) {
	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	stored := map[string]cveRadarFeedHit{}
	merged, changed := mergeFeedHits(stored, map[string]string{"CVE-2026-1": "watchTowr blog: <https://a>"}, now)
	if !changed || merged["CVE-2026-1"] == "" {
		t.Fatalf("first hit not stored: %v", merged)
	}
	// Later cycle: the feed watermark moved on, nothing new — the hit is still there.
	merged, changed = mergeFeedHits(stored, map[string]string{"CVE-2026-1": "other: <https://b>"}, now.Add(24*time.Hour))
	if changed || merged["CVE-2026-1"] != "watchTowr blog: <https://a>" {
		t.Fatalf("persisted hit lost or overwritten: %v (changed=%v)", merged, changed)
	}
	merged, changed = mergeFeedHits(stored, nil, now.Add(cveRadarFeedHitsTTL+time.Hour))
	if !changed || len(merged) != 0 || len(stored) != 0 {
		t.Fatalf("expired hit not pruned: %v", merged)
	}
}
