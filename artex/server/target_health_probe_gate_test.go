package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestProbeTargetRuleBlockedChecksURLAndPinnedIP(t *testing.T) {
	t.Parallel()
	if probeTargetRuleBlocked(nil, "app.example.test", 443, "10.0.0.5", "https") {
		t.Fatal("nil rules blocked the probe")
	}
	urlRule := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_url", Pattern: "https://app.example.test:443/"}}
	if !probeTargetRuleBlocked(urlRule, "app.example.test", 443, "10.0.0.5", "https") {
		t.Fatal("exact_url block rule did not block the probe URL")
	}
	pathRule := []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_url", Pattern: "/admin"}}
	if probeTargetRuleBlocked(pathRule, "app.example.test", 443, "10.0.0.5", "https") {
		t.Fatal("unrelated fuzzy_url rule blocked the root probe")
	}
	ipRule := []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_ip", Pattern: "10.0.0.5"}}
	if !probeTargetRuleBlocked(ipRule, "app.example.test", 443, "10.0.0.5", "https") {
		t.Fatal("fuzzy_ip block rule did not block the pinned address")
	}
	domainRule := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "app.example.test"}}
	if !probeTargetRuleBlocked(domainRule, "app.example.test.", 443, "10.0.0.5", "https") {
		t.Fatal("exact_domain rule did not block a trailing-dot host")
	}
}
