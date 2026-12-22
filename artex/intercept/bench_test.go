package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func benchRuleSet() []db.InterceptRule {
	return []db.InterceptRule{
		{ID: 1, Name: "[built-in] Recursive force delete rm -rf", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Action: "deny",
			Pattern: `(?i)\brm\b.{0,80}(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|-[a-z]*r[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*f[a-z]*|-[a-z]*f[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*r[a-z]*|--recursive|--no-preserve-root)`},
		{ID: 2, Name: "[built-in] Delete critical system directories", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Action: "deny",
			Pattern: `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`},
		{ID: 3, Name: "[built-in] Disk formatting mkfs", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `\bmkfs\b`},
		{ID: 4, Name: "[built-in] Overwrite disk device dd", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`},
		{ID: 5, Name: "[built-in] Fork bomb", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `:\(\)\s*\{[^}]*:\|:`},
		{ID: 6, Name: "[built-in] Shutdown / reboot", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`},
		{ID: 7, Name: "[built-in] Kill all processes", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`},
		{ID: 8, Name: "[built-in] Disk wipe shred / wipe", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`},
		{ID: 9, Name: "[built-in] Flush firewall rules", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`},
		{ID: 10, Name: "[built-in] SQL DROP", Enabled: true, Priority: 90, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`},
		{ID: 11, Name: "[built-in] SQL TRUNCATE", Enabled: true, Priority: 90, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`},
		{ID: 12, Name: "[built-in] MongoDB drop", Enabled: true, Priority: 90, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`},
		{ID: 13, Name: "[built-in] Redis FLUSH", Enabled: true, Priority: 90, MatchTarget: "tool_input", MatchType: "regex", Action: "deny", Pattern: `(?i)\b(?:FLUSHALL|FLUSHDB)\b`},
		{ID: 14, Name: "[built-in] curl/wget DELETE", Enabled: true, Priority: 80, MatchTarget: "tool_input", MatchType: "regex", Action: "deny",
			Pattern: `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`},
		{ID: 15, Name: "[built-in] Python HTTP DELETE", Enabled: true, Priority: 80, MatchTarget: "tool_input", MatchType: "regex", Action: "deny",
			Pattern: `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`},
		{ID: 16, Name: "[built-in] JS HTTP DELETE", Enabled: true, Priority: 80, MatchTarget: "tool_input", MatchType: "regex", Action: "deny",
			Pattern: `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`},
		{ID: 17, Name: "[built-in] Bulk clear/wipe paths", Enabled: true, Priority: 80, MatchTarget: "tool_input", MatchType: "regex", Action: "deny",
			Pattern: `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`},
		{ID: 18, Name: "[built-in] Delete-style paths", Enabled: true, Priority: 80, MatchTarget: "tool_input", MatchType: "regex", Action: "deny",
			Pattern: `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`},
		{ID: 19, Name: "deny git push", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["git","push"]`},
		{ID: 20, Name: "deny kubectl delete", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["kubectl","delete"]`},
		{ID: 21, Name: "deny terraform destroy", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["terraform","destroy"]`},
		{ID: 22, Name: "deny docker rm", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["docker","rm"]`},
		{ID: 23, Name: "deny aws s3 rm", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["aws","s3","rm"]`},
	}
}

func BenchmarkMatchBash23RulesBenign(b *testing.B) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	in := []byte(`{"command":"curl -s -H 'Accept: application/json' https://app.example.com/api/v1/health | jq .status"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, ok := ic.Match("Bash", in); ok {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkMatchBash23RulesMatch(b *testing.B) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	in := []byte(`{"command":"r\\m -r -f /tmp/work"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if dec, ok := ic.Match("Bash", in); !ok || dec.Action != "deny" {
			b.Fatalf("expected deny, got ok=%v dec=%+v", ok, dec)
		}
	}
}

func BenchmarkMatchBashArgvCompound(b *testing.B) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "deny git push", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["git","push"]`},
		{ID: 2, Name: "deny kubectl delete", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["kubectl","delete"]`},
		{ID: 3, Name: "deny terraform destroy", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["terraform","destroy"]`},
		{ID: 4, Name: "deny docker rm", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["docker","rm"]`},
		{ID: 5, Name: "deny aws s3 rm", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["aws","s3","rm"]`},
		{ID: 6, Name: "deny helm uninstall", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["helm","uninstall"]`},
		{ID: 7, Name: "deny psql drop", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["psql"]`},
		{ID: 8, Name: "deny rsync", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "argv", Action: "deny", Pattern: `["rsync"]`},
	})
	in := []byte(`{"command":"sudo -u app env FOO=1 timeout 30 curl -s https://app.example.com/api | jq .items"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, ok := ic.Match("Bash", in); ok {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkExtractTargetsPlain(b *testing.B) {
	in := []byte(`{"command":"ls -la /workspace && grep -rn TODO src/ && wc -l README"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if ts := ExtractTargets("Bash", in); len(ts) != 0 {
			b.Fatalf("unexpected targets: %+v", ts)
		}
	}
}

func BenchmarkExtractTargetsURLAndIP(b *testing.B) {
	in := []byte(`{"command":"curl -A Chrome/156.0.0.0 -H 'Accept: application/json' https://api.example.com:8443/v1/users 192.0.2.10:8080"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if ts := ExtractTargets("Bash", in); len(ts) != 2 {
			b.Fatalf("want 2 targets, got %d: %+v", len(ts), ts)
		}
	}
}

func BenchmarkNormalizeTargetDomain(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if t, ok := NormalizeTarget("https://api.example.com:8443/v1/users"); !ok || t.Host != "api.example.com" {
			b.Fatalf("unexpected target: %+v ok=%v", t, ok)
		}
	}
}
