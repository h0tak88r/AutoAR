package server

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestExtractDeclaredSignalTargetsExcludesAutoScopeAndWideCIDRs(t *testing.T) {
	t.Parallel()
	grants := []db.ScopeEgress{
		{Kind: "domain", Value: "Api.Example.Test."},
		{Kind: "cidr", Value: "203.0.113.7/32"},
		{Kind: "cidr", Value: "198.51.100.0/24"}, // wide CIDR: not a single host
	}
	scopeRows := []db.TaskScope{
		{Kind: "root_domain", Domain: "example.test", Source: "operator"},
		{Kind: "subdomain", Domain: "sub.example.test", Source: "operator"},
		{Kind: "subdomain", Domain: "cdn.thirdparty.invalid", Source: "auto"}, // target-derived: must be skipped
		{Kind: "ip", Net: "198.51.100.9/32", Source: "goal"},
		{Kind: "ip", Net: "198.51.100.10/32", Source: "auto"},                 // target-derived: must be skipped
		{Kind: "root_domain", Domain: "api.example.test", Source: "operator"}, // duplicate
	}
	got := extractDeclaredSignalTargets(grants, scopeRows)
	want := []declaredSignalTarget{
		{Host: "api.example.test", IncludeSubdomains: true},
		{Host: "203.0.113.7", IncludeSubdomains: false},
		{Host: "example.test", IncludeSubdomains: true},
		{Host: "sub.example.test", IncludeSubdomains: false},
		{Host: "198.51.100.9", IncludeSubdomains: false},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("extractDeclaredSignalTargets = %+v, want %+v", got, want)
	}
}

// The planner pages through new leads itself and remembers what it showed, so
// the server must hand it every lead, not the same top slice each round.
func TestTaskPassiveTrafficSignalsReturnsEveryLeadPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	task, err := s.m.CreateTask("passive signals", "probe goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })
	if _, err := s.m.assets.AddOperatorScope(tid, "root_domain", "example.test", "test"); err != nil {
		t.Fatal(err)
	}
	const leads = 14
	for i := 0; i < leads; i++ {
		if err := s.m.traffic.RecordExternal(traffic.ExternalExchange{
			Method: "GET", URL: fmt.Sprintf("https://app.example.test/export-%c/config.txt", 'a'+i), Status: 200,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "key=AKIAIOSFODNN7EXAMPLE",
		}); err != nil {
			t.Fatal(err)
		}
	}
	got := s.taskPassiveTrafficSignals(tid)
	if len(got) != leads {
		t.Fatalf("taskPassiveTrafficSignals returned %d leads, want all %d: %+v", len(got), leads, got)
	}
}

func TestTaskPassiveTrafficSignalsPlannerTextRedactsAllSourcesPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	task, err := s.m.CreateTask("passive redaction e2e", "probe goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })
	if _, err := s.m.assets.AddOperatorScope(tid, "root_domain", "redact-e2e.test", "test"); err != nil {
		t.Fatal(err)
	}

	errSecret := "AKIAIOSFODNN7E2EERR1"
	errRawSnippet := "E2E_RAW_PANIC_SECRET_42"
	mapQuerySecret := "E2E_MAP_QUERY_SECRET_77"
	pathSecret := "sk_live_e2e1234567890abcdef"
	pathKVSecret := "E2E_PATH_KV_SECRET_88"
	resetPathMarker := "reset-e2e-marker"
	recordPathMarker := "record-e2e-marker"

	fixtures := []traffic.ExternalExchange{
		{
			Method: "GET",
			URL:    "https://app.redact-e2e.test/api/" + pathSecret + "/token=" + pathKVSecret + "/boom",
			Status: 500,
			ResponseHeaders: map[string]string{
				"Content-Type": "text/plain",
			},
			ResponseBody: "panic: " + errSecret + " " + errRawSnippet + "\ngoroutine 1 [running]:\nmain.main()",
		},
		{
			Method: "GET",
			URL:    "https://app.redact-e2e.test/reset/" + resetPathMarker,
			Status: 500,
			ResponseHeaders: map[string]string{
				"Content-Type": "text/plain",
			},
			ResponseBody: "Traceback (most recent call last):\nValueError: boom",
		},
		{
			Method: "GET",
			URL:    "https://app.redact-e2e.test/record/" + recordPathMarker,
			Status: 500,
			ResponseHeaders: map[string]string{
				"Content-Type": "text/plain",
			},
			ResponseBody: "Traceback (most recent call last):\nValueError: boom",
		},
		{
			Method: "GET",
			URL:    "https://app.redact-e2e.test/static/app.js",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/javascript",
			},
			ResponseBody: "console.log(1);\n//# sourceMappingURL=app.js.map?token=" + mapQuerySecret + "\n",
		},
		{
			Method: "GET",
			URL:    "https://app.redact-e2e.test/static/app.js.map",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/json",
			},
			ResponseBody: `{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}`,
		},
	}
	for _, f := range fixtures {
		if err := s.m.traffic.RecordExternal(f); err != nil {
			t.Fatal(err)
		}
	}

	forbidden := []string{errSecret, errRawSnippet, mapQuerySecret, pathSecret, pathKVSecret, resetPathMarker, recordPathMarker}
	for _, phase := range []string{"cold", "warm"} {
		leads := s.taskPassiveTrafficSignals(tid)
		if len(leads) < 4 {
			t.Fatalf("%s: expected >=4 high/medium leads, got %+v", phase, leads)
		}
		var sawReset, sawRecord bool
		for _, lead := range leads {
			if lead.Template == "/reset/{token}" && strings.Contains(lead.Key, "|/reset/{token}|") {
				sawReset = true
			}
			if lead.Template == "/record/{token}" && strings.Contains(lead.Key, "|/record/{token}|") {
				sawRecord = true
			}
		}
		if !sawReset || !sawRecord {
			t.Fatalf("%s: missing masked reset/record leads (reset=%v record=%v): %+v", phase, sawReset, sawRecord, leads)
		}
		rendered := agent.RenderPassiveSignals(leads)
		if rendered == "" {
			t.Fatalf("%s: rendered planner passive signals block is empty", phase)
		}
		if !strings.Contains(rendered, "/reset/{token}") || !strings.Contains(rendered, "/record/{token}") {
			t.Fatalf("%s: rendered planner text missing masked /reset/{token} or /record/{token}:\n%s", phase, rendered)
		}
		for _, secret := range forbidden {
			if strings.Contains(rendered, secret) {
				t.Fatalf("%s: rendered planner text leaked %q:\n%s", phase, secret, rendered)
			}
		}
	}
}
