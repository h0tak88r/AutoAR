package api

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Shapes taken from a live public TeamMetrics response (values trimmed).
const h1TeamFixture = `{"data":{"team":{"handle":"security","currency":"usd","offers_bounties":true,"resolved_report_count":1050,
"response_efficiency_percentage":99,"minimum_bounty_table_value":100,"maximum_bounty_table_value":15000,
"average_bounty_lower_amount":500,"average_bounty_upper_amount":574,"top_bounty_lower_amount":2500,"top_bounty_upper_amount":25000,
"bounty_table":{"bounty_table_rows":{"nodes":[{"low":200,"medium":1500,"high":7000,"critical":15000},{"low":100,"medium":null,"high":3000,"critical":5000}]}},
"most_recent_sla_snapshot":{"average_time_to_first_program_response":2.0,"average_time_to_report_triage":16.0,"average_time_to_bounty_awarded":1905.0,"average_time_to_report_resolved":334.0}}}}`

func TestParseH1TeamMetrics(t *testing.T) {
	m, ok := parseH1TeamMetrics("security", h1TeamFixture)
	if !ok {
		t.Fatal("team present but not parsed")
	}
	if m.Currency != "USD" || m.BountyMin != 100 || m.BountyMax != 15000 || m.TopBountyHigh != 25000 || m.AvgBountyLow != 500 {
		t.Fatalf("payout = %+v", m)
	}
	if m.BountyTable == nil || m.BountyTable.Critical != 15000 || m.BountyTable.High != 7000 || m.BountyTable.Low != 200 {
		t.Fatalf("table = %+v", m.BountyTable)
	}
	if *m.ResponseEfficiency != 99 || *m.FirstResponseHours != 2 || *m.TriageHours != 16 || *m.BountyHours != 1905 || *m.ResolutionHours != 334 || *m.ResolvedReports != 1050 {
		t.Fatalf("speed/volume = %+v", m)
	}
	if _, ok := parseH1TeamMetrics("x", `{"data":{"team":null}}`); ok {
		t.Fatal("null team must not parse")
	}
	m3, _ := parseH1TeamMetrics("x", `{"data":{"team":{"handle":"x","response_efficiency_percentage":39,"most_recent_sla_snapshot":{"average_time_to_first_program_response":0.0,"average_time_to_report_triage":5.0}}}}`)
	if m3.FirstResponseHours != nil || m3.TriageHours == nil || *m3.ResponseEfficiency != 39 {
		t.Fatalf("a 0 h average means no data: %+v", m3)
	}
	m2, _ := parseH1TeamMetrics("x", `{"data":{"team":{"handle":"x","currency":"usd"}}}`)
	if m2.ResponseEfficiency != nil || m2.FirstResponseHours != nil || m2.BountyTable != nil {
		t.Fatalf("unpublished fields must stay nil: %+v", m2)
	}
}

func TestParseYWHProgramMetrics(t *testing.T) {
	body := []byte(`{"bounty":true,"bounty_reward_min":100,"bounty_reward_max":7000,
"reward_grid_default":{"bounty_low":null,"bounty_medium":null,"bounty_high":null,"bounty_critical":null},
"reward_grid_critical":{"bounty_low":100,"bounty_medium":600,"bounty_high":2000,"bounty_critical":7000},
"reward_grid_medium":{"bounty_low":100,"bounty_medium":300,"bounty_high":600,"bounty_critical":1000},
"stats":{"max_reward":1500000,"average_first_time_response":1,"total_reports":5238,"total_reports_last24_hours":59,"total_reports_last7_days":174,"total_reports_current_month":254},
"user_agent":"Acme-YWH/<YWH-username>","vpn_active":false,"account_access":"Self-register.",
"qualifying_vulnerability":["SQL Injection (SQLi)","IDOR"],"non_qualifying_vulnerability":["Tabnabbing"]}`)
	m, grids, bounty := parseYWHProgramMetrics("acme", body)
	if !bounty || m.BountyMin != 100 || m.BountyMax != 7000 || m.Currency != "EUR" {
		t.Fatalf("payout = %+v", m)
	}
	if m.BountyTable == nil || m.BountyTable.Critical != 7000 || grids["medium"].Critical != 1000 {
		t.Fatalf("grids = %+v / %+v", m.BountyTable, grids)
	}
	if _, ok := grids["default"]; ok {
		t.Fatal("an all-null grid must be skipped")
	}
	if *m.Reports24h != 59 || *m.Reports7d != 174 || *m.TotalReports != 5238 || *m.ReportsMonth != 254 {
		t.Fatalf("volume = %+v", m)
	}
	if m.UserAgent != "Acme-YWH/<YWH-username>" || m.VPNRequired == nil || *m.VPNRequired || len(m.Qualifying) != 2 || len(m.NonQualifying) != 1 || m.AccountAccess == "" {
		t.Fatalf("rules = %+v", m)
	}
	if m.FirstResponseHours != nil {
		t.Fatal("YWH response time unit is unknown; it must not be stored as hours")
	}
}

func TestParseMoney(t *testing.T) {
	for in, want := range map[string]float64{"$150": 150, "$5,000": 5000, "€1,500.50": 1500.5, "$150 - $5,000": 150, "Points": 0, "": 0} {
		if got := parseMoney(in); got != want {
			t.Fatalf("parseMoney(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestH1HandlesDueForMetrics(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	programs := []ProgramSummary{
		{Platform: "h1", Handle: "Fresh"}, {Platform: "h1", Handle: "old"}, {Platform: "h1", Handle: "never"},
		{Platform: "ywh", Handle: "skip"}, {Platform: "h1", Handle: "older"}, {Platform: "h1", Handle: "old"},
	}
	ages := map[string]int64{
		"h1|fresh": now.Add(-time.Hour).Unix(),
		"h1|old":   now.Add(-30 * time.Hour).Unix(),
		"h1|older": now.Add(-90 * time.Hour).Unix(),
	}
	got := h1HandlesDueForMetrics(programs, ages, now)
	want := []string{"never", "older", "old"}
	if len(got) != len(want) {
		t.Fatalf("due = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("due = %v, want %v", got, want)
		}
	}
}

func TestFetchH1ProgramMetricsFallsBackToSession(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "m.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	t.Cleanup(func() { db.SetDB(nil) })
	prevAnon, prevSess := h1MetricsAnonPost, h1MetricsSessionPost
	t.Cleanup(func() { h1MetricsAnonPost, h1MetricsSessionPost = prevAnon, prevSess })
	sessionCalls := 0
	h1MetricsAnonPost = func(string) (string, int, error) { return `{"data":{"team":null}}`, http.StatusOK, nil }
	h1MetricsSessionPost = func(string) (string, int, error) {
		sessionCalls++
		return h1TeamFixture, http.StatusOK, nil
	}
	m, ok := fetchH1ProgramMetrics("private-prog")
	if !ok || sessionCalls != 1 || m.BountyMax != 15000 || m.Handle != "private-prog" {
		t.Fatalf("fallback: ok=%v calls=%d m=%+v", ok, sessionCalls, m)
	}
	stored, found, err := db.GetProgramMetrics("h1", "private-prog")
	if err != nil || !found || stored.BountyMax != 15000 {
		t.Fatalf("stored = %+v found=%v err=%v", stored, found, err)
	}
	// A public program never touches the session.
	sessionCalls = 0
	h1MetricsAnonPost = func(string) (string, int, error) { return h1TeamFixture, http.StatusOK, nil }
	if _, ok := fetchH1ProgramMetrics("public-prog"); !ok || sessionCalls != 0 {
		t.Fatalf("public: ok=%v sessionCalls=%d", ok, sessionCalls)
	}
	if _, ok := fetchH1ProgramMetrics("../me/reports"); ok {
		t.Fatal("invalid handle must be refused")
	}
}

func TestAttachProgramMetricsAndPaidCounts(t *testing.T) {
	withTypeIndex(t, []db.ProgramTypeCounts{
		{Platform: "h1", Handle: "acme", Counts: map[string]int{"web": 3, "ios": 2}, Paid: map[string]int{"web": 3, "ios": 1},
			MaxSeverity: map[string]string{"ios": "high"}, MaxBounty: map[string]float64{}, TermsKnown: true},
		{Platform: "bc", Handle: "nt", Counts: map[string]int{"web": 1}, Paid: map[string]int{}, TermsKnown: false},
	})
	prev := metricsIndexLoad
	metricsIndexLoad = func() (map[string]db.ProgramMetrics, error) {
		return map[string]db.ProgramMetrics{"h1|acme": {Platform: "h1", Handle: "acme", BountyMax: 15000, Qualifying: []string{"x"}, AccountAccess: "long text"}}, nil
	}
	t.Cleanup(func() { metricsIndexLoad = prev })
	programs := []ProgramSummary{{Platform: "h1", Handle: "Acme"}, {Platform: "bc", Handle: "nt"}}
	attachProgramTypeCounts(programs)
	if programs[0].PaidCounts["ios"] != 1 || programs[0].TypeMaxSeverity["ios"] != "high" || programs[0].TypeMaxBounty != nil {
		t.Fatalf("acme = %+v", programs[0])
	}
	if programs[0].Metrics == nil || programs[0].Metrics.BountyMax != 15000 || programs[0].Metrics.Qualifying != nil || programs[0].Metrics.AccountAccess != "" {
		t.Fatalf("list metrics must be trimmed: %+v", programs[0].Metrics)
	}
	if programs[1].PaidCounts != nil || programs[1].Metrics != nil || programs[1].TypeCounts["web"] != 1 {
		t.Fatalf("no-terms program = %+v", programs[1])
	}
}
