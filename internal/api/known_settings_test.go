package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// settingsTest is AutoAR just started, with these variables from the server's file and
// nothing saved.
func settingsTest(t *testing.T, env map[string]string) *gin.Engine {
	t.Helper()
	withTestDB(t)
	for _, s := range knownSettings {
		if s.kind == settingOver || s.kind == settingServer {
			t.Setenv(s.name, env[s.name])
		}
	}
	HydrateEnvFromDB()
	t.Cleanup(func() { clear(serverEnv.was) })
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/settings", apiUpdateSettingsHandler)
	r.GET("/api/settings/values", apiSettingValues)
	r.POST("/api/rescan-digest/config", apiRescanDigestConfig)
	r.POST("/api/scope-autopilot/config", apiScopeAutopilotConfig)
	return r
}

// newContainer starts AutoAR again: the environment is the server's, the database is kept.
func newContainer(t *testing.T, env map[string]string) {
	t.Helper()
	for _, name := range persistedEnvKeys {
		if s, _ := settingNamed(name); s.kind == settingOver {
			_ = os.Setenv(name, env[name])
		}
	}
	SeedDBFromEnv()
	HydrateEnvFromDB()
}

func saveValues(t *testing.T, r *gin.Engine, values map[string]string) (int, string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"values": values})
	w, _ := doJSON(r, http.MethodPost, "/api/settings", string(b))
	return w.Code, w.Body.String()
}

func mcpSettings(action, key, value string) (text string, refused bool) {
	res := mcpCallTool("settings", map[string]any{"action": action, "key": key, "value": value})
	return res["content"].([]map[string]any)[0]["text"].(string), res["isError"] == true
}

func TestKnownSettings(t *testing.T) {
	withTestDB(t)
	seen := map[string]bool{}
	for _, s := range knownSettings {
		if seen[strings.ToLower(s.name)] {
			t.Errorf("%s is there twice", s.name)
		}
		seen[strings.ToLower(s.name)] = true
		if mcpDeniedSettings[strings.ToLower(s.name)] && s.noMCP == "" {
			t.Errorf("%s is denied over MCP, and the list does not say so", s.name)
		}
		if s.kind == settingOver && revealableEnvKey(s.name) {
			t.Errorf("%s is no secret to reveal", s.name)
		}
		if got, err := s.clean(s.def); err != nil || s.kind != settingTable && got != s.def && got != "" {
			t.Errorf("%s: its own default %q is saved as %q: %v", s.name, s.def, got, err)
		}
		if got, err := s.clean("a\nB=1"); err == nil && strings.Contains(got, "\n") {
			t.Errorf("%s takes a second line", s.name)
		}
	}
	for name := range huntHandedOver {
		if s, ok := settingNamed(name); !ok || s.kind != settingOver {
			t.Errorf("%s must be a setting that stands over the server's own", name)
		}
	}
}

// The value of the server's file counts until one is saved, and again when that is cleared.
func TestSettingOverTheServersOwn(t *testing.T) {
	server := map[string]string{"RACE_PASS": "off", "POCDAY_HOST_CAP": "700"}
	r := settingsTest(t, server)
	in := func(name, value, from, under string) {
		t.Helper()
		_, out := doJSON(r, http.MethodGet, "/api/settings/values", "")
		v, _ := out["values"].(map[string]any)[name].(map[string]any)
		if v["value"] != value || v["from"] != from || v["under"] != under {
			t.Errorf("%s: %v, want %q from %s over %q", name, v, value, from, under)
		}
	}
	in("RACE_PASS", "off", "server", "off")
	in("POCDAY_HOST_CAP", "700", "server", "700")
	in("POCDAY", "on", "default", "on")
	newContainer(t, server)
	if v, _ := db.GetSetting("RACE_PASS"); v != "" {
		t.Errorf("the server's value was copied: %q", v)
	}

	if code, body := saveValues(t, r, map[string]string{"RACE_PASS": "on", "POCDAY": "off"}); code != http.StatusOK {
		t.Fatal(code, body)
	}
	if text, refused := mcpSettings("set", "pocday_host_cap", " 900 "); refused || text != "set POCDAY_HOST_CAP: 900 (saved)" {
		t.Errorf("over MCP: %s", text)
	}
	for range 2 { // at once, and in a new container
		if !racePassEnabled() || pocdayEnabled() || pocdayHostCap() != 900 || os.Getenv("RACE_PASS") != "on" {
			t.Errorf("race pass %v, PoC-day %v on %d hosts", racePassEnabled(), pocdayEnabled(), pocdayHostCap())
		}
		in("RACE_PASS", "on", "saved", "off")
		in("POCDAY", "off", "saved", "on")
		in("POCDAY_HOST_CAP", "900", "saved", "700")
		newContainer(t, server)
	}
	if b, _ := os.ReadFile(".env"); strings.Contains(string(b), "RACE_PASS") {
		t.Errorf("a saved value became the server's: %s", b)
	}

	if code, body := saveValues(t, r, map[string]string{"RACE_PASS": "", "POCDAY": ""}); code != http.StatusOK {
		t.Fatal(code, body)
	}
	if text, refused := mcpSettings("set", "POCDAY_HOST_CAP", ""); refused || text != "set POCDAY_HOST_CAP: 700 (set on the server)" {
		t.Errorf("over MCP: %s", text)
	}
	for range 2 {
		if racePassEnabled() || !pocdayEnabled() || pocdayHostCap() != 700 {
			t.Errorf("race pass %v, PoC-day %v on %d hosts", racePassEnabled(), pocdayEnabled(), pocdayHostCap())
		}
		in("RACE_PASS", "off", "server", "off")
		newContainer(t, server)
	}
}

// A bad value is refused on the page and over MCP, and nothing of the request is saved.
func TestSettingsRefuseBadValues(t *testing.T) {
	r := settingsTest(t, nil)
	for name, bad := range map[string][]string{
		"CVE_RADAR":                            {"yes", "0"},
		"CVE_RADAR_INTERVAL_MINUTES":           {"4", "5m", "-1"},
		"CVE_RADAR_CRITICAL_MIN":               {"11", "high", "NaN"},
		"CVE_RADAR_EXTRA_KEYWORDS":             {"a"},
		"POCDAY_HOST_CAP":                      {"0", "20001"},
		"POCDAY_FETCH_HOSTS":                   {"https://example.com/x"},
		"NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY": {"none"},
		"PROGRAM_WATCH_INTERVAL":               {"5", "10s", "48h"},
		"PROGRAM_MONITOR_PLATFORMS":            {"h1,nowhere"},
		"DISCLOSURE_WATCH_PROGRAMS":            {"mine", "private,all"},
		"DISCLOSURE_WATCH_INTERVAL":            {"1", "10s", "48h"},
		"ARTEX_TASK_BUDGET_TOKENS":             {"-1", "1.5"},
		"ARTEX_INTENT_BUDGET_COST":             {"-1", "$5", "1e3"},
	} {
		for _, v := range bad {
			if code, body := saveValues(t, r, map[string]string{name: v, "RACE_PASS": "off"}); code != http.StatusBadRequest || !strings.Contains(body, name) {
				t.Errorf("%s=%s on the page: %d %s", name, v, code, body)
			}
			if text, refused := mcpSettings("set", name, v); !refused || !strings.Contains(text, name) {
				t.Errorf("%s=%s over MCP: %s", name, v, text)
			}
		}
		if v, _ := db.GetSetting(name); v != "" {
			t.Errorf("%s is saved: %q", name, v)
		}
	}
	if !racePassEnabled() {
		t.Error("a request with a bad value was saved in part")
	}
	// What the page has no field for, and what only a person or the server changes.
	for _, name := range []string{"NO_SUCH_SETTING", "H1_TOKEN", "H1_SCOPE_WATCH", "REVIEW_QUEUE", "CVE_SCAN_APPROVAL", "DASHBOARD_PASSWORD"} {
		if code, _ := saveValues(t, r, map[string]string{name: "off"}); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
}

func TestHuntHostList(t *testing.T) {
	r := settingsTest(t, nil)
	for _, bad := range []string{"*", "*.example.com", "10.0.0.5", "203.0.113.9", "[::1]", "2130706433", "localhost", "db.internal", "com", "co.uk", "github.io",
		"https://example.com", "example.com:8443", "example.com/x", "-a.example.com", "user@example.com", "=example.com", "crt.sh,*"} {
		if code, body := saveValues(t, r, map[string]string{huntAllowHostsEnv: bad}); code != http.StatusBadRequest {
			t.Errorf("%q: %d %s", bad, code, body)
		}
	}
	if code, body := saveValues(t, r, map[string]string{huntAllowHostsEnv: " Crt.sh, registry.npmjs.org.\ncrt.sh"}); code != http.StatusOK {
		t.Fatal(code, body)
	}
	if got := settingValue(huntAllowHostsEnv); got != "crt.sh,registry.npmjs.org" {
		t.Errorf("saved as %q", got)
	}
	// AutoAR itself stays closed, also when its address is the later one of the two.
	for _, values := range []map[string]string{
		{huntAllowHostsEnv: "crt.sh,example.org", publicURLEnv: "https://autoar.example.org"},
		{strings.ToLower(huntAllowHostsEnv): "autoar.example.org", publicURLEnv: "https://Autoar.example.org:8443"},
		{publicURLEnv: "https://tools.crt.sh"},
		{huntAllowHostsEnv: "example.com"}, // where the admin has the page open
	} {
		if code, body := saveValues(t, r, values); code != http.StatusBadRequest || !strings.Contains(body, "AutoAR itself") {
			t.Errorf("%v: %d %s", values, code, body)
		}
	}
	if code, body := saveValues(t, r, map[string]string{publicURLEnv: "https://autoar.example.org"}); code != http.StatusOK {
		t.Error(code, body)
	}
	if code, body := saveValues(t, r, map[string]string{huntAllowHostsEnv: "example.org"}); code != http.StatusBadRequest || !strings.Contains(body, "AutoAR itself") {
		t.Error(code, body)
	}
	// An agent reads the hosts and AutoAR's address, and changes neither.
	for name, v := range map[string]string{huntAllowHostsEnv: "example.com", publicURLEnv: "https://autoar.example.com"} {
		if text, refused := mcpSettings("set", name, v); !refused || !strings.Contains(text, "only a person changes") {
			t.Errorf("%s over MCP: %s", name, text)
		}
	}
	if text, refused := mcpSettings("get", huntAllowHostsEnv, ""); refused || text != "crt.sh,registry.npmjs.org" {
		t.Errorf("read over MCP: %s", text)
	}
}

func TestPublicURLOnThePage(t *testing.T) {
	r := settingsTest(t, nil)
	for _, bad := range []string{"autoar.example.com", "ftp://autoar.example.com", "https://autoar.example.com/x", "https://u:p@autoar.example.com", "https://autoar.example.com?x=1"} {
		if code, _ := saveValues(t, r, map[string]string{publicURLEnv: bad}); code != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, code)
		}
	}
	_, out := doJSON(r, http.MethodGet, "/api/settings/values", "")
	if p, _ := out["public"].(map[string]any); p["address"] != "" || !strings.Contains(fmt.Sprint(p["why_not"]), "does not know its public address") {
		t.Errorf("without one: %v", p)
	}
	if code, body := saveValues(t, r, map[string]string{publicURLEnv: "https://203.0.113.68/"}); code != http.StatusOK || publicOrigin() != "https://203.0.113.68" {
		t.Errorf("%d %s, AutoAR is at %q", code, body, publicOrigin())
	}
	newContainer(t, nil)
	if publicOrigin() != "https://203.0.113.68" {
		t.Errorf("in a new container: %q", publicOrigin())
	}
}

// The re-scan and the digest take the fields that change, from the page and over MCP.
func TestRescanDigestChange(t *testing.T) {
	r := settingsTest(t, nil)
	if w, _ := doJSON(r, http.MethodPost, "/api/rescan-digest/config", `{"rescan_enabled":true,"rescan_interval_hours":24}`); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	if text, refused := mcpSettings("set", rescanDigestConfigKey, `{"digest_enabled":true,"digest_interval_hours":48}`); refused {
		t.Fatal(text)
	}
	if text, refused := mcpSettings("set", autopilotConfigKey, `{"enabled":true}`); refused || !loadAutopilotConfig().Enabled {
		t.Fatal(text)
	}
	want := rescanDigestConfig{RescanEnabled: true, RescanIntervalHours: 24, RescanOnNewAssets: defaultRescanDigestConfig().RescanOnNewAssets,
		RescanMaxConcurrent: 2, RescanScanType: "domain_run", DigestEnabled: true, DigestIntervalHours: 48}
	if got := loadRescanDigestConfig(); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	for _, bad := range []string{`{"rescan_interval_hours":-1}`, `{"rescan_max_concurrent":11}`, `{"rescan_scan_type":"nuclei"}`, `{"digest_interval_hours":0}`, `{"digest":true}`, `on`, `{"rescan_enabled":"yes"}`} {
		if w, _ := doJSON(r, http.MethodPost, "/api/rescan-digest/config", bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s on the page: %d %s", bad, w.Code, w.Body)
		}
		if text, refused := mcpSettings("set", rescanDigestConfigKey, bad); !refused {
			t.Errorf("%s over MCP: %s", bad, text)
		}
	}
	// The server's file holds both off. What is saved stays, and switching on says that it does nothing.
	t.Setenv("RESCAN_DIGEST", "off")
	if w, _ := doJSON(r, http.MethodPost, "/api/rescan-digest/config", `{"rescan_max_concurrent":3}`); w.Code != http.StatusOK || loadRescanDigestConfig().RescanEnabled {
		t.Errorf("held off: %d %+v", w.Code, loadRescanDigestConfig())
	}
	if text, refused := mcpSettings("set", rescanDigestConfigKey, `{"rescan_enabled":true}`); !refused || !strings.Contains(text, "RESCAN_DIGEST=off") {
		t.Errorf("held off, over MCP: %s", text)
	}
	t.Setenv("RESCAN_DIGEST", "")
	want.RescanMaxConcurrent = 3
	if got := loadRescanDigestConfig(); got != want {
		t.Errorf("after the switch on the server: %+v, want %+v", got, want)
	}
	if _, refused := mcpSettings("set", rescanDigestConfigKey, ""); refused || loadRescanDigestConfig() != defaultRescanDigestConfig() {
		t.Errorf("cleared: %+v", loadRescanDigestConfig())
	}
}

// list names what nobody saved too, each with where its value comes from, and no secret.
func TestMCPListsEverySetting(t *testing.T) {
	settingsTest(t, map[string]string{"RACE_PASS": "off", "H1_SCOPE_WATCH": "off"})
	for name, v := range map[string]string{"CVE_RADAR": "off", "VIRUSTOTAL_API_KEY": "vt-hidden-value", "MONITOR_WEBHOOK_URL": "https://hooks.example.com/hidden-value",
		mcpTokenKey: "hidden-value", "some_state": "7"} {
		if err := db.SetSetting(name, v); err != nil {
			t.Fatal(err)
		}
	}
	list, refused := mcpSettings("list", "", "")
	if refused {
		t.Fatal(list)
	}
	lines := strings.Split(list, "\n")
	for _, want := range []string{
		"CVE_RADAR = off (saved)", "RACE_PASS = off (set on the server)", "POCDAY = on (default)",
		"H1_SCOPE_WATCH = off (set on the server, which alone changes it)", "NUCLEI_TEMPLATE_WATCH = on (default, and only the server changes it)",
		"REVIEW_QUEUE = on (default), read-only here", "AUTOAR_HUNT_ALLOW_HOSTS is not set", "ARTEX_TASK_BUDGET_TOKENS = 0 (default)",
		"timeout_nuclei = 1200 (default)", "VIRUSTOTAL_API_KEY = •••• (saved)", "some_state = 7", mcpTokenKey + " = ••••",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("the list lacks %q", want)
		}
	}
	if strings.Contains(list, "hidden") {
		t.Errorf("a secret is shown:\n%s", list)
	}
	for _, s := range knownSettings {
		if !strings.Contains("\n"+list, "\n"+s.name+" ") {
			t.Errorf("%s is not listed", s.name)
		}
	}
	for _, c := range [][3]string{
		{"set", "NO_SUCH_SETTING", "there is no setting"}, {"get", "NO_SUCH_SETTING", "there is no setting"}, {"set", "some_state", "there is no setting"},
		{"set", "H1_SCOPE_WATCH", "server's file"}, {"set", "REVIEW_QUEUE", "approval"}, {"set", "CVE_SCAN_APPROVAL", "never be written"},
		{"set", "DISCORD_BOT_TOKEN", "Notifications"},
	} {
		if text, refused := mcpSettings(c[0], c[1], "off"); !refused || !strings.Contains(text, c[2]) {
			t.Errorf("%s %s: %s", c[0], c[1], text)
		}
	}
	if v, _ := db.GetSetting("NO_SUCH_SETTING"); v != "" || os.Getenv("NO_SUCH_SETTING") != "" {
		t.Error("a name that no setting has was saved")
	}
}

// The other settings have the checks of the page too.
func TestMCPSettingsAreChecked(t *testing.T) {
	settingsTest(t, nil)
	glued := "ghp_" + strings.Repeat("a", 36) + "ghp_" + strings.Repeat("b", 36)
	for _, c := range []struct{ key, value, saved string }{ // saved "" is refused
		{"AI_PROVIDER", "nobody", ""}, {"AI_PROVIDER", "claudecode", ""}, {"AI_FALLBACK", "openrouter,claudecode", ""},
		{"HUNT_WORKER_MODEL", "bad id", ""}, {"HUNT_WORKER_MODEL", "claude-sonnet-5", "claude-sonnet-5"},
		{"HUNT_PLANNER_MAX_CALLS", "many", ""}, {"HUNT_PLANNER_MAX_CALLS", "30", "30"},
		{"GITHUB_TOKEN", glued, ""}, {"H1_TOKEN", glued, ""},
		{"DISCORD_CHANNEL_DEFAULT", "general", ""}, {"MONITOR_WEBHOOK_URL", "not an address", ""},
		{"USE_R2_STORAGE", "maybe", ""}, {"USE_R2_STORAGE", "on", "true"},
		{"CAPTCHA_SOLVER_BACKEND", "2captcha", "2captcha"}, {"CAPTCHA_SOLVER_BACKEND", "nobody", ""},
		{"H1_CRED_RATE_MAX", "0", "0"}, {"H1_CRED_RATE_MAX", "-1", ""}, // 0 is no limit
		{"AUTOAR_BACKUP_KEEP", "0", ""}, {"AUTOAR_SCAN_TIMEOUT", "72", "72h"}, {"AUTOAR_SCAN_TIMEOUT", "soon", ""},
	} {
		s, ok := settingNamed(c.key)
		if !ok {
			t.Errorf("%s is no setting", c.key)
			continue
		}
		t.Setenv(s.name, "")
		before, _ := db.GetSetting(s.name)
		text, refused := mcpSettings("set", c.key, c.value)
		got, _ := db.GetSetting(s.name)
		if refused != (c.saved == "") || got != firstNonEmptyStr(c.saved, before) || strings.Contains(text, glued) {
			t.Errorf("%s=%s: saved %q, answered %s", c.key, c.value, got, text)
		}
	}
}

// What is saved on the page goes to the hunt engine, and nothing else.
func TestHuntLimitsReachTheEngine(t *testing.T) {
	r := settingsTest(t, map[string]string{huntAllowHostsEnv: "tools.example.com", "ARTEX_TASK_BUDGET_TURNS": "50"})
	e := newFakeEngine(t)
	const route = "PUT /api/autoar/limits"
	// The engine has hosts that this database knows nothing of: one of the two databases is
	// from a backup. That can happen at any time, not only before AutoAR starts.
	for range 2 {
		e.limits = map[string]any{"ARTEX_SCOPE_ALLOW_HOSTS": "crt.sh"}
		huntProvision(t)
		if len(e.limits) != 0 {
			t.Fatalf("the engine keeps %v, and nothing is saved", e.limits)
		}
	}
	cl, err := huntengine.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	gets := func(want map[string]any) {
		t.Helper()
		if huntReady.Load() {
			t.Error("the next hunt does not wait for them")
		}
		if err := huntMakeReady(context.Background(), cl); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(e.limits, want) {
			t.Errorf("the engine has %v, want %v", e.limits, want)
		}
	}
	print := huntSetupFingerprint(cl.Config())
	if code, body := saveValues(t, r, map[string]string{huntAllowHostsEnv: "crt.sh", "ARTEX_TASK_BUDGET_COST": "2.50"}); code != http.StatusOK {
		t.Fatal(code, body)
	}
	if huntSetupFingerprint(cl.Config()) == print {
		t.Error("the bridge does not see the change")
	}
	gets(map[string]any{"ARTEX_SCOPE_ALLOW_HOSTS": "crt.sh", "ARTEX_TASK_BUDGET_COST": "2.50"})
	if text, refused := mcpSettings("set", "ARTEX_INTENT_BUDGET_TURNS", "40"); refused {
		t.Fatal(text)
	}
	// No hunt starts without the limits that are saved: it would keep that to its end.
	for code, why := range map[int]string{http.StatusInternalServerError: "HTTP 500", http.StatusNotFound: "older than AutoAR"} {
		e.fail[route] = code
		if err := huntMakeReady(context.Background(), cl); err == nil || !strings.Contains(err.Error(), why) || huntReady.Load() {
			t.Errorf("an engine that answers %d: %v", code, err)
		}
	}
	delete(e.fail, route)
	gets(map[string]any{"ARTEX_SCOPE_ALLOW_HOSTS": "crt.sh", "ARTEX_TASK_BUDGET_COST": "2.50", "ARTEX_INTENT_BUDGET_TURNS": "40"})
	if code, body := saveValues(t, r, map[string]string{huntAllowHostsEnv: "", "ARTEX_TASK_BUDGET_COST": "", "ARTEX_INTENT_BUDGET_TURNS": ""}); code != http.StatusOK {
		t.Fatal(code, body)
	}
	gets(map[string]any{})
	// One that is saved while the setup runs is sent too, before a hunt starts.
	e.onLimits = func() {
		e.onLimits = nil
		if err := db.SetSetting("ARTEX_TASK_BUDGET_COST", "7"); err != nil {
			t.Error(err)
		}
		settingsChanged([]string{"ARTEX_TASK_BUDGET_COST"}, false)
	}
	huntProvision(t)
	if !huntReady.Load() || e.limits["ARTEX_TASK_BUDGET_COST"] != "7" {
		t.Errorf("ready: %v, the engine has %v", huntReady.Load(), e.limits)
	}
	if err := db.SetSetting("ARTEX_TASK_BUDGET_COST", ""); err != nil {
		t.Fatal(err)
	}
	e.onLimits = func() { settingsChanged([]string{"ARTEX_TASK_BUDGET_COST"}, false) }
	huntProvision(t)
	if huntReady.Load() {
		t.Error("a limit saved after they were sent is forgotten")
	}
	e.onLimits = nil
	// An engine before this has no such route. Without anything saved it works as before.
	e.fail[route] = http.StatusNotFound
	huntProvision(t)
	if !huntReady.Load() {
		t.Error("an engine before this gets no hunts")
	}
}

// An interval that is made shorter counts at once, not after the old one is over.
func TestSleepIntervalSeesTheChange(t *testing.T) {
	old := settingLook
	settingLook = time.Millisecond
	t.Cleanup(func() { settingLook = old })
	asked, start := 0, time.Now()
	sleepInterval(func() time.Duration {
		if asked++; asked > 3 {
			return 2 * time.Millisecond
		}
		return time.Hour
	})
	if asked < 4 || time.Since(start) > time.Minute {
		t.Errorf("asked %d times in %s", asked, time.Since(start))
	}
}

// The page says what a switch that is on still needs to do anything.
func TestSettingsSayWhatIsLacking(t *testing.T) {
	r := settingsTest(t, nil)
	t.Setenv("PDCP_API_KEY", "test")
	lacks := func() map[string]any {
		_, out := doJSON(r, http.MethodGet, "/api/settings/values", "")
		return out["lacks"].(map[string]any)
	}
	if l := lacks(); l["RACE_PASS"] != nil || l["NUCLEI_TEMPLATE_AUTORUN"] != nil || l["NUCLEI_TEMPLATE_WATCH"] != nil {
		t.Errorf("all is on: %v", l)
	}
	if code, body := saveValues(t, r, map[string]string{"NUCLEI_TEMPLATE_AUTORUN": "off"}); code != http.StatusOK {
		t.Fatal(code, body)
	}
	if l := lacks(); l["RACE_PASS"] == nil {
		t.Errorf("the race pass takes from the templates that run: %v", l)
	}
	t.Setenv("NUCLEI_TEMPLATE_WATCH", "off")
	if l := lacks(); l["RACE_PASS"] == nil || l["NUCLEI_TEMPLATE_AUTORUN"] == nil {
		t.Errorf("nothing brings new templates: %v", l)
	}
}

// Caches stand in the same table as the settings. The list shows how they begin.
func TestSettingsListIsShort(t *testing.T) {
	withTestDB(t)
	if err := db.SetSetting("some_cache_v1", strings.Repeat("é", 300)); err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprint(mcpListSettings(mcpRoleAdmin))
	if want := "some_cache_v1 = " + strings.Repeat("é", 200) + "… (300 characters)"; !strings.Contains(text, want) || strings.Contains(text, strings.Repeat("é", 201)) {
		t.Errorf("list: %s", text)
	}
}
