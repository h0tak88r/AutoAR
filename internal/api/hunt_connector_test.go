package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

func TestSaveHuntConnector(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := gin.New()
	r.POST("/api/hunt/connectors", apiHuntSaveConnector)
	const id = "mcp_server_save_test"
	post := func(endpoint, token string) *httptest.ResponseRecorder {
		t.Helper()
		return req(t, r, http.MethodPost, "/api/hunt/connectors", env.admin, map[string]any{
			"id": id, "kind": "mcp_server", "label": "x", "endpoint": endpoint, "auth_token": token, "enabled": true})
	}
	save := func(endpoint, token string) int { return post(endpoint, token).Code }
	stored := func() string {
		t.Helper()
		raw, err := db.GetSetting(connectorSettingPrefix + id)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	saved := func() ConnectorConfig {
		t.Helper()
		c, err := readConnector(connectorSettingPrefix+id, stored())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	listed := func() string {
		t.Helper()
		r := gin.New()
		r.GET("/api/hunt/connectors", apiHuntListConnectors)
		return req(t, r, http.MethodGet, "/api/hunt/connectors", env.admin, nil).Body.String()
	}
	for _, bad := range []string{"", "not a url", "stdio:", "ftp://a.example"} {
		if code := save(bad, ""); code != http.StatusBadRequest {
			t.Errorf("endpoint %q answered %d", bad, code)
		}
	}
	// Without a key nothing is stored, and the answer says what to do.
	t.Setenv(huntengine.SecretEnv, "")
	if w := post("https://a.example/mcp", "tok"); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Set AUTOAR_HUNT_SECRET") || stored() != "" {
		t.Fatalf("without a key: %d %s, stored %q", w.Code, w.Body.String(), stored())
	}
	t.Setenv(huntengine.SecretEnv, huntTestSecret)
	if code := save("https://a.example/mcp", "tok"); code != http.StatusOK || saved().AuthToken != "tok" {
		t.Fatalf("save %d %+v", code, saved())
	}
	if code := save("https://a.example/mcp", ""); code != http.StatusOK || saved().AuthToken != "tok" {
		t.Errorf("saving again lost the token: %d %+v", code, saved())
	}
	if code := save("https://b.example/mcp", ""); code != http.StatusOK || saved().AuthToken != "" {
		t.Errorf("the token went to another address: %d %+v", code, saved())
	}

	// One that was saved in plain text is read, and encrypted when it is saved again.
	plain, _ := json.Marshal(ConnectorConfig{ID: id, Kind: "mcp_server", Endpoint: "https://a.example/mcp", AuthToken: "old-tok"})
	if err := db.SetSetting(connectorSettingPrefix+id, string(plain)); err != nil {
		t.Fatal(err)
	}
	if code := save("https://a.example/mcp", ""); code != http.StatusOK || saved().AuthToken != "old-tok" || !huntengine.IsSealed(stored()) {
		t.Errorf("save %d %+v, stored as %.12s", code, saved(), stored())
	}
	if c, err := huntConnectors(); err != nil || !slices.ContainsFunc(c, func(c ConnectorConfig) bool { return c.ID == id && c.AuthToken == "old-tok" }) {
		t.Errorf("the engine does not get it: %v %+v", err, c)
	}
	t.Setenv(huntengine.SecretEnv, "another-secret-another-secret-another")
	if got := listed(); !strings.Contains(got, id) || !strings.Contains(got, "Edit it and enter its address and token again") {
		t.Errorf("a connector that does not open is not listed: %s", got)
	}
	if code := save("https://a.example/mcp", "new-tok"); code != http.StatusOK || saved().AuthToken != "new-tok" {
		t.Errorf("it cannot be saved again: %d", code)
	}
}

// Connectors from an older AutoAR are plain text, token and all. They are encrypted at the
// start, whether an engine runs or not, and after a set-up. None is lost on the way.
func TestPlainHuntConnectorsAreSealed(t *testing.T) {
	huntTestDB(t)
	t.Setenv(huntengine.URLEnv, "")
	t.Setenv(huntengine.SecretEnv, "")
	const name, plain = connectorSettingPrefix + "old", `{"id":"old","kind":"mcp_server","endpoint":"https://a.example/mcp","auth_token":"old-tok","enabled":true}`
	const deleted = connectorSettingPrefix + "deleted"
	for k, v := range map[string]string{name: plain, deleted: "", "hunt_other": plain} {
		if err := db.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(key string) string {
		t.Helper()
		v, err := db.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	isSealed := func(when string) {
		t.Helper()
		if c, err := readConnector(name, stored(name)); !huntengine.IsSealed(stored(name)) || err != nil || c.AuthToken != "old-tok" || !c.Enabled {
			t.Errorf("%s: stored as %.12s, read as %+v, %v", when, stored(name), c, err)
		}
	}
	// The MCP settings tool of the admin prints neither.
	if got := fmt.Sprint(mcpSettingTool("list_settings", "", "")); !strings.Contains(got, name) || strings.Contains(strings.ReplaceAll(got, "hunt_other = "+plain, ""), "old-tok") {
		t.Errorf("the settings tool prints a token: %s", got)
	}

	var b huntBridge
	b.round(time.Now()) // no key: they stay readable
	if stored(name) != plain {
		t.Fatalf("without a key: %s", stored(name))
	}
	t.Setenv(huntengine.SecretEnv, huntTestSecret)
	raw := dbtest.SQL(t)
	if _, err := raw.Exec(`CREATE FUNCTION disk_full() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'disk full'; END $$;
		CREATE TRIGGER disk_full BEFORE UPDATE ON settings FOR EACH ROW EXECUTE FUNCTION disk_full()`); err != nil {
		t.Fatal(err)
	}
	b = huntBridge{}
	b.round(time.Now())
	if stored(name) != plain {
		t.Fatalf("a write that failed changed it: %s", stored(name))
	}
	if _, err := raw.Exec(`DROP TRIGGER disk_full ON settings`); err != nil {
		t.Fatal(err)
	}
	b.round(time.Now())
	isSealed("the next round")
	if stored(deleted) != "" || stored("hunt_other") != plain {
		t.Errorf("other settings changed: %q, %q", stored(deleted), stored("hunt_other"))
	}
	// What was saved or deleted since it was read stays.
	if err := db.ReplaceSetting(name, plain, "x"); err != nil {
		t.Fatal(err)
	}
	isSealed("a late write")

	newFakeEngine(t)
	if err := db.SetSetting(name, plain); err != nil {
		t.Fatal(err)
	}
	huntProvision(t)
	isSealed("a set-up")
}

func TestTestHuntConnector(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := SetupAPI()
	const id = "mcp_server_test_test"
	raw, _ := json.Marshal(ConnectorConfig{ID: id, Kind: "mcp_server", Endpoint: "https://a.example/mcp", AuthToken: "saved-tok",
		Extra: map[string]string{"X-Key": "saved-extra"}, Enabled: true})
	if err := db.SetSetting(connectorSettingPrefix+id, string(raw)); err != nil {
		t.Fatal(err)
	}
	test := func(token string, body map[string]any) (int, string) {
		t.Helper()
		w := req(t, r, http.MethodPost, "/api/hunt/connectors/test", token, body)
		return w.Code, w.Body.String()
	}
	t.Setenv(huntengine.URLEnv, "")
	if code, got := test(env.admin, map[string]any{"id": id}); code != http.StatusConflict {
		t.Fatalf("without an engine: %d %s", code, got)
	}

	var asked struct {
		URL string            `json:"url"`
		Env map[string]string `json:"env"`
	}
	status, answer := 200, `{"ok":true,"tools":7}`
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/mcp/test" {
			http.NotFound(w, r)
			return
		}
		asked.Env = nil
		_ = json.NewDecoder(r.Body).Decode(&asked)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer engine.Close()
	t.Setenv(huntengine.URLEnv, engine.URL)
	t.Setenv(huntengine.SecretEnv, huntTestSecret)

	if code, _ := test(env.member, map[string]any{"id": id}); code != http.StatusForbidden || asked.URL != "" {
		t.Fatalf("a member's test: %d, the engine was asked for %q", code, asked.URL)
	}
	for name, c := range map[string]struct {
		body        map[string]any
		url, bearer string
	}{
		"saved":         {map[string]any{"id": id}, "https://a.example/mcp", "Bearer saved-tok"},
		"kept token":    {map[string]any{"id": id, "endpoint": "https://a.example/mcp"}, "https://a.example/mcp", "Bearer saved-tok"},
		"new token":     {map[string]any{"id": id, "endpoint": "https://a.example/mcp", "auth_token": "new-tok"}, "https://a.example/mcp", "Bearer new-tok"},
		"other address": {map[string]any{"id": id, "endpoint": "https://b.example/mcp"}, "https://b.example/mcp", ""},
		"not saved":     {map[string]any{"endpoint": "https://b.example/mcp", "auth_token": "new-tok"}, "https://b.example/mcp", "Bearer new-tok"},
	} {
		code, got := test(env.admin, c.body)
		if code != 200 || !strings.Contains(got, `"tools":7`) || asked.URL != c.url || asked.Env["Authorization"] != c.bearer {
			t.Errorf("%s: %d %s, the engine was asked for %+v", name, code, got, asked)
		}
		if name == "other address" && len(asked.Env) != 0 {
			t.Errorf("saved headers went to another address: %v", asked.Env)
		}
	}
	for _, body := range []map[string]any{{"id": "mcp_server_unknown"}, {"endpoint": "ftp://a.example"}, {}} {
		if code, got := test(env.admin, body); code != http.StatusBadRequest {
			t.Errorf("%v: %d %s", body, code, got)
		}
	}
	status, answer = 500, `{"error":"saved-tok"}`
	if code, got := test(env.admin, map[string]any{"id": id}); code != http.StatusBadGateway || strings.Contains(got, "saved-tok") {
		t.Errorf("a broken engine: %d %s", code, got)
	}
	if w := req(t, r, http.MethodGet, "/api/hunt/connectors", env.admin, nil); strings.Contains(w.Body.String(), "saved-") {
		t.Errorf("the list shows a secret: %s", w.Body)
	}
}

// Whoever has the address of a webhook can post there, so the tool shows its start only.
func TestSettingsToolHidesWebhookAddresses(t *testing.T) {
	for key, want := range map[string]string{
		"MONITOR_WEBHOOK_URL": "http…(32 chars)", "WEBHOOK_SCANS": "http…(32 chars)",
		"WEBHOOK_MUTE_ALL": "https://hooks.example.com/abcdef", "THEME": "https://hooks.example.com/abcdef",
	} {
		if got := mcpMask(key, "https://hooks.example.com/abcdef"); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if got := mcpMask("WEBHOOK_SCANS", ""); got != "" {
		t.Errorf("an empty setting reads %q", got)
	}
}
