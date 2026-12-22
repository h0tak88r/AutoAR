package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

func TestSaveHuntConnector(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := gin.New()
	r.POST("/api/hunt/connectors", apiHuntSaveConnector)
	const id = "mcp_server_save_test"
	t.Cleanup(func() { _ = db.SetSetting(connectorSettingPrefix+id, "") })
	save := func(endpoint, token string) int {
		t.Helper()
		return req(t, r, http.MethodPost, "/api/hunt/connectors", env.admin, map[string]any{
			"id": id, "kind": "mcp_server", "label": "x", "endpoint": endpoint, "auth_token": token, "enabled": true}).Code
	}
	saved := func() (c ConnectorConfig) {
		t.Helper()
		raw, err := db.GetSetting(connectorSettingPrefix + id)
		if err != nil {
			t.Fatal(err)
		}
		_ = json.Unmarshal([]byte(raw), &c)
		return c
	}
	for _, bad := range []string{"", "not a url", "stdio:", "ftp://a.example"} {
		if code := save(bad, ""); code != http.StatusBadRequest {
			t.Errorf("endpoint %q answered %d", bad, code)
		}
	}
	if code := save("https://a.example/mcp", "tok"); code != http.StatusOK || saved().AuthToken != "tok" {
		t.Fatalf("save %d %+v", code, saved())
	}
	if code := save("https://a.example/mcp", ""); code != http.StatusOK || saved().AuthToken != "tok" {
		t.Errorf("saving again lost the token: %d %+v", code, saved())
	}
	if code := save("https://b.example/mcp", ""); code != http.StatusOK || saved().AuthToken != "" {
		t.Errorf("the token went to another address: %d %+v", code, saved())
	}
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
	t.Cleanup(func() { _ = db.SetSetting(connectorSettingPrefix+id, "") })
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
