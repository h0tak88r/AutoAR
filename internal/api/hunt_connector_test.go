package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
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
