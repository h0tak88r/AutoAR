package api

import (
	"os"
	"testing"
)

// The MCP settings tool is reachable by any holder of the MCP token, so it must
// never be able to turn dashboard auth off or replace the credentials and
// signing keys that protect the dashboard and MCP itself.
func TestMCPSettingsCannotDisableOrReplaceAuth(t *testing.T) {
	setupUsersTestDB(t)
	for _, key := range []string{
		"AUTOAR_API_AUTH_DISABLED",
		"DASHBOARD_USER",
		"DASHBOARD_PASSWORD",
		"AUTOAR_JWT_SECRET",
		"LOCAL_AUTH_JWT_SECRET",
		"MCP_TOKEN",
	} {
		t.Setenv(key, "")
		result := mcpSettingTool("set_setting", key, "true")
		if result["isError"] != true {
			t.Errorf("%s was writable over MCP: %#v", key, result)
		}
		if got := os.Getenv(key); got != "" {
			t.Errorf("%s unexpectedly changed the live environment", key)
		}
	}
}
