package server

import (
	"encoding/json"
	"testing"
)

// Toggling traffic capture saves the flag even when the browser MCP row cannot
// take the change; PUT /api/settings reports that step as browser_sync, as the
// proxy pool does for a global proxy change.
func TestTrafficCaptureReportsBrowserSync(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	wasOn := s.m.TrafficEnabled()
	t.Cleanup(func() {
		if _, err := s.m.SetTrafficEnabled(wasOn); err != nil {
			t.Errorf("restore traffic capture: %v", err)
		}
	})
	put := func(body string) map[string]any {
		t.Helper()
		resp := request("PUT", "/api/settings", body)
		if resp.Code != 200 {
			t.Fatalf("PUT /api/settings %s: HTTP %d %s", body, resp.Code, resp.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// A store that refuses any update of the browser row.
	dropTrigger := func() {
		pg.Exec(`DROP TRIGGER IF EXISTS t_refuse_browser_mcp ON mcp_servers`)
		pg.Exec(`DROP FUNCTION IF EXISTS t_refuse_browser_mcp()`)
	}
	dropTrigger()
	t.Cleanup(dropTrigger)
	if _, err := pg.Exec(`CREATE FUNCTION t_refuse_browser_mcp() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	RAISE EXCEPTION 'browser MCP row is read-only';
END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`CREATE TRIGGER t_refuse_browser_mcp BEFORE UPDATE ON mcp_servers
FOR EACH ROW WHEN (OLD.name = 'browser') EXECUTE FUNCTION t_refuse_browser_mcp()`); err != nil {
		t.Fatal(err)
	}
	got := put(`{"traffic_capture":true}`)
	if got["traffic_capture"] != true || got["browser_sync"] != applyFailed {
		t.Fatalf("browser row update refused: traffic_capture=%v browser_sync=%v, want true and %q", got["traffic_capture"], got["browser_sync"], applyFailed)
	}
	if !s.m.TrafficEnabled() {
		t.Fatal("the capture flag was not applied after the browser row update failed")
	}
	dropTrigger()

	if got := put(`{"traffic_capture":false}`); got["traffic_capture"] != false || got["browser_sync"] != applyOK {
		t.Fatalf("capture off: traffic_capture=%v browser_sync=%v, want false and %q", got["traffic_capture"], got["browser_sync"], applyOK)
	}

	// No browser row to update.
	if _, err := pg.Exec(`UPDATE mcp_servers SET name='t-browser-renamed' WHERE name='browser'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Exec(`UPDATE mcp_servers SET name='browser' WHERE name='t-browser-renamed'`) })
	if got := put(`{"traffic_capture":true}`); got["browser_sync"] != applySkipped {
		t.Fatalf("no browser row: browser_sync=%v, want %q", got["browser_sync"], applySkipped)
	}

	if got, ok := put(`{}`)["browser_sync"]; ok {
		t.Fatalf("browser_sync=%v without a traffic_capture change, want it absent", got)
	}
}
