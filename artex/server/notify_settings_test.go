package server

import (
	"database/sql"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "modernc.org/sqlite"
)

func TestNotifySettingsPatchValues(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body string
		want map[string]string
	}{
		{"omitted", `{}`, nil},
		{"null", `{"notify_enabled":null}`, nil},
		{"disabled", `{"notify_enabled":false}`, map[string]string{settingNotifyEnabled: "false"}},
		{"clear URL", `{"notify_public_base_url":" "}`, map[string]string{settingNotifyPublicBaseURL: ""}},
		{"normalize URL", `{"notify_public_base_url":" https://example.com/app/// "}`, map[string]string{settingNotifyPublicBaseURL: "https://example.com/app"}},
		{"min digest", `{"notify_digest_interval_min":1}`, map[string]string{settingNotifyDigestMinutes: "1"}},
		{"max digest", `{"notify_digest_interval_min":1440}`, map[string]string{settingNotifyDigestMinutes: "1440"}},
		{"zero limits", `{"notify_summary_max_runes":0,"notify_assets_max_shown":0}`, map[string]string{settingNotifySummaryMaxRunes: "0", settingNotifyAssetsMaxShown: "0"}},
		{"max limits", `{"notify_summary_max_runes":4000,"notify_assets_max_shown":50}`, map[string]string{settingNotifySummaryMaxRunes: "4000", settingNotifyAssetsMaxShown: "50"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var patch notifySettingsPatch
			if err := json.Unmarshal([]byte(tc.body), &patch); err != nil {
				t.Fatal(err)
			}
			got, err := patch.values()
			if err != nil || !maps.Equal(got, tc.want) {
				t.Fatalf("values() = %v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestNotifySettingsPatchRejectsBeforeWrite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body string
	}{
		{"wrong scheme", `{"notify_enabled":false,"notify_public_base_url":"ftp://example.com"}`},
		{"missing host", `{"notify_public_base_url":"https:///path"}`},
		{"zero digest", `{"notify_public_base_url":"https://example.com","notify_digest_interval_min":0}`},
		{"digest overflow", `{"notify_public_base_url":"https://example.com","notify_digest_interval_min":1441}`},
		{"negative summary", `{"notify_enabled":false,"notify_summary_max_runes":-1}`},
		{"summary overflow", `{"notify_digest_interval_min":15,"notify_summary_max_runes":4001}`},
		{"negative assets", `{"notify_summary_max_runes":0,"notify_assets_max_shown":-1}`},
		{"assets overflow", `{"notify_summary_max_runes":1,"notify_assets_max_shown":51}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var patch notifySettingsPatch
			if err := json.Unmarshal([]byte(tc.body), &patch); err != nil {
				t.Fatal(err)
			}
			if got, err := patch.values(); err == nil || got != nil {
				t.Fatalf("invalid patch produced %v, %v", got, err)
			}

			// A rejected patch must return before even accessing the manager.
			rec := httptest.NewRecorder()
			s := &Server{}
			s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(tc.body)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestNotifySettingsPutAtomic(t *testing.T) {
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`
CREATE TABLE settings (
    key TEXT PRIMARY KEY, value TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TRIGGER reject_summary BEFORE INSERT ON settings
WHEN NEW.key = 'notify_summary_max_runes' AND NEW.value = '42' BEGIN
    SELECT RAISE(ABORT, 'summary write failed');
END;`); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: &db.DB{DB: raw}}}
	put := func(body string, status int) string {
		t.Helper()
		rec := httptest.NewRecorder()
		s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
		if rec.Code != status {
			t.Fatalf("PUT %s returned %d, want %d: %s", body, rec.Code, status, rec.Body)
		}
		return rec.Body.String()
	}
	put(`{"notify_enabled":false,"notify_public_base_url":" https://example.com/// ",
		"notify_digest_interval_min":15,"notify_summary_max_runes":0,"notify_assets_max_shown":0}`, http.StatusOK)
	put(`{"notify_public_base_url":"https://other.example.com","notify_digest_interval_min":0}`, http.StatusBadRequest)
	body := put(`{"notify_enabled":true,"notify_summary_max_runes":42}`, http.StatusInternalServerError)
	if !strings.Contains(body, "summary write failed") {
		t.Fatalf("expected trigger error, got %s", body)
	}

	// Only the explicitly changed key should differ from the first request.
	body = put(`{"notify_assets_max_shown":50}`, http.StatusOK)
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{
		"notify_enabled":             false,
		"notify_public_base_url":     "https://example.com",
		"notify_digest_interval_min": float64(15),
		"notify_summary_max_runes":   float64(0),
		"notify_assets_max_shown":    float64(50),
	} {
		if got[key] != want {
			t.Errorf("%s = %v, want %v", key, got[key], want)
		}
	}
}
