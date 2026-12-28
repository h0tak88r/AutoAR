package api

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/chaos"
)

// The key test reports each key by its last four characters with a verdict;
// the key itself never appears in the response.
func TestAPITestPDKeys(t *testing.T) {
	withTestDB(t)
	t.Setenv("CHAOS_API_KEY", "good-aaaa1111,revoked-bbbb2222")
	t.Setenv("PDCP_API_KEY", "slow-cccc3333,down-dddd4444")
	orig := pdKeyCheck
	t.Cleanup(func() { pdKeyCheck = orig })
	pdKeyCheck = func(k string) (int, error) {
		switch {
		case strings.HasPrefix(k, "good"):
			return http.StatusOK, nil
		case strings.HasPrefix(k, "revoked"):
			return http.StatusUnauthorized, nil
		case strings.HasPrefix(k, "slow"):
			return http.StatusTooManyRequests, nil
		}
		return 0, errors.New("dial tcp: timeout")
	}
	if len(chaos.Keys()) != 4 {
		t.Fatalf("keys = %d, want 4 (CHAOS + PDCP)", len(chaos.Keys()))
	}
	r := findingsRouter()
	r.POST("/api/settings/pd-keys/test", apiTestPDKeys)
	w, out := doJSON(r, http.MethodPost, "/api/settings/pd-keys/test", "")
	if w.Code != http.StatusOK || out["valid"].(float64) != 1 || out["total"].(float64) != 4 {
		t.Fatalf("%d %v", w.Code, out)
	}
	body := w.Body.String()
	for _, want := range []string{`"key":"…1111","status":"valid"`, `"key":"…2222","status":"invalid"`, `"key":"…3333","status":"rate_limited"`, `"key":"…4444","status":"unreachable"`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in %s", want, body)
		}
	}
	if strings.Contains(body, "good-aaaa") || strings.Contains(body, "revoked-bbbb") {
		t.Fatalf("a key leaked into the response: %s", body)
	}
}

// Saving the ProjectDiscovery list stores every key in CHAOS_API_KEY and folds
// the legacy PDCP_API_KEY in, so one list is left to manage.
func TestSavePDKeysReplacesTheWholeList(t *testing.T) {
	withTestDB(t)
	t.Chdir(t.TempDir()) // saveEnvSetting also writes ./.env
	t.Setenv("CHAOS_API_KEY", "")
	t.Setenv("PDCP_API_KEY", "")
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", roleAdmin) })
	r.POST("/api/settings", apiUpdateSettingsHandler)
	post := func(body string) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s -> %d %s", body, w.Code, w.Body.String())
		}
	}
	_ = db.SetSetting("PDCP_API_KEY", "legacy-pdcp")
	post(`{"pd_keys":"key-one\nkey-two, key-one"}`)
	chaosV, _ := db.GetSetting("CHAOS_API_KEY")
	pdcpV, _ := db.GetSetting("PDCP_API_KEY")
	if chaosV != "key-one,key-two" || pdcpV != "" {
		t.Fatalf("CHAOS=%q PDCP=%q", chaosV, pdcpV)
	}
	if k := chaos.Keys(); len(k) != 2 {
		t.Fatalf("keys after save = %v", k)
	}
	post(`{"pd_keys":""}`)
	if k := chaos.Keys(); len(k) != 0 {
		t.Fatalf("keys after clear = %v", k)
	}
}
