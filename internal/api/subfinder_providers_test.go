package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// TestSettingsSubfinderProviderKeyLifecycle pins the three Settings ▸ Subfinder
// actions apart, because confusing them silently keeps a rotated-out key in
// service: "+" appends, "Replace" swaps the whole list, "clear" unsets it. The
// append-vs-replace distinction is the one that matters — a rotation done with
// "+" leaves the burned key stored alongside the new one and subfinder keeps
// using both.
func TestSettingsSubfinderProviderKeyLifecycle(t *testing.T) {
	setupUsersTestDB(t)  // no users → auth not enforced
	t.Chdir(t.TempDir()) // saveEnvSetting also writes ./.env
	t.Setenv("VIRUSTOTAL_API_KEY", "")
	t.Setenv("AUTOAR_SCAN_TIMEOUT", "")

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", roleAdmin) })
	r.POST("/api/settings", apiUpdateSettingsHandler)
	post := func(body string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w.Code
	}
	stored := func() string { v, _ := db.GetSetting("VIRUSTOTAL_API_KEY"); return v }

	post(`{"subfinder_keys_append":{"VIRUSTOTAL_API_KEY":"aaa1"}}`)
	if got := stored(); got != "aaa1" {
		t.Fatalf("after first append: %q, want %q", got, "aaa1")
	}

	// "+" keeps what is already there. This is the rotation trap.
	post(`{"subfinder_keys_append":{"VIRUSTOTAL_API_KEY":"bbb2"}}`)
	if got := stored(); got != "aaa1,bbb2" {
		t.Fatalf("after second append: %q, want %q", got, "aaa1,bbb2")
	}

	// "Replace" must drop every previous key, or a rotation does not rotate.
	post(`{"subfinder_keys":{"VIRUSTOTAL_API_KEY":"ccc3"}}`)
	if got := stored(); got != "ccc3" {
		t.Fatalf("after replace: %q, want %q — old keys survived a rotation", got, "ccc3")
	}

	// A blank replace means "keep", which is why clearing needs its own field.
	post(`{"subfinder_keys":{"VIRUSTOTAL_API_KEY":""}}`)
	if got := stored(); got != "ccc3" {
		t.Fatalf("blank replace should keep the current value, got %q", got)
	}

	// Clear runs before replace, so both in one request ends on the new value.
	post(`{"subfinder_keys_clear":["VIRUSTOTAL_API_KEY"],"subfinder_keys":{"VIRUSTOTAL_API_KEY":"ddd4"}}`)
	if got := stored(); got != "ddd4" {
		t.Fatalf("clear+replace: %q, want %q", got, "ddd4")
	}

	post(`{"subfinder_keys_clear":["VIRUSTOTAL_API_KEY"]}`)
	if got := stored(); got != "" {
		t.Fatalf("after clear: %q, want empty", got)
	}

	// Clear is allowlisted: it must not be usable to wipe arbitrary settings.
	if err := db.SetSetting("AUTOAR_SCAN_TIMEOUT", "72h"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if code := post(`{"subfinder_keys_clear":["AUTOAR_SCAN_TIMEOUT","local_auth_jwt_secret"]}`); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if v, _ := db.GetSetting("AUTOAR_SCAN_TIMEOUT"); v != "72h" {
		t.Fatalf("non-provider setting was cleared: %q", v)
	}
}
