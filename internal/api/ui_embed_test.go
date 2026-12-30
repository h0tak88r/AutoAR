package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func getDashboardUI(t *testing.T, target string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/ui", serveDashboardUI)
	r.GET("/ui/*filepath", serveDashboardUI)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s: status = %d, want 200", target, w.Code)
	}
	return w
}

// A link to a page that is gone serves the dashboard, whose router
// (viewForPath in ui/pages/router-core.js) opens what replaced it; so do the
// addresses of the tools of Security Lab and Mobile.
func TestOldPageLinksServeTheDashboard(t *testing.T) {
	newMemberPagesEnv(t)
	r := SetupAPI()
	for _, p := range []string{"/hunt-runs", "/ui/hunt", "/ui/hunt/?run=run_1", "/ui/graph/", "/leaked-keys", "/leaked-keys?id=2",
		"/assets?tab=services", "/domains", "/ui/domains?domain=example.com", "/subdomains", "/ports", "/programs?program=acme",
		"/targets", "/announcements", "/credentials", "/program-lookup", "/keyhacks", "/report-templates", "/r2", "/securitylab", "/securitylab/jwt", "/mobile", "/mobile/ipa", "/quick-hunts"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `id="view-hunt-engine"`) {
			t.Errorf("GET %s = %d", p, w.Code)
		}
	}
}

func TestDashboardSecurityHeaders(t *testing.T) {
	w := getDashboardUI(t, "/ui")
	h := w.Header()
	for k, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "same-origin",
		"X-Frame-Options":        "SAMEORIGIN",
	} {
		if got := h.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	csp := h.Get("Content-Security-Policy")
	for _, d := range []string{"connect-src 'self'", "img-src 'self' data: blob:", "object-src 'none'", "base-uri 'self'", "frame-ancestors 'self'", "form-action 'self'"} {
		if !strings.Contains(csp, d) {
			t.Errorf("dashboard CSP missing %q: %s", d, csp)
		}
	}
	if strings.Contains(csp, "cdn.jsdelivr.net") || strings.Contains(csp, "connect-src 'self' https:") || strings.Contains(csp, "sandbox") {
		t.Errorf("dashboard CSP is too loose: %s", csp)
	}
}

func TestDashboardCSPPerTool(t *testing.T) {
	apk := getDashboardUI(t, "/ui/apkauditor/").Header().Get("Content-Security-Policy")
	if !strings.Contains(apk, "sandbox allow-scripts") || strings.Contains(apk, "allow-same-origin") {
		t.Errorf("APK auditor page must be sandboxed without allow-same-origin: %s", apk)
	}
	// The auditors use the dashboard's fonts: nothing is loaded from elsewhere.
	for _, p := range []string{"apkauditor", "ipaauditor", "adbauditor"} {
		if csp := getDashboardUI(t, "/ui/"+p+"/").Header().Get("Content-Security-Policy"); strings.Contains(csp, "https:") {
			t.Errorf("%s CSP allows another host: %s", p, csp)
		}
	}
	// The worker script is not a document; it must not carry the sandbox flag.
	if wk := getDashboardUI(t, "/ui/apkauditor/src/analyzer.worker.js").Header().Get("Content-Security-Policy"); strings.Contains(wk, "sandbox") {
		t.Errorf("worker script CSP should not include sandbox: %s", wk)
	}
	if lab := getDashboardUI(t, "/ui/securitylab/").Header().Get("Content-Security-Policy"); !strings.Contains(lab, "connect-src 'self' https: http:") || strings.Contains(lab, "sandbox") {
		t.Errorf("Security Lab CSP: %s", lab)
	}
}

func TestDashboardVendoredLibsServed(t *testing.T) {
	for _, p := range []string{"/ui/vendor/marked-15.0.12.min.js", "/ui/vendor/purify-3.4.16.min.js"} {
		w := getDashboardUI(t, p)
		if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
			t.Errorf("%s Content-Type = %q", p, ct)
		}
		if w.Body.Len() < 10000 {
			t.Errorf("%s body too small (%d bytes)", p, w.Body.Len())
		}
	}
}
