package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

func assetsGet(role, path string) *httptest.ResponseRecorder {
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", role) })
	r.GET("/api/assets", apiAssets)
	r.GET("/api/assets/counts", apiAssetCounts)
	r.GET("/api/assets/export", apiAssetExport)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

// assetsSeed stores two live hosts, three routes and two scripts; /secret and /hidden.js were
// only seen by a private scan.
func assetsSeed(t *testing.T) {
	t.Helper()
	withTestDB(t)
	forget := func() { // the numbers of the test before
		assetTotalsMu.Lock()
		clear(assetTotals)
		assetTotalsMu.Unlock()
	}
	forget()
	t.Cleanup(forget)
	for _, h := range []string{"app.example.com", "api.example.com"} {
		if err := db.InsertSubdomain("example.com", h, true, "", "https://"+h, 0, 200); err != nil {
			t.Fatal(err)
		}
	}
	if w := assetsGet("admin", "/api/assets/counts"); w.Code != http.StatusOK { // makes the tables
		t.Fatal(w.Code, w.Body)
	}
	forget()
	raw := dbtest.SQL(t)
	if _, err := raw.Exec(`INSERT INTO asset_endpoints (key, method, host, domain, path, params, url, source, private, first_seen, last_seen) VALUES
		('a', 'GET', 'api.example.com', 'example.com', '/orders/{id}', 'q(query)', 'https://api.example.com/orders/7', 'scan', FALSE, 1, 1),
		('b', 'POST', 'api.example.com', 'example.com', '/login', '', 'https://api.example.com/login', 'traffic', FALSE, 2, 2),
		('c', '', 'api.example.com', 'example.com', '/secret', '', 'https://api.example.com/secret', 'js', TRUE, 3, 3)`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO asset_scripts (key, host, domain, path, url, source, private, first_seen, last_seen) VALUES
		('a', 'api.example.com', 'example.com', '/app.js', 'https://api.example.com/app.js', 'scan', FALSE, 1, 1),
		('b', 'api.example.com', 'example.com', '/hidden.js', 'https://api.example.com/hidden.js', 'scan', TRUE, 2, 2)`); err != nil {
		t.Fatal(err)
	}
}

func TestAssetsRoutes(t *testing.T) {
	assetsSeed(t)
	const (
		orders = `{"id":1,"method":"GET","url":"https://api.example.com/orders/7","host":"api.example.com","path":"/orders/{id}","params":[{"name":"q","location":"query"}],"source":"scan","first_seen":1,"last_seen":1}`
		login  = `{"id":2,"method":"POST","url":"https://api.example.com/login","host":"api.example.com","path":"/login","params":[],"source":"traffic","first_seen":2,"last_seen":2}`
		secret = `{"id":3,"method":"","url":"https://api.example.com/secret","host":"api.example.com","path":"/secret","params":[],"source":"js","first_seen":3,"last_seen":3}`
	)
	// The admin asks first each time: what is kept for him must not reach the member.
	for _, c := range []struct {
		role, path string
		code       int
		want       string
	}{
		{"admin", "/api/assets/counts", 200, `{"apps":0,"domains":1,"endpoints":3,"ips":0,"js":2,"ports":0,"programs":0,"subdomains":2,"total":8}`},
		{"member", "/api/assets/counts", 200, `{"apps":0,"domains":1,"endpoints":2,"ips":0,"js":1,"ports":0,"programs":0,"subdomains":2,"total":6}`},
		{"admin", "/api/assets?tab=endpoints", 200, `{"tab":"endpoints","total":3,"page":1,"size":50,"items":[` + secret + `,` + login + `,` + orders + `]}`},
		{"member", "/api/assets?tab=endpoints", 200, `{"tab":"endpoints","total":2,"page":1,"size":50,"items":[` + login + `,` + orders + `]}`},
		{"admin", "/api/assets?tab=endpoints&q=secret&size=25", 200, `{"tab":"endpoints","total":1,"page":1,"size":25,"items":[` + secret + `]}`},
		{"member", "/api/assets?tab=endpoints&q=secret&size=25", 200, `{"tab":"endpoints","total":0,"page":1,"size":25,"items":[]}`},
		{"", "/api/assets?tab=endpoints&q=secret", 200, `{"tab":"endpoints","total":0,"page":1,"size":50,"items":[]}`},
		{"admin", "/api/assets?tab=endpoints&page=2&size=100", 200, `{"tab":"endpoints","total":3,"page":2,"size":100,"items":[]}`},
		{"admin", "/api/assets?tab=endpoints&page=99999999999999999999&size=200&q=login", 200, `{"tab":"endpoints","total":1,"page":9223372036854775807,"size":200,"items":[]}`},
		{"member", "/api/assets?tab=apps&page=-3&size=7&live=1&q=method==GET+OR+live=true", 200, `{"tab":"apps","total":0,"page":1,"size":50,"items":[],"ignored":["method","live"]}`},
		{"member", "/api/assets?tab=endpoints&q=" + url.QueryEscape("login AND status="), 400, `{"at":17,"error":"A value is missing after status="}`},
		{"member", "/api/assets/export?tab=endpoints&q=" + url.QueryEscape("(login"), 400, `{"at":0,"error":"This bracket is not closed"}`},
		{"member", "/api/assets?tab=secrets", 400, `{"at":0,"error":"There is no list \"secrets\""}`},
		{"member", "/api/assets", 400, `{"at":0,"error":"There is no list \"\""}`},
	} {
		if w := assetsGet(c.role, c.path); w.Code != c.code || w.Body.String() != c.want {
			t.Errorf("%s %s\n got %d %s\nwant %d %s", c.role, c.path, w.Code, w.Body, c.code, c.want)
		}
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	until time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error { d.until = t; return nil }

func TestAssetExport(t *testing.T) {
	assetsSeed(t)
	t.Setenv("TMPDIR", t.TempDir())
	for _, c := range []struct{ role, query, file, want string }{
		{"admin", "tab=endpoints", "endpoints.txt", "https://api.example.com/secret\nhttps://api.example.com/login\nhttps://api.example.com/orders/7\n"},
		{"member", "tab=endpoints", "endpoints.txt", "https://api.example.com/login\nhttps://api.example.com/orders/7\n"},
		{"admin", "tab=js", "js.txt", "https://api.example.com/hidden.js\nhttps://api.example.com/app.js\n"},
		{"member", "tab=js", "js.txt", "https://api.example.com/app.js\n"},
		{"member", "tab=subdomains&live=1&q=app", "subdomains.txt", "app.example.com\n"},
		{"member", "tab=ips", "ips.txt", ""},
	} {
		w := assetsGet(c.role, "/api/assets/export?"+c.query)
		if w.Code != http.StatusOK || w.Body.String() != c.want {
			t.Errorf("%s %s: %d %q, want %q", c.role, c.query, w.Code, w.Body, c.want)
		}
		if h := w.Header(); h.Get("Content-Type") != "text/plain; charset=utf-8" || h.Get("Content-Disposition") != `attachment; filename="`+c.file+`"` {
			t.Errorf("%s %s: headers %v", c.role, c.query, h)
		}
	}
	slow := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := gin.New()
	r.GET("/", apiAssetExport)
	r.ServeHTTP(slow, httptest.NewRequest(http.MethodGet, "/?tab=js", nil))
	if left := time.Until(slow.until); slow.Code != http.StatusOK || left < time.Minute || left > time.Hour {
		t.Errorf("%d, a download may take %v", slow.Code, left)
	}
	if left, err := os.ReadDir(os.TempDir()); err != nil || len(left) > 0 {
		t.Errorf("files stay behind: %v %v", left, err)
	}
}

// Two people who open the page at once share one count, and it is kept for a minute.
func TestAssetCountIsSharedAndKept(t *testing.T) {
	assetsSeed(t)
	search, err := db.NewAssetSearch("subdomains", "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	keep := func(at time.Time, count func() (int, error)) {
		assetTotalsMu.Lock()
		defer assetTotalsMu.Unlock()
		assetTotals[search.Key()] = assetTotal{at, sync.OnceValues(count)}
	}
	var started atomic.Int32
	finish := make(chan struct{})
	keep(time.Now(), func() (int, error) { started.Add(1); <-finish; return 41, nil })
	answers := make(chan int, 3)
	for range cap(answers) {
		go func() { n, _ := countAssets(search); answers <- n }()
	}
	waitFor(t, "the count", func() bool { return started.Load() > 0 })
	close(finish)
	for range cap(answers) {
		if n := <-answers; n != 41 {
			t.Errorf("a count of its own: %d", n)
		}
	}
	if started.Load() != 1 {
		t.Errorf("counted %d times", started.Load())
	}
	if n, _ := countAssets(search); n != 41 {
		t.Errorf("counted again in the same minute: %d", n)
	}
	keep(time.Now().Add(-2*time.Minute), func() (int, error) { return 41, nil })
	if n, err := countAssets(search); n != 2 || err != nil {
		t.Errorf("an old number: %d %v", n, err)
	}
	// An error is not kept.
	keep(time.Now(), func() (int, error) { return 0, db.ErrAssetsSlow })
	w := assetsGet("member", "/api/assets?tab=subdomains")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "takes too long") {
		t.Errorf("a search that takes too long: %d %s", w.Code, w.Body)
	}
	if n, err := countAssets(search); n != 2 || err != nil {
		t.Errorf("after an error: %d %v", n, err)
	}
	// What went wrong inside stays inside.
	keep(time.Now(), func() (int, error) { return 0, errors.New("dial tcp 10.0.0.5:5432") })
	if w := assetsGet("member", "/api/assets?tab=subdomains"); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "10.0.0.5") {
		t.Errorf("an error of the database: %d %s", w.Code, w.Body)
	}
}

func TestCorpusSearchOverMCP(t *testing.T) {
	assetsSeed(t)
	call := func(role string, args map[string]any) (string, bool) {
		args["action"] = "search"
		res := mcpCallToolRole(role, "corpus", args)
		content, _ := res["content"].([]map[string]any)
		text, _ := content[0]["text"].(string)
		return text, res["isError"] == true
	}
	for role, want := range map[string]string{mcpRoleAdmin: `"total": 3`, mcpRoleMember: `"total": 2`} {
		text, failed := call(role, map[string]any{"tab": "endpoints", "q": "domain==api.example.com", "limit": 1.0})
		if failed || !strings.Contains(text, want) || strings.Count(text, `"url"`) != 1 {
			t.Errorf("%s: %s", role, text)
		}
		if strings.Contains(text, "secret") != (role == mcpRoleAdmin) {
			t.Errorf("%s: the endpoint of a private scan: %s", role, text)
		}
	}
	for role, want := range map[string]string{mcpRoleAdmin: `"total": 2`, mcpRoleMember: `"total": 1`} {
		if text, failed := call(role, map[string]any{"tab": "js"}); failed || !strings.Contains(text, want) || strings.Contains(text, "hidden") != (role == mcpRoleAdmin) {
			t.Errorf("%s: the scripts: %s", role, text)
		}
	}
	for limit, size := range map[float64]string{0: `"size": 1,`, 5000: `"size": 200,`} {
		if text, failed := call(mcpRoleMember, map[string]any{"tab": "subdomains", "limit": limit}); failed || !strings.Contains(text, size) {
			t.Errorf("limit %v: %s", limit, text)
		}
	}
	if text, failed := call(mcpRoleMember, map[string]any{"tab": "subdomains", "q": "app AND foo=1"}); !failed || !strings.Contains(text, "There is no field foo") || !strings.Contains(text, "at character 8") {
		t.Errorf("a field that does not exist: %s", text)
	}
	if text, failed := call(mcpRoleMember, map[string]any{}); !failed || !strings.Contains(text, "There is no list") {
		t.Errorf("no tab: %s", text)
	}
}
