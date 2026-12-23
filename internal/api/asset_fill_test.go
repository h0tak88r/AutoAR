package api

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

// Fills a database from the results folder of an AutoAR, to measure and to try the page:
//
//	AUTOAR_FILL_ASSETS=1 AUTOAR_RESULTS_DIR=<folder> DB_HOST=<url> go test -run TestFillAssetsFromFolder -v ./internal/api
func TestFillAssetsFromFolder(t *testing.T) {
	if os.Getenv("AUTOAR_FILL_ASSETS") == "" {
		t.Skip("only by hand")
	}
	if err := db.Init(); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	memory := func() []byte {
		status, _ := os.ReadFile("/proc/self/status")
		return regexp.MustCompile(`VmHWM.*`).Find(status)
	}
	start, before := time.Now(), memory()
	fillAssets(restAsLong())
	t.Logf("%v, %s before, %s after", time.Since(start), before, memory())
}

// wantRows compares the only column of a query, in any order.
func wantRows(t *testing.T, what, q string, want ...string) {
	t.Helper()
	c := dbtest.SQL(t)
	defer c.Close()
	rows, err := c.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	slices.Sort(got)
	slices.Sort(want)
	if rows.Err() != nil || !slices.Equal(got, want) {
		t.Errorf("%s: %v\n%s\nwant\n%s", what, rows.Err(), strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func writeList(t *testing.T, name string, lines ...string) {
	t.Helper()
	file := filepath.Join("new-results", filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
}

const routesQ = `SELECT url || CASE WHEN private THEN ' private' ELSE '' END FROM asset_endpoints`

func TestFillAssets(t *testing.T) {
	withTestDB(t)
	scan := func(id, target, status string, private bool) {
		t.Helper()
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "urls", Target: target, Status: status, StartedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := db.SetScanPrivate(id, "admin", private); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.InsertOrGetDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	scan("s-open", "www.example.com", "completed", false)
	scan("s-private", "https://shop.example.com/", "completed", true)
	scan("s-running", "example.com", "running", false)
	writeList(t, "s-open/urls.json", "[", `  "https://www.example.com/a?x=1\u0026y=2",`, `  "https://www.example.com/a?x=3\u0026y=4",`,
		`  "https://elsewhere.example.net/b",`, `  "https://www.example.com/gtm.start",`, `  "https://www.example.com/logo.png",`,
		`  "https://www.example.com/app.3f2a1bc4.js"`, "]")
	writeList(t, "s-open/katana-urls.json", "{", `  "items": [`, `    "https://www.example.com/crawled"`, "  ],", `  "target": "www.example.com"`, "}")
	writeList(t, "s-private/urls.json", "[", `  "https://shop.example.com/hidden",`, `  "https://shop.example.com/`+strings.Repeat("x", 100000)+`",`,
		`  "https://www.example.com/a?x=5\u0026y=6"`, "]")
	writeList(t, "s-private/js-endpoints.json", "[", "  {", `    "target": "shop.example.com",`, `    "endpoint": "/api/v1/pay"`, "  }", "]")
	writeList(t, "s-running/urls.json", `["https://www.example.com/later"]`, `"https://www.example.com/later",`)
	writeList(t, "s-unknown/urls.json", `"https://www.example.com/unknown",`)
	writeList(t, "example.com/urls/all-urls.txt", "https://api.example.com/v1/users/12", "https://api.example.com/v1/users/13", "http://notexample.com/c", "")
	writeList(t, "example.org/urls/all-urls.txt", "https://www.example.org/of-a-deleted-domain")
	if err := db.InsertJSEndpoints("example.com", []db.JSEndpoint{{Endpoint: "/from-script", SourceJS: "hunt GET"}}); err != nil {
		t.Fatal(err)
	}

	none := func() {}
	fillAssets(none)
	// The folder of the target has to wait for the scan that still writes there.
	wantRows(t, "routes", routesQ, "https://www.example.com/a?x=&y=", "https://www.example.com/crawled", "https://shop.example.com/hidden private",
		"https://shop.example.com/api/v1/pay private", "https://example.com/from-script")
	wantRows(t, "scripts", `SELECT path FROM asset_scripts`, "/app.{id}.js")
	wantRows(t, "domains", `SELECT DISTINCT domain FROM asset_endpoints`, "example.com")
	wantRows(t, "sources", `SELECT method || ' ' || source || ' ' || path FROM asset_endpoints WHERE source <> 'scan'`, " js /api/v1/pay", "GET hunt /from-script")

	// What was read is not read again, what is new is.
	assetExec(t, `DELETE FROM asset_endpoints`)
	if err := db.UpdateScanStatus("s-running", "completed"); err != nil {
		t.Fatal(err)
	}
	fillAssets(none)
	// The folder of a target is as private as the most private scan of its root domain.
	wantRows(t, "only the scan that ended", routesQ, "https://www.example.com/later", "https://api.example.com/v1/users/12 private")

	// A scan that is private no longer.
	if err := db.SetScanPrivate("s-private", "admin", false); err != nil {
		t.Fatal(err)
	}
	fillAssets(none)
	wantRows(t, "public", routesQ, "https://www.example.com/later", "https://www.example.com/a?x=&y=", "https://shop.example.com/hidden",
		"https://shop.example.com/api/v1/pay", "https://api.example.com/v1/users/12")

	// And made private once more: what a public scan found as well stays public.
	if err := db.SetScanPrivate("s-private", "admin", true); err != nil {
		t.Fatal(err)
	}
	fillAssets(none)
	fillAssets(none)
	wantRows(t, "private again", routesQ, "https://www.example.com/later", "https://www.example.com/a?x=&y=", "https://www.example.com/crawled",
		"https://example.com/from-script", "https://shop.example.com/hidden private", "https://shop.example.com/api/v1/pay private",
		"https://api.example.com/v1/users/12 private")
	if strings.Contains(mustSetting(t, assetFillSetting), "hide") {
		t.Error("the lists are hidden again and again")
	}

	// The scan is deleted. What it found, also in the folder of its target, stays private.
	if err := db.DeleteScan("s-private"); err != nil {
		t.Fatal(err)
	}
	fillAssets(none)
	fillAssets(none)
	wantRows(t, "the private scan is deleted", routesQ, "https://www.example.com/later", "https://www.example.com/a?x=&y=", "https://www.example.com/crawled",
		"https://example.com/from-script", "https://shop.example.com/hidden private", "https://shop.example.com/api/v1/pay private",
		"https://api.example.com/v1/users/12 private")

	// A domain that is deleted and added again gets the routes in its folder back.
	writeList(t, "example.com/urls/all-urls.txt", "https://api.example.com/v2/orders")
	fillAssets(none)
	if err := db.DeleteDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	fillAssets(none)
	wantRows(t, "deleted", routesQ)
	if _, err := db.InsertOrGetDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	fillAssets(none)
	wantRows(t, "added again", `SELECT path FROM asset_endpoints`, "/v2/orders")

	// The domain is deleted. Nothing of it comes back, whatever is still on disk.
	if err := db.DeleteDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetScanPrivate("s-other", "admin", true); err != nil {
		t.Fatal(err)
	}
	db.SetSetting(assetFillSetting, "")
	fillAssets(none)
	wantRows(t, "the domain is deleted", routesQ)
}

// A scan that is made private takes its captured traffic with it, but not what others have too.
func TestFillAssetsFollowsPrivateTraffic(t *testing.T) {
	withTestDB(t)
	for _, d := range []string{"example.com", "example.org"} {
		if _, err := db.InsertOrGetDomain(d); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []db.CapturedExchange{
		{Method: "GET", URL: "https://www.example.org/gone", Program: "acme"},
		{Method: "GET", URL: "https://www.example.com/mine", ScanID: "s-1"},
		{Method: "GET", URL: "https://www.example.com/both", ScanID: "s-1"},
		{Method: "GET", URL: "https://www.example.com/both", ScanID: "s-2"},
	} {
		if _, err := db.AddCapturedExchange(e); err != nil {
			t.Fatal(err)
		}
	}
	private := func(private bool) {
		t.Helper()
		if err := db.SetScanPrivate("s-1", "admin", private); err != nil {
			t.Fatal(err)
		}
		fillAssets(func() {})
		fillAssets(func() {})
	}
	private(false)
	wantRows(t, "shared", routesQ, "https://www.example.com/mine", "https://www.example.com/both", "https://www.example.org/gone")
	if err := db.DeleteDomain("example.org"); err != nil {
		t.Fatal(err)
	}
	private(true)
	wantRows(t, "private", routesQ, "https://www.example.com/mine private", "https://www.example.com/both")
	private(false)
	wantRows(t, "shared again", routesQ, "https://www.example.com/mine", "https://www.example.com/both")
}

// A folder that is a link shows the lists of another one, whose scan may be private.
func TestAssetListsFollowNoLinks(t *testing.T) {
	withTestDB(t)
	if _, err := db.InsertOrGetDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	writeList(t, "s-private/urls/all-urls.txt", "https://www.example.com/hidden")
	if err := os.Symlink("s-private", filepath.Join("new-results", "example.com")); err != nil {
		t.Fatal(err)
	}
	lists, err := assetLists("new-results", map[string]assetListMark{})
	if err != nil || len(lists) != 0 {
		t.Errorf("%+v, %v", lists, err)
	}
}

func assetExec(t *testing.T, q string) {
	t.Helper()
	c := dbtest.SQL(t)
	defer c.Close()
	if _, err := c.Exec(q); err != nil {
		t.Fatal(err)
	}
}

// A fill that stops in the middle goes on there, with the same result and nothing done twice.
func TestReadAssetListGoesOn(t *testing.T) {
	withTestDB(t)
	if _, err := db.InsertOrGetDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for i := range 1200 {
		lines = append(lines, fmt.Sprintf("https://h%c%c%c.example.com/%d", 'a'+i%26, 'a'+i/26%26, 'a'+i/676, i))
	}
	writeList(t, "example.com/urls/all-urls.txt", lines...)
	file := filepath.Join("new-results", "example.com", "urls", "all-urls.txt")
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	l := assetList{host: "example.com", size: info.Size(), seen: 5000}
	stop := errors.New("stopped")
	var mark assetListMark
	if err := readAssetList(file, l, mark, func() {}, func(m assetListMark) error { mark = m; return stop }); err != stop {
		t.Fatal(err)
	}
	const count = `SELECT CAST(COUNT(*) AS TEXT) FROM asset_endpoints`
	wantRows(t, "the first part", count, "500")
	assetExec(t, `DELETE FROM asset_endpoints`)
	if err := readAssetList(file, l, mark, func() {}, func(m assetListMark) error { mark = m; return nil }); err != nil {
		t.Fatal(err)
	}
	wantRows(t, "the rest", count, "700")
	if mark.Read != l.size {
		t.Errorf("read %d of %d", mark.Read, l.size)
	}

	// In parts, from the start and from the middle of the third one.
	defer func(n int) { assetPart = n }(assetPart)
	assetPart = 250
	for read, want := range map[int64]string{0: "1200", int64(len(strings.Join(lines[:600], "\n")) + 1): "600"} {
		assetExec(t, `DELETE FROM asset_endpoints`)
		mark = assetListMark{Size: l.size, Seen: l.seen, Read: read}
		if err := readAssetList(file, l, mark, func() {}, func(m assetListMark) error { mark = m; return nil }); err != nil {
			t.Fatal(err)
		}
		wantRows(t, fmt.Sprintf("in parts from %d", read), count, want)
		if mark.Read != l.size {
			t.Errorf("read %d of %d in parts", mark.Read, l.size)
		}
	}

	if end, err := readAssetPart(file, l, 0, l.size, func() {}, nil); err != nil || end != int64(len(strings.Join(lines[:250], "\n"))+1) {
		t.Errorf("the first part ends at %d, %v", end, err)
	}

	// The domain is deleted after the first 500 routes, or before the list is opened.
	l.stored = true
	for _, first := range []bool{false, true} {
		if _, err := db.InsertOrGetDomain("example.com"); err != nil {
			t.Fatal(err)
		}
		gone := false
		remove := func() {
			if gone {
				return
			}
			gone = true
			if err := db.DeleteDomain("example.com"); err != nil {
				t.Error(err)
			}
		}
		assetPart = 1000
		if err := readAssetList(file, l, assetListMark{}, func() {
			if first {
				remove()
			}
		}, func(assetListMark) error { time.AfterFunc(0, remove); return nil }); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the deletion", func() bool { d, err := db.ListDomains(); return err == nil && len(d) == 0 })
		wantRows(t, "the domain was deleted meanwhile", count, "0")
	}
}

func TestArchiveJunk(t *testing.T) {
	for _, p := range []string{"/", "/a/b", "/index.html", "/v1/users/{id}.json", "/.well-known/security.txt", "/.git/config", "/city/city", "/en/blog/en",
		"/a.b/c", "/-/login", "/api/v2.1/x", "/search%20results", "/proxy/https:/www", "/caf%C3%A9", "/{slug}.HTML", "/gtm.js", "/js/gtm.min.js",
		"/api/users.list", "/api/v1/chat.postMessage"} {
		if archiveJunk(p) {
			t.Errorf("%s is junk", p)
		}
	}
	for _, p := range []string{"/gtm.start", "/a/b.c", "/shop/api/b.c", "/a/0.5em", "/a/12px/b", "/a/undefined", "/null/b", "/x/NaN", "/%5Bobject%20Object%5D", "/a/--main-color",
		"/a&utm_source=x", "/a%3Fb%3D1", "/a,", "/a)", "/a%20", "/%23top", "/a/%E2%80%9Cb", "/a/b/a/b/c", "/a/a/a",
		"/shop/gtm.js", "/shop/API/noticeError/called"} {
		if !archiveJunk(p) {
			t.Errorf("%s is no junk", p)
		}
	}
}

func TestPathTree(t *testing.T) {
	tree := newPathTree()
	route := func(host, path string) db.AssetRoute { return db.AssetRoute{Host: host, Path: path} }
	word := func(i int) string { return string([]byte{'a' + byte(i%26), 'a' + byte(i/26%26), 'a' + byte(i/676)}) }
	add := func(times int, path string) {
		for range times {
			tree.add(route("example.com", path))
		}
	}
	for i := range 1200 {
		add(1, "/user/"+word(i)+".html")
		add(1, "/user/"+word(i)+"/photos")
		add(1, "/api/"+word(i%900))
		add(1, "/deep/"+word(i%100)+"/"+word(i))
		add(1, "/"+word(i)+"/about")
	}
	for i := range 60 {
		add(3, "/user/some"+word(i))
	}
	add(1, "/user/rare.jsp")
	add(5, "/user/login")
	add(5, "/user/search/new")
	add(2, "/help/contact")
	// a crawler that lost its way
	names := []string{"Generic", "Workers", "Framework", "Version"}
	for i := range 4000 {
		path := "/news"
		for depth, n := 0, i; depth < 8; depth, n = depth+1, n/4+depth {
			path += "/" + names[n%4]
		}
		add(1, path)
	}
	tree.count()
	for path, want := range map[string]string{
		"/user/abc.html": "/user/{slug}.html", "/user/abc/photos": "/user/{slug}/photos", "/user/someaba": "/user/{slug}", "/user/login": "/user/login", "/user/search/new": "/user/search/new",
		"/api/aba": "/api/aba", "/deep/aba/xka": "/deep/aba/{slug}", "/abc/about": "/{slug}/about",
		"/user/rare.jsp": "/user/rare.jsp", "/help/contact": "/help/contact", "/user/{id}": "/user/{id}",
	} {
		if got, ok := tree.fold(route("example.com", path)); !ok || got != want {
			t.Errorf("%s: %s, %v; want %s", path, got, ok, want)
		}
	}
	if got, ok := tree.fold(route("example.com", "/news/Generic/Workers/Version/Framework/Generic")); ok {
		t.Errorf("a path of a crawler that went in circles: %s", got)
	}
}

func TestAssetAddressBatch(t *testing.T) {
	withTestDB(t)
	live := func(names ...string) {
		t.Helper()
		for _, name := range names {
			if err := db.InsertSubdomain("example.com", name+".example.com", name != "dead", "", "", 0, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	var (
		mu    sync.Mutex
		asked []string
		fails = map[string]bool{}
	)
	old := assetLookup
	t.Cleanup(func() { assetLookup = old })
	assetLookup = func(name string, _ int) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		name = strings.TrimSuffix(name, ".example.com")
		asked = append(asked, name)
		switch {
		case fails[name]:
			return nil, errors.New("no answer")
		case name == "none":
			return nil, nil
		}
		return []string{"192.0.2.7"}, nil
	}
	batch := func(what string, want ...string) {
		t.Helper()
		asked = nil
		n := assetAddressBatch(2, time.Microsecond)
		slices.Sort(asked)
		slices.Sort(want)
		if !slices.Equal(asked, want) || n != len(want) && !fails["example.com"] {
			t.Errorf("%s: asked for %v and said %d, want %v", what, asked, n, want)
		}
	}
	live("a", "none", "dead", "b", "c")
	batch("the newest first", "c", "b")
	batch("then the others", "none", "a")
	batch("all done")
	live("d")
	batch("only the new one", "d")
	batch("all done again")
	wantRows(t, "addresses", `SELECT host FROM asset_addresses WHERE ip = '192.0.2.7'`,
		"a.example.com", "b.example.com", "c.example.com", "d.example.com")
	wantRows(t, "hosts of the address", `SELECT CAST(hosts AS TEXT) FROM asset_ips WHERE ip = '192.0.2.7'`, "4")

	live("e", "f")
	fails["e"], fails["f"], fails["example.com"] = true, true, true
	batch("nobody answers", "e", "f", "example.com")
	delete(fails, "example.com")
	asked = nil
	if n := assetAddressBatch(2, time.Microsecond); n != 2 {
		t.Errorf("hosts without a name server stop the pass: %d", n)
	}
	batch("they are not asked again")

	// A month later all that have none are asked again.
	clear(fails)
	if err := db.SetSetting(assetAddressSetting, strings.Replace(mustSetting(t, assetAddressSetting), `"full":`, `"full":-`, 1)); err != nil {
		t.Fatal(err)
	}
	batch("a month later", "f", "e")
	batch("a month later, the rest", "none")
	batch("a month later, all done")
}

func mustSetting(t *testing.T, key string) string {
	t.Helper()
	v, err := db.GetSetting(key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestPassEnabled(t *testing.T) {
	withTestDB(t)
	const name = "ASSET_ADDRESSES"
	if !passEnabled(name) {
		t.Error("off by itself")
	}
	t.Setenv(name, "OFF")
	if passEnabled(name) {
		t.Error("the environment does not switch it off")
	}
	t.Setenv(name, "")
	if err := db.SetSetting(name, " off "); err != nil {
		t.Fatal(err)
	}
	if passEnabled(name) {
		t.Error("the setting does not switch it off")
	}
}
