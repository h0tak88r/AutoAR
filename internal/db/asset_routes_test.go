package db

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestAssetRoutePath(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	for in, want := range map[string]string{
		"":  "/",
		"/": "/",
		// numbers and ids
		"/orders/123/items":     "/orders/{id}/items",
		"/orders/123/items/":    "/orders/{id}/items",
		"/orders//123/./items":  "/orders/{id}/./items",
		"/orders/123.json":      "/orders/{id}.json",
		"/orders/123.JSON":      "/orders/{id}.json",
		"/list/p12":             "/list/{id}",
		"/list/page-3":          "/list/{id}",
		"/u/AB-2041-x":          "/u/{id}",
		"/news/2024/03/summer":  "/news/{id}/{id}/summer",
		"/cart;jsessionid=AB12": "/cart",
		"/cart;v=1/pay":         "/cart/pay",
		"/u/550e8400-e29b-41d4-a716-446655440000/edit":   "/u/{id}/edit",
		"/u/u-550E8400-E29B-41D4-A716-446655440000/edit": "/u/{id}/edit",
		"/doc/507f1f77bcf86cd799439011":                  "/doc/{id}",
		// texts
		"/blog/how-we-built-our-new-shop":                  "/blog/{slug}",
		"/blog/how-we-built-our-new-shop.html":             "/blog/{slug}.html",
		"/blog/how-we-won-in-2024-with-more-ease":          "/blog/{slug}",
		"/wiki/" + strings.Repeat("Word", 11):              "/wiki/{slug}",
		"/caf%C3%A9/%D9%85%D8%B1%D8%AD%D8%A8%D8%A7":        "/caf%C3%A9/%D9%85%D8%B1%D8%AD%D8%A8%D8%A7",
		"/privacy-policy/getUserPreferences/user_accounts": "/privacy-policy/getUserPreferences/user_accounts",
		"/reset-password/two-factor-auth-setup":            "/reset-password/two-factor-auth-setup",
		// versions and languages
		"/api/v1/users":                  "/api/v1/users",
		"/api/v2.1/users":                "/api/v2.1/users",
		"/api/2.0/users":                 "/api/2.0/users",
		"/api/v1beta1/users":             "/api/v1beta1/users",
		"/v20240101/users":               "/v20240101/users",
		"/admin/api/2023-10/orders.json": "/admin/api/2023-10/orders.json",
		"/blog/2023-10/orders":           "/blog/{id}/orders",
		"/en-US/oauth2/s3/es419":         "/en-US/oauth2/s3/es419",
		// what scripts and descriptions of an API have in place of a value
		"/users/:userId/roles":    "/users/{id}/roles",
		"/users/{userId}/roles":   "/users/{id}/roles",
		"/users/${e.id}/roles":    "/users/{id}/roles",
		"/users/[id]/roles":       "/users/{id}/roles",
		"/users/%7Bid%7D/roles":   "/users/{id}/roles",
		"/users/<int:id>/roles":   "/users/{id}/roles",
		"/list/sort=price/x":      "/list/sort={id}/x",
		"/reset/" + jwt:           "/reset/{id}",
		"/hook/T024BE7LD/B0F3A/x": "/hook/{id}/B0F3A/x",
	} {
		r, ok := NewAssetRoute("https://example.com"+in, "", nil)
		if !ok || r.Path != want {
			t.Errorf("%s: %q, %v; want %q", in, r.Path, ok, want)
		}
	}
}

func TestAssetRouteAddress(t *testing.T) {
	for in, want := range map[string]string{
		// host and port
		"HTTPS://WWW.Example.COM:443/A?b=1#top": "www.example.com 0 /A b(query) https://www.example.com/A?b=",
		"http://example.com:80":                 "example.com 0 /  http://example.com/",
		"http://example.com:443/a/":             "example.com 443 /a  http://example.com:443/a/",
		"https://bob:pw@example.com:8443/a":     "example.com 8443 /a  https://example.com:8443/a",
		"https://192.0.2.7/a":                   "192.0.2.7 0 /a  https://192.0.2.7/a",
		"https://[2001:DB8::1]:8443/a":          "2001:db8::1 8443 /a  https://[2001:db8::1]:8443/a",
		"wss://example.com/live":                "example.com 0 /live  wss://example.com/live",
		"https://example.com./a":                "example.com 0 /a  https://example.com/a",
		"https://my_shop.example.com/a?x":       "my_shop.example.com 0 /a x(query) https://my_shop.example.com/a?x=",
		// parameters: names, sorted, no values, no marks of advertising
		"https://example.com/s?q=secret&a[0]=1&a[1]=2&amp;p=3": "example.com 0 /s a[](query),p(query),q(query) https://example.com/s?a[]=&p=&q=",
		"https://example.com/s?utm_source=x&gclid=1&fbclid=2":  "example.com 0 /s  https://example.com/s",
		"https://example.com/s?1700000000000&%22%3E=1&id=":     "example.com 0 /s id(query) https://example.com/s?id=",
		"https://example.com/s?SGVsbG9Xb3JsZEhlbGxvV29ybGQ":    "example.com 0 /s  https://example.com/s",
		"https://example.com/s?$filter=1&user.name=2":          "example.com 0 /s $filter(query),user.name(query) https://example.com/s?$filter=&user.name=",
		// the address shows a real path, but no secret
		"https://example.com/orders/123/?a=1":                           "example.com 0 /orders/{id} a(query) https://example.com/orders/123/?a=",
		"https://example.com/reset/a81bc81bdead4e5dabffa81bc81bdead":    "example.com 0 /reset/{id}  https://example.com/reset/{id}",
		"https://example.com/bot123456:AAHdqTcvCH1vGWJxfSeofSAs0K5/me":  "example.com 0 /{id}/me  https://example.com/{id}/me",
		"https://example.com/forgot/TWJudDlCdzhOalhYXzE3NTMzNTExNjA=/x": "example.com 0 /forgot/{id}/x  https://example.com/forgot/{id}/x",
		"https://example.com/stop/ann@mail.example.com":                 "example.com 0 /stop/{id}  https://example.com/stop/{id}",
		"https://example.com/list/token=abc":                            "example.com 0 /list/token={id}  https://example.com/list/token={id}",
		"https://example.com/list/Access%20key=abc":                     "example.com 0 /list/Access%20key={id}  https://example.com/list/Access%20key={id}",
		"https://example.com/git/ann:secret@git/x":                      "example.com 0 /git/{id}/x  https://example.com/git/{id}/x",
		"https://example.com/doc/507f1f77bcf86cd799439011":              "example.com 0 /doc/{id}  https://example.com/doc/{id}",
		"https://example.com/join/ab12-cd34-ef56-ab78":                  "example.com 0 /join/{id}  https://example.com/join/{id}",
		"https://example.com/s?q=1&k7Fq29xLm":                           "example.com 0 /s q(query) https://example.com/s?q=",
		// long names that people gave
		"https://example.com/2024-annual-report-q3-v2.pdf":        "example.com 0 /{id}.pdf  https://example.com/2024-annual-report-q3-v2.pdf",
		"https://example.com/p/battery-l14d1p31-for-x1-10th-65wh": "example.com 0 /p/{slug}  https://example.com/p/battery-l14d1p31-for-x1-10th-65wh",
		"https://example.com/getExperimentTemplateYamlForAccount": "example.com 0 /getExperimentTemplateYamlForAccount  https://example.com/getExperimentTemplateYamlForAccount",
	} {
		r, ok := NewAssetRoute(in, "", nil)
		if got := fmt.Sprintf("%s %d %s %s %s", r.Host, r.Port, r.Path, r.Params, r.URL); !ok || got != want {
			t.Errorf("%s:\n got %q, %v\nwant %q", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"", "/a", "example.com/a", "mailto:a@example.com", "javascript:x", "ftp://example.com/a", "https:///a", "https://localhost/a",
		"https://example..com/a", "https://-/a", "https://%22example.com/a", "https://exa mple.com/", "https://example.com:99999/a",
		"https://example.com/logo.PNG", "https://example.com/a/app.js.map?v=1", "https://example.com/a.css;x=1", "https://example.com/f/a.woff2/",
		"https://example.com/%22%3E%3Cscript%3E", "https://example.com/a'b", "https://example.com/a%0Ab", "https://example.com/%zz",
		"https://example.com/" + strings.Repeat("a/", 1000),
	} {
		if r, ok := NewAssetRoute(in, "", nil); ok {
			t.Errorf("%q is a route: %+v", in, r)
		}
	}
	if _, ok := NewAssetRoute("https://example.com/", "GET /x", nil); ok {
		t.Error("a method with a space in it")
	}
	r, ok := NewAssetRoute("https://example.com/cart?id=7", "post", []string{"qty", "id", "2024", "qty"})
	if !ok || r.Method != "POST" || r.Params != "id(body),id(query),qty(body)" || r.URL != "https://example.com/cart?id=" {
		t.Errorf("%+v, %v", r, ok)
	}
	many := "https://example.com/?"
	for i := range 80 {
		many += fmt.Sprintf("a%c%c=1&", 'a'+i/26, 'a'+i%26)
	}
	if r, _ := NewAssetRoute(many, "", nil); strings.Count(r.Params, ",") != 29 || strings.Count(r.URL, "=") != 30 {
		t.Errorf("%d names, %d in the address", strings.Count(r.Params, ",")+1, strings.Count(r.URL, "="))
	}
}

// Of the keys that a machine made hardly one stays readable.
func TestAssetRouteKeys(t *testing.T) {
	const small, hex = "abcdefghijklmnopqrstuvwxyz", "0123456789abcdef"
	const letters = small + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	r := rand.New(rand.NewPCG(1, 2))
	random := func(from string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = from[r.IntN(len(from))]
		}
		return string(b)
	}
	for name, c := range map[string]struct {
		most int // of 10,000
		key  func() string
	}{
		"32 of base64":       {60, func() string { return random(letters+"-_", 32) }},
		"24 of base64":       {150, func() string { return random(letters+"-_", 24) }},
		"16 of base64":       {1200, func() string { return random(letters+"-_", 16) }},
		"24 letters, digits": {350, func() string { return random(letters, 24) }},
		"24 of hex":          {0, func() string { return random(hex, 24) }},
		"a bot":              {150, func() string { return "bot" + random("123456789", 9) + ":" + random(letters+"-_", 35) }},
		"a key with a name":  {500, func() string { return "sk_live_" + random(letters, 24) }},
		"groups of five": {350, func() string {
			return strings.Join([]string{random(small+"0123456789", 5), random(small+"0123456789", 5), random(small+"0123456789", 5), random(small+"0123456789", 5)}, "-")
		}},
	} {
		seen := 0
		for range 10000 {
			key := c.key()
			for _, a := range []string{"https://example.com/a/" + key + "/b", "https://example.com/" + key + "/a.js"} {
				if r, ok := NewAssetRoute(a, "GET", nil); !ok || strings.Contains(r.URL, key) {
					seen++
					break
				}
			}
		}
		t.Logf("%s: %d of 10,000 stay readable", name, seen)
		if seen > c.most {
			t.Errorf("%s: %d of 10,000 stay readable, want %d at most", name, seen, c.most)
		}
	}
}

func TestAssetRouteScript(t *testing.T) {
	for in, want := range map[string]string{
		"/app.js":                                    "/app.js",
		"/js/app.MJS;x=1?v=3":                        "/js/app.MJS",
		"/static/main.3f2a1bc4.js":                   "/static/main.{id}.js",
		"/static/main.3f2a1bc4.chunk.js":             "/static/main.{id}.chunk.js",
		"/static/145.3f2a1bc4d5e6.js":                "/static/{id}.js",
		"/assets/index-CxQ9z1Ab.js":                  "/assets/index-{id}.js",
		"/lib/jquery-3.5.1.min.js":                   "/lib/jquery-{id}.min.js",
		"/v1.2.3/build/1234/user-profile.js":         "/{id}/build/{id}/user-profile.js",
		"/lib/html2canvas.js":                        "/lib/html2canvas.js",
		"/lib/bootstrap5.js":                         "/lib/bootstrap5.js",
		"/my%20file.js":                              "/my%20file.js",
		"/_next/static/x7Kd-9_aBcDeFgHiJkLmN/_m.js":  "/_next/static/{id}/_m.js",
		"/u/550e8400-e29b-41d4-a716-446655440000.js": "/u/{id}.js",
		"/js/token=abc.js":                           "/js/token={id}.js",
	} {
		r, ok := NewAssetRoute("https://example.com"+in, "GET", nil)
		if !ok || !r.Script || r.Method != "" || r.Params != "" || r.Path != want {
			t.Errorf("%s: %+v, %v; want %q", in, r, ok, want)
		}
	}
	a, _ := NewAssetRoute("http://bob:pw@example.com/main.3f2a1bc4.js?key=1#x", "", nil)
	b, _ := NewAssetRoute("https://example.com/main.77aa88bb99.js", "", nil)
	if a.URL != "http://example.com/main.3f2a1bc4.js" || a.Key() != b.Key() {
		t.Errorf("two builds of a script: %+v, %+v", a, b)
	}
	if r, _ := NewAssetRoute("https://example.com/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0/a.js", "", nil); r.URL != "https://example.com/{id}/a.js" {
		t.Errorf("a token in the address of a script: %s", r.URL)
	}
	if r, _ := NewAssetRoute("https://example.com/key=abc/a.js", "", nil); r.URL != "https://example.com/key={id}/a.js" {
		t.Errorf("a key in the address of a script: %s", r.URL)
	}
	if _, ok := NewAssetRoute("https://example.com/a'b.js", "", nil); ok {
		t.Error("a script with a quote in its name")
	}
}

func TestSaveAssetRoutes(t *testing.T) {
	c := assetTestDB(t)
	save := func(source string, private bool, seen int64, addresses ...string) {
		t.Helper()
		var routes []AssetRoute
		for _, a := range addresses {
			r, ok := NewAssetRoute(a, "GET", nil)
			if !ok {
				t.Fatalf("%s is no route", a)
			}
			r.Domain, r.Source, r.Private, r.Seen = "example.com", source, private, seen
			routes = append(routes, r)
		}
		if err := SaveAssetRoutes(routes); err != nil {
			t.Fatal(err)
		}
	}
	is := func(table, want string) {
		t.Helper()
		got := ""
		if err := c.query(`SELECT url, source, private, first_seen, last_seen FROM `+table+` ORDER BY url`, func(r rowScanner) error {
			var url, source string
			var private bool
			var first, last int64
			err := r.Scan(&url, &source, &private, &first, &last)
			got += fmt.Sprintf("%s %s %v %d-%d\n", url, source, private, first, last)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s:\n%swant\n%s", table, got, want)
		}
	}
	const day = 86400
	save("scan", true, 5*day, "https://example.com/u/1", "https://example.com/u/2", "https://example.com/m.1a2b3c.js")
	is("asset_endpoints", "https://example.com/u/1 scan true 432000-432000\n")
	is("asset_scripts", "https://example.com/m.1a2b3c.js scan true 432000-432000\n")
	// seen again a minute later, before that, and in public
	save("scan", true, 5*day+60, "https://example.com/u/3", "https://example.com/m.4a5b6c.js")
	is("asset_endpoints", "https://example.com/u/1 scan true 432000-432000\n")
	save("js", true, 2*day, "https://example.com/u/4", "https://example.com/m.7a8b9c.js")
	is("asset_endpoints", "https://example.com/u/1 scan true 172800-432000\n")
	is("asset_scripts", "https://example.com/m.1a2b3c.js scan true 172800-432000\n")
	// in public: nothing of the private scan is left in the row, and nothing more gets there
	save("js", false, 5*day+90, "https://example.com/u/5", "https://example.com/m.8b9c0d.js")
	is("asset_endpoints", "https://example.com/u/5 js false 432090-432090\n")
	is("asset_scripts", "https://example.com/m.8b9c0d.js js false 432090-432090\n")
	save("scan", true, 7*day, "https://example.com/u/6", "https://example.com/m.7a8b9c.js", "https://example.com/v")
	is("asset_endpoints", "https://example.com/u/5 js false 432090-432090\nhttps://example.com/v scan true 604800-604800\n")
	is("asset_scripts", "https://example.com/m.8b9c0d.js js false 432090-432090\n")
	save("scan", false, 9*day, "https://example.com/m.9c0d1e.js")
	is("asset_scripts", "https://example.com/m.9c0d1e.js js false 432090-777600\n")

	// The same in one call.
	var routes []AssetRoute
	for i, a := range []string{"https://example.com/w/1", "https://example.com/w/2", "https://example.com/w/3"} {
		r, _ := NewAssetRoute(a, "GET", nil)
		r.Private, r.Seen = i != 1, int64(day+i)
		routes = append(routes, r)
	}
	if err := SaveAssetRoutes(routes); err != nil {
		t.Fatal(err)
	}
	if err := c.exec(`DELETE FROM asset_endpoints WHERE path NOT LIKE '/w%'`); err != nil {
		t.Fatal(err)
	}
	is("asset_endpoints", "https://example.com/w/2  false 86401-86401\n")
}
