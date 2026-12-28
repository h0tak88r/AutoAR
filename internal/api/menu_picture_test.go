package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestMenuPicture(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	r := settingsTest(t, nil)
	r.GET("/api/menu-picture", apiMenuPicture)
	const gif, png = "GIF89a the cat", "\x89PNG\x0D\x0A\x1A\x0A the dog"
	var asked atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if r.Header.Get("X-Bug-Bounty-Hunter") != "" {
			t.Error("the site learns who the hunter is")
		}
		switch r.URL.Path {
		case "/cat.gif":
			_, _ = w.Write([]byte(gif))
		case "/dog":
			_, _ = w.Write([]byte(png))
		case "/view/cat":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head><meta property="og:title" content="Cat"><meta class="x" content="/cat.gif?a=1&amp;b=2" property="og:image">`))
		case "/view/loop":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<meta property="og:image" content="/view/cat">`))
		case "/view/none", "/fake.gif":
			w.Header().Set("Content-Type", map[bool]string{true: "image/gif", false: "text/html"}[r.URL.Path == "/fake.gif"])
			_, _ = w.Write([]byte(`<html><script>alert(1)</script>`))
		case "/large.gif":
			_, _ = w.Write([]byte("GIF89a" + strings.Repeat("\x00", menuPictureMax)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	shown := func(want, kind string) {
		t.Helper()
		w, _ := doJSON(r, http.MethodGet, "/api/menu-picture", "")
		if want == "" {
			if w.Code != http.StatusNoContent {
				t.Errorf("shows %d %q, want nothing", w.Code, w.Body.String())
			}
		} else if w.Code != http.StatusOK || w.Body.String() != want || w.Header().Get("Content-Type") != kind || w.Header().Get("ETag") == "" {
			t.Errorf("shows %d %s %q, want %q", w.Code, w.Header(), w.Body.String(), want)
		}
	}

	// No link leads into the server's own network.
	if code, body := saveValues(t, r, map[string]string{menuPictureEnv: site.URL + "/cat.gif"}); code != http.StatusBadRequest || asked.Load() != 0 {
		t.Fatalf("a private address: %d %s, asked %d times", code, body, asked.Load())
	}
	was := menuPictureClient
	menuPictureClient = func() *http.Client { return &http.Client{Timeout: 10 * time.Second} }
	t.Cleanup(func() { menuPictureClient = was })
	shown("", "")

	if code, body := saveValues(t, r, map[string]string{menuPictureEnv: site.URL + "/view/cat"}); code != http.StatusOK {
		t.Fatal(code, body)
	}
	shown(gif, "image/gif")
	for link, why := range map[string]string{
		"/view/none": "no GIF", "/view/loop": "no GIF", "/fake.gif": "no GIF", "/large.gif": "larger than 8 MB", "/gone": "answers 404",
	} {
		if code, body := saveValues(t, r, map[string]string{menuPictureEnv: site.URL + link}); code != http.StatusBadRequest || !strings.Contains(body, why) {
			t.Errorf("%s: %d %s", link, code, body)
		}
	}
	for _, link := range []string{"cat.gif", "file:///etc/passwd", "javascript:alert(1)", "https://a@example.com/x.gif", "https://example.com/a b"} {
		if text, refused := mcpSettings("set", menuPictureEnv, link); !refused {
			t.Errorf("%q is taken: %s", link, text)
		}
	}
	shown(gif, "image/gif") // a refused one leaves it

	if text, refused := mcpSettings("set", menuPictureEnv, site.URL+"/dog"); refused {
		t.Fatal(text)
	}
	shown(png, "image/png")
	files, _ := filepath.Glob(filepath.Join("new-results", "menu-picture-*"))
	if len(files) != 1 {
		t.Fatalf("kept: %v", files)
	}

	// The disk is new: it is fetched again, and not at every look when that fails.
	before := asked.Load()
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	menuPictureAgain.at = time.Time{}
	shown(png, "image/png")
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	shown("", "")
	if n := asked.Load() - before; n != 1 {
		t.Errorf("fetched %d times", n)
	}

	if code, body := saveValues(t, r, map[string]string{menuPictureEnv: ""}); code != http.StatusOK {
		t.Fatal(code, body)
	}
	shown("", "")
	if v, _ := db.GetSetting(menuPictureEnv); v != "" {
		t.Errorf("still saved: %q", v)
	}
}
