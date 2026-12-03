package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const php2shellWarnBody = "<br />\n<b>Warning</b>:  Session ID is too long or contains illegal characters in <b>Unknown on line 0</b><br />\n"

func php2shellReadBody(r *http.Request) string {
	buf := make([]byte, 8192)
	n, _ := r.Body.Read(buf)
	return string(buf[:n])
}

// A host that warns only for the illegal-charset session ID is the real
// fixation primitive: the hit must survive and carry the clean differential.
func TestPhp2ShellBehavioralDifferentialClean(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && strings.Contains(php2shellReadBody(r), "nuclei/INVALID_p2s_behavioral_probe") {
			w.Write([]byte(php2shellWarnBody))
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	warn, meta := php2shellBehavioralAt(php2shellClient(), srv.URL+"/")
	if warn == "" {
		t.Fatal("expected the illegal-SID warning to be kept")
	}
	if meta["ctl"] != "clean(differential)" {
		t.Fatalf("expected clean differential control, got %v", meta["ctl"])
	}
}

// A host that emits the same warning for every multipart request is generic
// verbosity, not the primitive: the hit must be suppressed.
func TestPhp2ShellBehavioralDifferentialSuppressesVerbosity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(php2shellWarnBody))
	}))
	defer srv.Close()

	warn, meta := php2shellBehavioralAt(php2shellClient(), srv.URL+"/")
	if warn != "" {
		t.Fatalf("expected verbosity FP to be suppressed, kept %q", warn)
	}
	if ctl, _ := meta["ctl"].(string); ctl != "also-warns(verbosity-FP)" {
		t.Fatalf("expected also-warns marker, got %v", meta["ctl"])
	}
}

// A redirect on "/" means the POST never executed PHP; the probe must walk
// the redirect target and then /index.php and pick up the warning there.
func TestPhp2ShellProbeV2IndexFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			// Redirect target is a dead end, so the /index.php candidate wins.
			http.Redirect(w, r, "/splash", http.StatusFound)
		case "/splash":
			http.NotFound(w, r)
		case "/index.php":
			if strings.Contains(php2shellReadBody(r), "nuclei/INVALID_p2s_behavioral_probe") {
				w.Write([]byte(php2shellWarnBody))
				return
			}
			w.Header().Set("X-Powered-By", "PHP/8.3.20")
			w.Write([]byte("index"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res := php2shellProbeV2(php2shellClient(), "example.test", srv.URL)
	if res.Behavioral == "" {
		t.Fatalf("expected behavioral hit via /index.php fallback, got %+v", res)
	}
	if res.Verdict != "VULNERABLE" {
		t.Fatalf("expected VULNERABLE (behavioral + in-range 8.3.20), got %s", res.Verdict)
	}
}

// The Location target itself is a PHP page: the probe must run there when
// /index.php is not the answer.
func TestPhp2ShellProbeV2LocationFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/app/login.php", http.StatusMovedPermanently)
		case "/app/login.php":
			if strings.Contains(php2shellReadBody(r), "nuclei/INVALID_p2s_behavioral_probe") {
				w.Write([]byte(php2shellWarnBody))
				return
			}
			w.Header().Set("X-Powered-By", "PHP/8.4.26")
			w.Write([]byte("login"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res := php2shellProbeV2(php2shellClient(), "example.test", srv.URL)
	if res.Behavioral == "" {
		t.Fatalf("expected behavioral hit via Location target, got %+v", res)
	}
	if res.Verdict != "VULNERABLE" {
		t.Fatalf("expected VULNERABLE (behavioral + in-range 8.4.26), got %s", res.Verdict)
	}
}
