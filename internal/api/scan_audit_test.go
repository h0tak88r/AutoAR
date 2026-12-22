package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestFFufTargetURL(t *testing.T) {
	cases := map[string]string{
		"https://www.example.com":       "https://www.example.com/FUZZ",
		"https://www.example.com/app/":  "https://www.example.com/app/FUZZ",
		"example.com":                   "https://example.com/FUZZ",
		"https://example.com/FUZZ.php":  "https://example.com/FUZZ.php",
		" https://example.com/?q=FUZZ ": "https://example.com/?q=FUZZ",
	}
	for in, want := range cases {
		if got := ffufTargetURL(in); got != want {
			t.Errorf("ffufTargetURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// A scan reads no file of the server that a request names.
func TestZerodaysTakesNoServerFile(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/scan/zerodays", strings.NewReader(`{"domains_file":"/etc/hosts"}`))
	scanZerodays(c)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "domain is required") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestExtractRootDomainPublicSuffix(t *testing.T) {
	cases := map[string]string{
		"www.example.co.uk": "example.co.uk",
		"example.co.uk":     "",
		"a.b.example.com":   "example.com",
		"example.com":       "",
	}
	for in, want := range cases {
		if got := extractRootDomain(in); got != want {
			t.Errorf("extractRootDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
