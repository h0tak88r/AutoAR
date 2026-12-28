package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// stalled is an answer that begins and never ends.
type stalled struct{}

func (stalled) Read([]byte) (int, error) { return 0, context.DeadlineExceeded }
func (stalled) Close() error             { return nil }

// programsFrom answers every platform with answer, one HackerOne account set up.
func programsFrom(t *testing.T, answer func() (*http.Response, error)) {
	t.Helper()
	for _, k := range []string{"DB_HOST", "BUGCROWD_TOKEN", "INTIGRITI_TOKEN", "INTIGRITI_API_KEY", "YWH_TOKEN", "YWH_EMAIL", "YWH_PASSWORD",
		"HACKADVISOR_TOKEN", "NOTION_TOKEN", "BBSA_NOTION_DATABASE_ID"} {
		t.Setenv(k, "")
	}
	t.Setenv("H1_USERNAME", "hunter")
	t.Setenv("H1_TOKEN", "test-token")
	db.SetDB(nil)
	forget := func() {
		bbcatalog.ForgetAs93()
		liveProgramsMu.Lock()
		liveProgramsCalls = map[string]*liveProgramsCall{}
		liveProgramsMu.Unlock()
	}
	forget()
	old := http.DefaultTransport
	http.DefaultTransport = roundTrip(func(*http.Request) (*http.Response, error) { return answer() })
	t.Cleanup(func() { http.DefaultTransport = old; forget() })
}

type programsAnswer struct {
	Total   int               `json:"total"`
	HasH1   bool              `json:"has_h1_token"`
	Failed  map[string]string `json:"failed"`
	Message string            `json:"error"`
}

func getPrograms(t *testing.T, platform string) programsAnswer {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/scope/programs", func(c *gin.Context) { c.Set("auth_role", "admin") }, apiListPrograms)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/scope/programs?platform="+platform, nil))
	var out programsAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
		t.Fatalf("GET programs: %d %s", w.Code, w.Body.String())
	}
	return out
}

func answered(status int, body io.ReadCloser) func() (*http.Response, error) {
	return func() (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: body}, nil
	}
}

// A platform that gave no programs is named with the reason: the page used to blame
// the credentials.
func TestProgramListSaysWhichPlatformGaveNothing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func() (*http.Response, error)
		want   string
	}{
		{"no answer in time", func() (*http.Response, error) { return nil, context.DeadlineExceeded }, "timeout"},
		{"an answer that never ends", answered(http.StatusOK, stalled{}), "timeout"},
		{"no connection", func() (*http.Response, error) { return nil, errors.New("connection refused") }, "error"},
		{"refused", answered(http.StatusUnauthorized, io.NopCloser(strings.NewReader(`{}`))), "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			programsFrom(t, tc.answer)
			if got := getPrograms(t, "h1"); got.Failed["h1"] != tc.want || got.Total != 0 || !got.HasH1 {
				t.Fatalf("answer = %+v, want h1 %q", got, tc.want)
			}
			// The list of external programs needs no account.
			if got := buildProgramsPayload(); got.Failed["h1"] != tc.want || got.Failed[externalPlatform] != tc.want || len(got.Failed) != 2 {
				t.Fatalf("cached list: failed = %v, want h1 and external %q", got.Failed, tc.want)
			}
		})
	}

	t.Run("an account without programs", func(t *testing.T) {
		programsFrom(t, answered(http.StatusOK, io.NopCloser(strings.NewReader(`{"data":[]}`))))
		if got := getPrograms(t, "h1"); len(got.Failed) != 0 {
			t.Fatalf("failed = %v for a platform that answered", got.Failed)
		}
	})
}

// The stored list keeps the reason: it is served for hours.
func TestStoredProgramListSaysWhichPlatformGaveNothing(t *testing.T) {
	setupWatchTestDB(t)
	saveProgramsCache(programsCachePayload{
		Programs:    []ProgramSummary{{Platform: "it", Handle: "acme", Name: "Acme"}},
		HasH1Token:  true,
		Failed:      map[string]string{"h1": "timeout"},
		GeneratedAt: time.Now(),
	})
	if got := getPrograms(t, "h1"); got.Failed["h1"] != "timeout" || got.Total != 0 {
		t.Fatalf("answer = %+v", got)
	}
}

// Bugcrowd: through the website and through its API.
func TestBugcrowdListThatFailsIsAnError(t *testing.T) {
	programsFrom(t, func() (*http.Response, error) { return nil, context.DeadlineExceeded })
	list := bcListEngagements
	t.Cleanup(func() { bcListEngagements = list })
	bcListEngagements = func(string) ([]bugcrowd.Engagement, error) { return nil, context.DeadlineExceeded }
	for _, token := range []string{"a-session-cookie", strings.Repeat("p", 12) + ":" + strings.Repeat("q", 24)} {
		progs, err := fetchBCProgramsWithToken(token, true, false)
		if err == nil || programsFailure(err) != "timeout" || len(progs) != 0 {
			t.Errorf("%.9s: %v programs, %v", token, progs, err)
		}
	}
}

// The programs of a platform that does not answer stay in the stored list, those of a
// platform without an account go.
func TestRefreshKeepsTheProgramsOfASilentPlatform(t *testing.T) {
	programsFrom(t, func() (*http.Response, error) { return nil, context.DeadlineExceeded })
	setupWatchTestDB(t)
	saveProgramsCache(programsCachePayload{Programs: []ProgramSummary{{Platform: "h1", Handle: "acme"}, {Platform: "ywh", Handle: "gone"}}})
	if !refreshProgramsCache() {
		t.Fatal("the refresh saved nothing")
	}
	got, _ := loadProgramsCache()
	if len(got.Programs) != 1 || got.Programs[0].Handle != "acme" || got.Failed["h1"] != "timeout" {
		t.Fatalf("stored = %+v", got)
	}
}
