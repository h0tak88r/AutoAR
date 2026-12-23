package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

// fakeAnnouncements is a Bugcrowd with programs, their announcements and a
// dashboard feed, and what AutoAR told about them.
type fakeAnnouncements struct {
	accounts []accounts.Account
	engs     []bugcrowd.Engagement
	rows     map[string][]bugcrowd.Announcement // by program code
	errs     map[string]error                   // by program code
	feed     []bugcrowd.Announcement
	feedErr  error
	session  [3]string // token, status, detail
	now      time.Time

	read      []string // programs read, in order
	feedReads int
	bell      []db.Notification
	discord   []string
}

func bcToken() string { return strings.Repeat("k", 10) + ":" + strings.Repeat("x", 20) }

func newFakeAnnouncements(t *testing.T) *fakeAnnouncements {
	t.Helper()
	dbtest.Open(t)
	f := &fakeAnnouncements{
		accounts: []accounts.Account{{ID: 1, Label: "main", Token: bcToken()}},
		engs:     []bugcrowd.Engagement{{ID: "e1", Code: "acme", Name: "Acme", LastUpdatedAt: "1"}, {ID: "e2", Code: "beta", Name: "Beta", LastUpdatedAt: "1"}},
		rows:     map[string][]bugcrowd.Announcement{}, errs: map[string]error{},
		session: [3]string{"s1", "valid", ""},
		now:     time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
	}
	oNow, oAcc, oSes, oEng, oRead, oFeed, oBell, oDis := announcementsNow, announcementsAccounts, announcementsSession, announcementsBCEngs,
		announcementsBCRead, announcementsBCFeed, announcementsBell, announcementsDiscord
	announcementsNow = func() time.Time { return f.now }
	announcementsAccounts = func(string) []accounts.Account { return f.accounts }
	announcementsSession = func(accounts.Account, bool) (string, string, string) { return f.session[0], f.session[1], f.session[2] }
	announcementsBCEngs = func(string) ([]bugcrowd.Engagement, error) { return f.engs, f.errs["list"] }
	announcementsBCRead = func(_ string, e bugcrowd.Engagement) ([]bugcrowd.Announcement, error) {
		f.read = append(f.read, e.Code)
		return f.rows[e.Code], f.errs[e.Code]
	}
	announcementsBCFeed = func(_ string, pages int) ([]bugcrowd.Announcement, error) {
		if pages != 2 {
			t.Errorf("feed pages = %d, want 2", pages)
		}
		f.feedReads++
		return f.feed, f.feedErr
	}
	announcementsBell = func(n db.Notification) error { f.bell = append(f.bell, n); return nil }
	announcementsDiscord = func(m string) { f.discord = append(f.discord, m) }
	reset := func() {
		announcementsMu.Lock()
		announcementsState, announcementsOrder, announcementsRunErr = map[string]announcementsAccountState{}, nil, ""
		announcementsFailed = map[string]time.Time{}
		announcementsMu.Unlock()
	}
	reset()
	t.Cleanup(func() {
		announcementsNow, announcementsAccounts, announcementsSession, announcementsBCEngs, announcementsBCRead, announcementsBCFeed, announcementsBell, announcementsDiscord =
			oNow, oAcc, oSes, oEng, oRead, oFeed, oBell, oDis
		reset()
	})
	return f
}

func (f *fakeAnnouncements) post(code, id, title string, at time.Time) bugcrowd.Announcement {
	a := bugcrowd.Announcement{ID: id, Title: title, Body: "body of " + title, PublishedAt: at, ProgramCode: code, ProgramName: strings.ToUpper(code[:1]) + code[1:],
		URL: "https://bugcrowd.com/engagements/" + code}
	f.rows[code] = append(f.rows[code], a)
	return a
}

// run advances the clock and syncs, forgetting what was read and told before.
func (f *fakeAnnouncements) run(t *testing.T, after time.Duration) announcementsAccountState {
	t.Helper()
	f.now = f.now.Add(after)
	f.read, f.bell, f.discord = nil, nil, nil
	if !runAnnouncementsSync() {
		t.Fatal("the sync did not run")
	}
	announcementsMu.Lock()
	defer announcementsMu.Unlock()
	if len(announcementsOrder) == 0 {
		return announcementsAccountState{}
	}
	return announcementsState[announcementsOrder[0]]
}

func announcementTotal(t *testing.T) int {
	t.Helper()
	_, n, err := db.ListAnnouncements(db.AnnouncementFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAnnouncementsQuickAndDailySync(t *testing.T) {
	f := newFakeAnnouncements(t)
	f.post("acme", "a1", "Hello", f.now.Add(-time.Hour))
	if st := f.run(t, 0); st.Error != "" || st.Checked != 2 || st.Added != 1 || st.Programs != 2 {
		t.Fatalf("first sync = %+v", st)
	}
	if len(f.bell)+len(f.discord) != 0 {
		t.Fatalf("the first sync announced %v %v", f.bell, f.discord)
	}

	// Half an hour later only the program with announcements is read again.
	f.post("acme", "a2", "More [scope](https://x.example)", f.now)
	f.run(t, 30*time.Minute)
	if got := strings.Join(f.read, ","); got != "acme" {
		t.Errorf("quick sync read %q", got)
	}
	if len(f.bell) != 1 || f.bell[0].Title != "Acme: More [scope](https://x.example)" || f.bell[0].Link != "/announcements" || len(f.discord) != 1 ||
		strings.Contains(f.discord[0], "](") {
		t.Errorf("one new announcement: bell %+v, discord %q", f.bell, f.discord)
	}

	// Pressing Sync right after reads nothing twice, and nothing is told twice.
	f.run(t, time.Minute)
	if len(f.read)+len(f.bell) != 0 {
		t.Errorf("read %v, told %v again", f.read, f.bell)
	}

	// A program whose own data changed is read, however long ago it posted.
	f.engs[1].LastUpdatedAt = "2"
	f.post("beta", "b1", "Beta news", f.now.Add(-100*time.Hour))
	f.run(t, time.Minute)
	if strings.Join(f.read, ",") != "beta" || len(f.bell) != 1 {
		t.Errorf("changed program: read %v, bell %+v", f.read, f.bell)
	}

	// After a day everything is read. A program new to the account does not
	// bring its old announcements as news, only the recent one.
	f.engs = append(f.engs, bugcrowd.Engagement{ID: "e3", Code: "gamma"}, bugcrowd.Engagement{ID: "e4", Code: "delta"})
	f.post("gamma", "g1", "Old", f.now.Add(-900*time.Hour))
	f.post("gamma", "g2", "Launch", f.now.Add(23*time.Hour))
	f.run(t, 25*time.Hour)
	if strings.Join(f.read, ",") != "acme,beta,gamma,delta" || len(f.bell) != 1 || !strings.Contains(f.bell[0].Title, "Launch") {
		t.Errorf("daily sync: read %v, bell %+v", f.read, f.bell)
	}

	// More than five at once share one notification and one message.
	for i := 0; i < 12; i++ {
		f.post("acme", fmt.Sprint("m", i), fmt.Sprint("Many ", i), f.now)
	}
	f.run(t, time.Hour)
	if len(f.bell) != 1 || f.bell[0].Title != "12 new program announcements" || len(f.discord) != 1 || !strings.Contains(f.discord[0], "and 2 more") {
		t.Errorf("grouped: bell %+v, discord %q", f.bell, f.discord)
	}
}

// A first sync that a restart cuts short is finished quietly by the next one.
func TestAnnouncementsInterruptedFirstSyncStaysQuiet(t *testing.T) {
	f := newFakeAnnouncements(t)
	f.post("acme", "a1", "One", f.now)
	f.post("beta", "b1", "Two", f.now)
	f.errs["beta"] = &bugcrowd.APIError{Status: 401, Code: "token_revoked"}
	if st := f.run(t, 0); !strings.Contains(st.Error, "revoked") || st.Checked != 1 {
		t.Errorf("revoked token = %+v", st)
	}
	delete(f.errs, "beta")
	if st := f.run(t, time.Minute); st.Error != "" || strings.Join(f.read, ",") != "beta" || len(f.bell) != 0 || announcementTotal(t) != 2 {
		t.Errorf("resumed: %+v, read %v, bell %v", st, f.read, f.bell)
	}
}

func TestAnnouncementsErrors(t *testing.T) {
	f := newFakeAnnouncements(t)
	f.engs = nil
	for i := 0; i < 10; i++ {
		f.engs = append(f.engs, bugcrowd.Engagement{ID: fmt.Sprint(i), Code: fmt.Sprint("p", i)})
	}
	// One broken program does not stop the others; a missing list is not an error.
	f.errs["p2"], f.errs["p4"] = &bugcrowd.APIError{Status: 500, Code: "internal_server_error"}, &bugcrowd.APIError{Status: 404, Code: "not_found"}
	if st := f.run(t, 0); len(f.read) != 10 || st.Checked != 9 || !strings.Contains(st.Error, "1 of 10 programs") {
		t.Errorf("one failure: %+v, read %d", st, len(f.read))
	}
	// Only the broken one is due again.
	if st := f.run(t, time.Minute); strings.Join(f.read, ",") != "p2" || st.Error == "" {
		t.Errorf("retry: %+v, read %v", st, f.read)
	}
	// Bugcrowd down: give up after a few, and never show an address's query.
	for i := range f.engs {
		f.errs[f.engs[i].Code] = errors.New(`Get "https://hacker-api.example.com/v1?stateToken=secret": timeout`)
	}
	if st := f.run(t, 25*time.Hour); len(f.read) != 3 || strings.Contains(st.Error, "secret") || !strings.Contains(st.Error, "timeout") {
		t.Errorf("down: %+v, read %d", st, len(f.read))
	}
	// Three broken programs do not hide the others: those come first, and the
	// failed ones (p2 from the day before, then p0, p1, p3) take turns.
	for i := 3; i < 10; i++ {
		delete(f.errs, fmt.Sprint("p", i))
	}
	if f.run(t, 30*time.Minute); strings.Join(f.read, ",") != "p4,p5,p6,p7,p8,p9,p2,p0,p1" {
		t.Errorf("after an outage: read %v", f.read)
	}
	if f.run(t, 30*time.Minute); len(f.read) == 0 || f.read[0] != "p3" {
		t.Errorf("then: read %v, want p3 first", f.read)
	}
}

// A firewall page answers 403 for every program. That is not Bugcrowd saying
// there is nothing to read: the run stops, and what comes later is no news.
func TestAnnouncementsFirewallPage(t *testing.T) {
	f := newFakeAnnouncements(t)
	f.engs = nil
	blocked := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if blocked {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<html><title>Attention Required!</title></html>")
			return
		}
		fmt.Fprintf(w, `{"data":[{"id":"a-%s","attributes":{"title":"Old","body":"x","published_at":"2026-01-01T00:00:00Z"}}]}`, strings.Split(r.URL.Path, "/")[3])
	}))
	defer srv.Close()
	oldBases, oldPace := bugcrowd.APIBases, bugcrowd.APIPace
	bugcrowd.APIBases = []string{srv.URL}
	bugcrowd.APIPace = 0
	defer func() { bugcrowd.APIBases, bugcrowd.APIPace = oldBases, oldPace }()
	for i := 0; i < 10; i++ {
		f.engs = append(f.engs, bugcrowd.Engagement{ID: fmt.Sprint("e", i), Code: fmt.Sprint("p", i)})
	}
	announcementsBCRead = func(tok string, e bugcrowd.Engagement) ([]bugcrowd.Announcement, error) {
		f.read = append(f.read, e.Code)
		return bugcrowd.EngagementAnnouncements(tok, e)
	}
	if st := f.run(t, 0); len(f.read) != 1 || !strings.Contains(st.Error, "firewall") {
		t.Errorf("behind a firewall page: read %v, %+v", f.read, st)
	}
	blocked = false
	if st := f.run(t, 30*time.Minute); st.Error != "" || st.Checked != 10 || announcementTotal(t) != 10 || len(f.bell)+len(f.discord) != 0 {
		t.Errorf("after it: %+v, bell %+v", st, f.bell)
	}
}

// A program that refused its announcements for a while brings its old ones
// silently once it answers.
func TestAnnouncementsRefusedProgramOpensUp(t *testing.T) {
	f := newFakeAnnouncements(t)
	for i := 0; i < 8; i++ {
		f.post("beta", fmt.Sprint("b", i), fmt.Sprint("Old ", i), f.now.Add(-time.Duration(100+i)*time.Hour))
	}
	rows := f.rows["beta"]
	f.rows["beta"], f.errs["beta"] = nil, &bugcrowd.APIError{Status: 403, Code: "forbidden", Detail: "no access"}
	f.run(t, 0)
	delete(f.errs, "beta")
	f.rows["beta"] = rows
	f.post("beta", "b9", "News", f.now.Add(24*time.Hour))
	if f.run(t, 25*time.Hour); len(f.bell) != 1 || !strings.Contains(f.bell[0].Title, "News") || announcementTotal(t) != 9 {
		t.Errorf("bell %+v, %d rows; want only the new one told", f.bell, announcementTotal(t))
	}
}

func TestAnnouncementsSessionFeedLimits(t *testing.T) {
	f := newFakeAnnouncements(t)
	at := f.now.Add(-time.Hour)
	shared := f.post("acme", "uuid-1", "Hello", at)
	shared.ID = "501" // the feed's own id for it
	f.feed = []bugcrowd.Announcement{shared, {ID: "502", Title: "Private", ProgramCode: "secretive", ProgramName: "Secretive", PublishedAt: at}}

	// With a token the session feed is never used.
	f.run(t, 0)
	if f.feedReads != 0 {
		t.Fatalf("the feed was read for an account with a token")
	}
	f.accounts = append(f.accounts, accounts.Account{ID: 2, Label: "second", Email: "me@example.com", Password: "pw"})
	f.run(t, 30*time.Minute)
	if f.feedReads != 1 || announcementTotal(t) != 2 || len(f.bell) != 0 {
		t.Errorf("first feed read: %d reads, %d rows, bell %v; want 1, 2 (one row for the shared one), none", f.feedReads, announcementTotal(t), f.bell)
	}
	// Not again within the hour, even after a restart.
	f.run(t, 30*time.Minute)
	announcementsMu.Lock()
	announcementsState = map[string]announcementsAccountState{}
	announcementsMu.Unlock()
	f.run(t, 29*time.Minute)
	if f.feedReads != 1 {
		t.Errorf("the feed was read %d times within an hour", f.feedReads)
	}
	f.feed = append(f.feed, bugcrowd.Announcement{ID: "503", Title: "News", ProgramCode: "secretive", ProgramName: "Secretive", PublishedAt: f.now},
		bugcrowd.Announcement{ID: "3", Title: "Slid in", ProgramCode: "secretive", PublishedAt: f.now.Add(-900 * time.Hour)})
	f.run(t, 2*time.Minute)
	if f.feedReads != 2 || len(f.bell) != 1 || !strings.Contains(f.bell[0].Title, "News") {
		t.Errorf("next hour: %d reads, bell %+v", f.feedReads, f.bell)
	}

	// A refused session counts as a try too.
	f.accounts = f.accounts[1:]
	f.session = [3]string{"s1", "blocked", "Bugcrowd WAF/IP block"}
	if st := f.run(t, 2*time.Hour); f.feedReads != 2 || st.Error != "Bugcrowd WAF/IP block" || st.NextAt != f.now.Unix()+3600 {
		t.Errorf("blocked: %d reads, %+v", f.feedReads, st)
	}
	f.session = [3]string{"s1", "valid", ""}
	if st := f.run(t, 30*time.Minute); f.feedReads != 2 || st.Error == "" {
		t.Errorf("after a blocked try: %d reads, %+v; want the wait kept and the error shown", f.feedReads, st)
	}
	f.feedErr = bugcrowd.ErrWAF
	if st := f.run(t, time.Hour); !strings.Contains(st.Error, "WAF") {
		t.Errorf("feed refused: %+v", st)
	}
}

// The timer's loop must live through a crash while telling people about news.
func TestAnnouncementsSyncSurvivesACrash(t *testing.T) {
	f := newFakeAnnouncements(t)
	f.run(t, 0)
	f.rows["acme"] = []bugcrowd.Announcement{f.post("acme", "a1", "News", f.now)}
	f.engs[0].LastUpdatedAt = "2"
	announcementsBell = func(db.Notification) error { panic("bell") }
	f.now = f.now.Add(2 * announcementsEvery)
	if !runAnnouncementsSync() || announcementsRunning.Load() {
		t.Fatal("the sync did not run to its end")
	}
	announcementsMu.Lock()
	defer announcementsMu.Unlock()
	if announcementsRunErr == "" {
		t.Error("the page must say that the sync failed")
	}
}

func TestAnnouncementsSyncDoesNotOverlap(t *testing.T) {
	f := newFakeAnnouncements(t)
	announcementsRunning.Store(true)
	if runAnnouncementsSync() || len(f.read) != 0 {
		t.Error("a second sync ran beside the first")
	}
	announcementsRunning.Store(false)
	// A panic ends the run, not the feature.
	announcementsBCEngs = func(string) ([]bugcrowd.Engagement, error) { panic("boom") }
	if !runAnnouncementsSync() || announcementsRunning.Load() {
		t.Error("a panic left the sync marked as running")
	}
}

func TestAnnouncementsAPI(t *testing.T) {
	f := newFakeAnnouncements(t)
	f.post("acme", "a1", "First", f.now.Add(-2*time.Hour))
	f.post("beta", "b1", "Second", f.now.Add(-time.Hour))
	gin.SetMode(gin.TestMode)
	user := "alice"
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", "member"); c.Set("auth_sub", user) })
	registerAnnouncementRoutes(r.Group("/api"))
	call := func(method, path, body string, want int, out any) {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		if w.Code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, w.Code, w.Body, want)
		}
		if out != nil {
			decodeJSON(t, w.Body.Bytes(), out)
		}
	}
	type list struct {
		Items         []db.Announcement
		Total, Unread int
		Programs      []db.AnnouncementProgram
		Newest        int64
	}
	var l list
	call("GET", "/api/announcements", "", 200, &l)
	if l.Items == nil || l.Programs == nil || l.Total != 0 {
		t.Errorf("empty = %+v, want empty lists", l)
	}

	var started struct{ Started, Syncing bool }
	call("POST", "/api/announcements/sync", "", http.StatusAccepted, &started)
	if !started.Started {
		t.Error("sync not started")
	}
	for i := 0; i < 200 && announcementsRunning.Load(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	announcementsRunning.Store(true)
	call("POST", "/api/announcements/sync", "", http.StatusAccepted, &started)
	announcementsRunning.Store(false)
	if started.Started {
		t.Error("a sync started beside a running one")
	}
	var status struct {
		Accounts   []announcementsAccountState
		LastSync   int64 `json:"last_sync"`
		Syncing    bool
		HasAccount bool `json:"has_account"`
	}
	call("GET", "/api/announcements/status", "", 200, &status)
	if len(status.Accounts) != 1 || status.Accounts[0].Account != "main" || status.LastSync != f.now.Unix() || status.Syncing || !status.HasAccount {
		t.Errorf("status = %+v", status)
	}

	// What the first sync finds is history: nobody has to read it.
	l = list{}
	call("GET", "/api/announcements", "", 200, &l)
	if l.Total != 2 || !l.Items[0].Read || !l.Items[1].Read || l.Unread != 0 {
		t.Errorf("after the first sync = %+v", l)
	}
	f.post("acme", "a2", "Third", f.now.Add(time.Hour))
	f.post("beta", "b2", "Fourth", f.now.Add(2*time.Hour))
	f.run(t, 25*time.Hour)

	l = list{}
	call("GET", "/api/announcements?platform=bugcrowd&program=acme&q=third", "", 200, &l)
	if l.Total != 1 || l.Items[0].Title != "Third" || l.Items[0].Read || l.Unread != 2 || len(l.Programs) != 2 {
		t.Errorf("filtered = %+v", l)
	}
	call("POST", "/api/announcements/read", `{}`, 400, nil)
	call("POST", "/api/announcements/read", `nope`, 400, nil)
	call("POST", "/api/announcements/read", fmt.Sprintf(`{"ids":[%d]}`, l.Items[0].ID), 200, &l)
	if l.Unread != 1 {
		t.Errorf("unread after one = %d", l.Unread)
	}
	l = list{}
	call("GET", "/api/announcements?unread=1&limit=9999&offset=-4", "", 200, &l)
	if l.Total != 1 || l.Items[0].Title != "Fourth" {
		t.Errorf("unread = %+v", l)
	}
	fourth := l.Items[0].ID
	if l.Newest < fourth {
		t.Errorf("newest = %d, want at least %d", l.Newest, fourth)
	}
	call("POST", "/api/announcements/read", fmt.Sprintf(`{"all":true,"up_to":%d}`, fourth-1), 200, &l)
	if l.Unread != 1 {
		t.Errorf("unread = %d, want the one that came after the page was loaded", l.Unread)
	}
	call("POST", "/api/announcements/read", `{"all":true}`, 200, &l)
	if l.Unread != 0 {
		t.Errorf("unread after all = %d", l.Unread)
	}
	user = "bob"
	call("GET", "/api/announcements", "", 200, &l)
	if l.Unread != 2 {
		t.Errorf("bob's unread = %d, want his own 2", l.Unread)
	}
}

// Members may use every announcements route, and nobody without a login.
func TestAnnouncementsRoles(t *testing.T) {
	for _, r := range [][2]string{{"GET", "/api/announcements"}, {"POST", "/api/announcements/read"}, {"POST", "/api/announcements/sync"}, {"GET", "/api/announcements/status"}} {
		if memberAdminOnlyPath(r[0], r[1]) {
			t.Errorf("%s %s is closed to members", r[0], r[1])
		}
	}
	setupUsersTestDB(t)
	mustCreateUser(t, "mbr", "mbr-pass-12", roleMember)
	tok, _ := issueLocalJWTWithRole("mbr", roleMember)
	r := gin.New()
	registerAnnouncementRoutes(r.Group("/api", supabaseJWTAuth()))
	if w := req(t, r, "GET", "/api/announcements", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("without a login = %d", w.Code)
	}
	if w := req(t, r, "GET", "/api/announcements", tok, nil); w.Code != 200 {
		t.Errorf("member = %d %s", w.Code, w.Body)
	}
}
