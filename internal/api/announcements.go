package api

// Program announcements: what the bug bounty platforms tell researchers about
// their programs (today Bugcrowd's bugcrowd.com/dashboard/announcements), read
// with the accounts in Settings. Every 30 minutes the programs that changed or
// had announcements before are read again, and each program at least once a
// day. An account without an API token only has its session, which Bugcrowd
// watches for automated use: its dashboard feed is read at most once an hour,
// two pages at most. The first sync of an account only fills the table; later
// a new announcement gets one bell notification and one Discord message.

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	announcementsFeedPages = 2
	announcementsGroupOver = 5              // more new ones than this at once share one notification
	announcementsFresh     = 48 * time.Hour // on a program never read before, only this recent counts as news
	announcementsMaxErrors = 3              // unreadable programs in a row before an account's run stops

	// Marks the stored check of a program that refused its announcements. What it
	// shows later was not seen before, but is not news either.
	announcementsRefused = "refused "
)

// Seams for tests.
var (
	announcementsEvery     = 30 * time.Minute
	announcementsSweep     = 24 * time.Hour
	announcementsRecheck   = 5 * time.Minute // a program read this recently is not read again
	announcementsFeedEvery = time.Hour
	announcementsNow       = time.Now
	announcementsAccounts  = accounts.For
	announcementsSession   = accounts.BugcrowdSession
	announcementsBCEngs    = bugcrowd.ListEngagements
	announcementsBCRead    = bugcrowd.EngagementAnnouncements
	announcementsBCFeed    = bugcrowd.DashboardAnnouncements
	announcementsBell      = db.CreateNotification
	announcementsDiscord   = func(msg string) {
		if !utils.DiscordConfigured("announcements") {
			return
		}
		// The error can carry the webhook's address, so it is not logged.
		if utils.DiscordText("announcements", msg) != nil {
			log.Printf("[announcements] the Discord message could not be sent")
		}
	}
)

// announcementsAccountState is how the last sync of one account went.
type announcementsAccountState struct {
	Platform string `json:"platform"`
	Account  string `json:"account"`
	Source   string `json:"source"`             // api | session
	Programs int    `json:"programs,omitempty"` // programs the account sees (api)
	Due      int    `json:"due,omitempty"`      // programs to read in this run (api)
	Checked  int    `json:"checked,omitempty"`  // of those, read so far
	Added    int    `json:"added"`
	Error    string `json:"error,omitempty"`
	At       int64  `json:"at,omitempty"`
	NextAt   int64  `json:"next_at,omitempty"` // earliest next read (session)
}

var (
	announcementsRunning atomic.Bool
	announcementsMu      sync.Mutex
	announcementsState   = map[string]announcementsAccountState{}
	announcementsOrder   []string // the current accounts' keys
	announcementsRunErr  string   // a failure that belongs to no account

	// Programs whose last read failed, and when: read last and in turns, so that
	// a few broken ones never keep a run from reaching the others. Only the
	// running sync uses it.
	announcementsFailed = map[string]time.Time{}
)

// StartAnnouncementsSync fetches new program announcements in the background:
// shortly after boot and then every announcementsEvery. Each program is saved
// as it is read, so a restart in the middle only leaves the rest for later.
func StartAnnouncementsSync() {
	go func() {
		defer utils.RecoverPanic("announcements-sync:loop")
		time.Sleep(4 * time.Minute)
		runAnnouncementsSync()
		t := time.NewTicker(announcementsEvery)
		defer t.Stop()
		for range t.C {
			runAnnouncementsSync()
		}
	}()
}

// runAnnouncementsSync syncs once; false if a sync was already running.
func runAnnouncementsSync() bool {
	if !announcementsRunning.CompareAndSwap(false, true) {
		return false
	}
	announcementsSync()
	return true
}

// announcementsSync does one run. The caller has set announcementsRunning.
func announcementsSync() {
	defer announcementsRunning.Store(false)
	runErr := ""
	if !utils.GuardedRun("announcements-sync:bc", syncBCAnnouncements) {
		runErr = "the sync stopped on an internal error"
	}
	err := errors.New("internal error")
	utils.GuardedRun("announcements-sync:notify", func() { err = announceAnnouncements() })
	if err != nil {
		log.Printf("[announcements] notify: %v", err)
		runErr = "new announcements could not be notified"
	}
	if err := db.SetAnnouncementState("last_sync", announcementsNow().UTC().Unix()); err != nil {
		runErr = announcementsDBError(err)
	}
	announcementsMu.Lock()
	announcementsRunErr = runErr
	announcementsMu.Unlock()
}

func setAnnouncementsState(key string, st announcementsAccountState) {
	announcementsMu.Lock()
	announcementsState[key] = st
	announcementsMu.Unlock()
}

// syncBCAnnouncements reads every Bugcrowd account: the ones with an API token
// first, so that what they already stored is not news from a session's feed.
func syncBCAnnouncements() {
	type job struct {
		key string
		a   accounts.Account
	}
	var api, session []job
	seen := map[string]bool{}
	for _, a := range announcementsAccounts("bc") {
		id := a.Token
		if !bugcrowd.IsAPIToken(a.Token) && a.Email != "" {
			id = strings.ToLower(a.Email)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		j := job{key: "bc:label:" + a.Label, a: a}
		if a.ID > 0 {
			j.key = "bc:id:" + strconv.FormatInt(a.ID, 10)
		}
		if bugcrowd.IsAPIToken(a.Token) {
			j.key += ":api"
			api = append(api, j)
		} else {
			j.key += ":session"
			session = append(session, j)
		}
	}
	keep := map[string]announcementsAccountState{}
	var order []string
	announcementsMu.Lock()
	for i, j := range append(append([]job(nil), api...), session...) {
		st, ok := announcementsState[j.key]
		if !ok {
			st = announcementsAccountState{Platform: "bc", Source: "api"}
			if i >= len(api) {
				st.Source = "session"
			}
		}
		st.Account = j.a.Label
		keep[j.key] = st
		order = append(order, j.key)
	}
	announcementsState, announcementsOrder = keep, order
	announcementsMu.Unlock()

	done := map[string]bool{} // programs read in this run, by any account
	for _, j := range api {
		syncBCAnnouncementsAPI(j.key, j.a, done)
	}
	for _, j := range session {
		syncBCAnnouncementsFeed(j.key, j.a)
	}
}

// syncBCAnnouncementsAPI reads the due programs of an account with an API
// token: first the ones that changed or had announcements before, then the
// ones not read for a day.
func syncBCAnnouncementsAPI(key string, a accounts.Account, done map[string]bool) {
	st := announcementsAccountState{Platform: "bc", Account: a.Label, Source: "api", At: announcementsNow().UTC().Unix()}
	defer func() { setAnnouncementsState(key, st) }()
	fail := func(err error) {
		log.Printf("[announcements] bugcrowd %q: %s", a.Label, announcementsErrText(err))
		st.Error = announcementsErrText(err)
	}
	filled, err := db.AnnouncementState("filled:" + key)
	if err != nil {
		st.Error = announcementsDBError(err)
		return
	}
	checks, err := db.AnnouncementChecks("bc")
	if err != nil {
		st.Error = announcementsDBError(err)
		return
	}
	programs, err := db.ListAnnouncementPrograms()
	if err != nil {
		st.Error = announcementsDBError(err)
		return
	}
	had := map[string]bool{}
	for _, p := range programs {
		if p.Platform == "bc" {
			had[p.Program] = true
		}
	}
	engs, listErr := announcementsBCEngs(a.Token)
	if listErr != nil {
		fail(listErr)
	}
	st.Programs = len(engs)
	var first, rest, failed []bugcrowd.Engagement
	for _, e := range engs {
		k, known := checks[e.Code]
		ago := announcementsNow().Sub(time.Unix(k.CheckedAt, 0))
		switch {
		case done[e.Code]:
		case !announcementsFailed[e.Code].IsZero():
			failed = append(failed, e)
		case known && (strings.TrimPrefix(k.ProgramUpdated, announcementsRefused) != e.LastUpdatedAt || (had[e.Code] && ago >= announcementsRecheck)):
			first = append(first, e)
		case !known || ago >= announcementsSweep:
			rest = append(rest, e)
		}
	}
	sort.SliceStable(failed, func(i, j int) bool {
		return announcementsFailed[failed[i].Code].Before(announcementsFailed[failed[j].Code])
	})
	due := append(append(first, rest...), failed...)
	st.Due = len(due)

	unread, inARow := 0, 0
	var lastErr error
	for _, e := range due {
		setAnnouncementsState(key, st) // progress, for the page
		last, known := checks[e.Code]
		known = known && !strings.HasPrefix(last.ProgramUpdated, announcementsRefused)
		rows, err := announcementsBCRead(a.Token, e)
		var ae *bugcrowd.APIError
		refused := errors.As(err, &ae) && (ae.Status == http.StatusForbidden || ae.Status == http.StatusNotFound)
		if err != nil && announcementsStop(err) {
			fail(err)
			return
		}
		quiet := func(at time.Time) bool {
			return !known && (filled == 0 || announcementsNow().Sub(at) > announcementsFresh)
		}
		added, serr := db.SaveAnnouncements(bcAnnouncements(rows, quiet))
		st.Added += added
		if serr == nil && (err == nil || refused) {
			updated := e.LastUpdatedAt
			if refused {
				updated = announcementsRefused + updated
			}
			serr = db.SetAnnouncementCheck("bc", e.Code, db.AnnouncementCheck{ProgramUpdated: updated, CheckedAt: announcementsNow().UTC().Unix()})
		}
		if serr != nil {
			st.Error = announcementsDBError(serr)
			return
		}
		if err == nil || refused {
			done[e.Code] = true
			delete(announcementsFailed, e.Code)
		} else {
			announcementsFailed[e.Code] = announcementsNow()
		}
		if err == nil {
			st.Checked++
			inARow = 0
			continue
		}
		if refused && ae.Status == http.StatusNotFound { // nothing published there
			st.Checked++
			inARow = 0
			continue
		}
		unread++
		inARow++
		lastErr = err
		if inARow >= announcementsMaxErrors && !refused {
			fail(fmt.Errorf("stopped after %d programs in a row could not be read: %w", inARow, err))
			return
		}
	}
	if listErr != nil {
		return
	}
	if unread > 0 {
		fail(fmt.Errorf("%d of %d programs could not be read: %w", unread, len(due), lastErr))
	}
	if err := db.SetAnnouncementState("filled:"+key, 1); err != nil {
		st.Error = announcementsDBError(err)
	}
}

// announcementsStop: the error is about the token or the network, not about
// one program.
func announcementsStop(err error) bool {
	var ae *bugcrowd.APIError
	if !errors.As(err, &ae) {
		return false
	}
	switch ae.Code {
	case "invalid_token", "token_revoked", "token_expired", "insufficient_scope", "hacker_api_disabled", "identity_not_verified", "user_banned", "rate_limited", "blocked":
		return true
	}
	return ae.Status == http.StatusUnauthorized || ae.Status == http.StatusTooManyRequests
}

// syncBCAnnouncementsFeed reads the dashboard feed of an account that only has
// a session. The time of the try is stored first, so neither a failure nor a
// restart brings the next one closer than announcementsFeedEvery.
func syncBCAnnouncementsFeed(key string, a accounts.Account) {
	now := announcementsNow().UTC()
	tried, err := db.AnnouncementState("tried:" + key)
	if err == nil && tried > 0 && now.Sub(time.Unix(tried, 0)) < announcementsFeedEvery {
		announcementsMu.Lock()
		st := announcementsState[key]
		st.At, st.NextAt = tried, tried+int64(announcementsFeedEvery/time.Second)
		announcementsState[key] = st
		announcementsMu.Unlock()
		return
	}
	st := announcementsAccountState{Platform: "bc", Account: a.Label, Source: "session", At: now.Unix(),
		NextAt: now.Add(announcementsFeedEvery).Unix()}
	defer func() { setAnnouncementsState(key, st) }()
	fail := func(err error) {
		st.Error = announcementsErrText(err)
		log.Printf("[announcements] bugcrowd %q: %s", a.Label, st.Error)
	}
	if err == nil {
		err = db.SetAnnouncementState("tried:"+key, now.Unix())
	}
	var read int64
	if err == nil {
		read, err = db.AnnouncementState("filled:" + key) // when the feed was last read
	}
	if err != nil {
		st.Error = announcementsDBError(err)
		return
	}
	session, status, detail := announcementsSession(a, false)
	if session == "" || (status != "valid" && status != "refreshed") {
		fail(errors.New(detail))
		return
	}
	rows, ferr := announcementsBCFeed(session, announcementsFeedPages)
	// An old announcement can slide into the two pages when others go away.
	quiet := func(at time.Time) bool {
		return read == 0 || (!at.IsZero() && at.Before(time.Unix(read, 0).Add(-announcementsFresh)))
	}
	st.Added, err = db.SaveAnnouncements(bcAnnouncements(rows, quiet))
	if err != nil {
		st.Error = announcementsDBError(err)
		return
	}
	if ferr != nil {
		fail(ferr)
		return
	}
	if err := db.SetAnnouncementState("filled:"+key, now.Unix()); err != nil {
		st.Error = announcementsDBError(err)
	}
}

func bcAnnouncements(rows []bugcrowd.Announcement, quiet func(published time.Time) bool) []db.Announcement {
	out := make([]db.Announcement, 0, len(rows))
	for _, r := range rows {
		a := db.Announcement{Platform: "bc", ExternalID: r.ID, ProgramHandle: r.ProgramCode, ProgramName: r.ProgramName,
			Title: r.Title, Body: r.Body, Author: r.Author, URL: r.URL, Quiet: quiet(r.PublishedAt)}
		if !r.PublishedAt.IsZero() {
			a.PublishedAt = r.PublishedAt.Unix()
		}
		out = append(out, a)
	}
	return out
}

var (
	urlQueryRE         = regexp.MustCompile(`(https?://[^\s"?#]+)[?#][^\s"]*`)
	announcementMarkup = strings.NewReplacer("<", "", ">", "", "`", "'", "[", "(", "]", ")")
)

// announcementsErrText is an error as the page shows it to every user. A
// sign-in address can carry a token in its query, which is cut off.
func announcementsErrText(err error) string {
	s := err.Error()
	var ae *bugcrowd.APIError
	if errors.As(err, &ae) {
		s = strings.Replace(s, ae.Error(), bugcrowd.APIErrorHint(ae), 1)
	}
	s = urlQueryRE.ReplaceAllString(s, "$1")
	if r := []rune(s); len(r) > 250 {
		s = string(r[:250]) + "…"
	}
	return s
}

// announcementsDBError logs a database error; its text (which can name the
// server) stays out of the page.
func announcementsDBError(err error) string {
	log.Printf("[announcements] database: %v", err)
	return "the announcements could not be saved"
}

// announceAnnouncements tells about the new announcements: one notification
// each, or one for all of them when there are more than announcementsGroupOver.
func announceAnnouncements() error {
	rows, err := db.PendingAnnouncements()
	if err != nil || len(rows) == 0 {
		return err
	}
	program := func(a db.Announcement) string {
		for _, s := range []string{a.ProgramName, a.ProgramHandle} {
			if s != "" {
				return s
			}
		}
		return submissionsPlatformNames[a.Platform]
	}
	send := func(batch []db.Announcement, title, body, msg string) error {
		if err := announcementsBell(db.Notification{Kind: "announcement", Title: title, Body: body, Link: "/announcements"}); err != nil {
			return err
		}
		ids := make([]int64, len(batch))
		for i, a := range batch {
			ids[i] = a.ID
		}
		if err := db.MarkAnnouncementsAnnounced(ids); err != nil {
			return err
		}
		announcementsDiscord(msg)
		return nil
	}
	line := func(a db.Announcement) string { // titles are other people's text
		s := fmt.Sprintf("**%s** %s", announcementMarkup.Replace(program(a)), announcementMarkup.Replace(a.Title))
		if a.URL != "" {
			s += " <" + a.URL + ">"
		}
		return s
	}
	if len(rows) <= announcementsGroupOver {
		for _, a := range rows {
			if err := send([]db.Announcement{a}, program(a)+": "+a.Title, truncateAnnouncement(a.Body, 200), "[ANNOUNCEMENT] "+line(a)); err != nil {
				return err
			}
		}
		return nil
	}
	var names, lines []string
	seen := map[string]bool{}
	for _, a := range rows {
		if n := program(a); !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
		if len(lines) < 10 {
			lines = append(lines, "- "+line(a))
		}
	}
	if len(rows) > len(lines) {
		lines = append(lines, fmt.Sprintf("- and %d more", len(rows)-len(lines)))
	}
	title := fmt.Sprintf("%d new program announcements", len(rows))
	return send(rows, title, truncateAnnouncement(strings.Join(names, ", "), 200), "[ANNOUNCEMENT] "+title+"\n"+strings.Join(lines, "\n"))
}

func truncateAnnouncement(s string, n int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// ── API ──────────────────────────────────────────────────────────────────────

// registerAnnouncementRoutes serves the stored program announcements. Members
// may use all of it; read marks are each user's own.
func registerAnnouncementRoutes(g *gin.RouterGroup) {
	g.GET("/announcements", apiListAnnouncements)
	g.POST("/announcements/read", apiReadAnnouncements)
	g.POST("/announcements/sync", apiSyncAnnouncements)
	g.GET("/announcements/status", apiAnnouncementsStatus)
}

func announcementsFail(c *gin.Context, err error) {
	log.Printf("[announcements] %v", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "the announcements could not be read or saved"})
}

// GET /api/announcements?q=&platform=&program=&unread=1&limit=50&offset=0
func apiListAnnouncements(c *gin.Context) {
	f := db.AnnouncementFilter{
		User:     strings.TrimSpace(c.GetString("auth_sub")),
		Platform: strings.TrimSpace(c.Query("platform")),
		Program:  strings.TrimSpace(c.Query("program")),
		Query:    c.Query("q"),
		Unread:   c.Query("unread") == "1" || c.Query("unread") == "true",
	}
	if f.Platform != "" {
		f.Platform = accounts.Canonical(f.Platform)
	}
	f.Limit, _ = strconv.Atoi(c.DefaultQuery("limit", "50"))
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	f.Offset, _ = strconv.Atoi(c.Query("offset"))
	f.Offset = max(f.Offset, 0)
	newest, err := db.NewestAnnouncement() // before the list: "mark all read" must not cover what it does not show
	if err != nil {
		announcementsFail(c, err)
		return
	}
	items, total, err := db.ListAnnouncements(f)
	if err != nil {
		announcementsFail(c, err)
		return
	}
	unread, err := db.CountUnreadAnnouncements(f.User)
	if err != nil {
		announcementsFail(c, err)
		return
	}
	programs, err := db.ListAnnouncementPrograms()
	if err != nil {
		announcementsFail(c, err)
		return
	}
	if items == nil {
		items = []db.Announcement{}
	}
	if programs == nil {
		programs = []db.AnnouncementProgram{}
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total, "unread": unread, "limit": f.Limit, "offset": f.Offset, "programs": programs, "newest": newest})
}

// POST /api/announcements/read {"ids": [1, 2]} | {"all": true, "up_to": 7}
// up_to is the list's "newest"; without it all means every one.
func apiReadAnnouncements(c *gin.Context) {
	var b struct {
		IDs  []int64 `json:"ids"`
		All  bool    `json:"all"`
		UpTo int64   `json:"up_to"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if !b.All && (len(b.IDs) == 0 || len(b.IDs) > 200) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ids (1 to 200) or all required"})
		return
	}
	user := strings.TrimSpace(c.GetString("auth_sub"))
	if err := db.MarkAnnouncementsRead(user, b.IDs, b.All, b.UpTo); err != nil {
		announcementsFail(c, err)
		return
	}
	unread, err := db.CountUnreadAnnouncements(user)
	if err != nil {
		announcementsFail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"unread": unread})
}

// apiSyncAnnouncements starts a sync now (in the background). It keeps to the
// same limits as the timer's.
func apiSyncAnnouncements(c *gin.Context) {
	started := announcementsRunning.CompareAndSwap(false, true)
	if started {
		go func() {
			defer utils.RecoverPanic("announcements-sync:manual")
			announcementsSync()
		}()
	}
	c.JSON(http.StatusAccepted, gin.H{"started": started, "syncing": true})
}

func apiAnnouncementsStatus(c *gin.Context) {
	last, err := db.AnnouncementState("last_sync")
	if err != nil {
		announcementsFail(c, err)
		return
	}
	announcementsMu.Lock()
	accts := make([]announcementsAccountState, 0, len(announcementsOrder))
	for _, k := range announcementsOrder {
		accts = append(accts, announcementsState[k])
	}
	runErr := announcementsRunErr
	announcementsMu.Unlock()
	c.JSON(http.StatusOK, gin.H{
		"accounts": accts, "last_sync": last, "syncing": announcementsRunning.Load(), "error": runErr,
		"has_account": len(announcementsAccounts("bc")) > 0, "every_minutes": int(announcementsEvery / time.Minute),
	})
}
