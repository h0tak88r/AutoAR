package api

import (
	"archive/zip"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"

	"github.com/h0tak88r/AutoAR/internal/browserlink"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// The operator's own browser, linked to one hunt with a code from the hunt's page, or from
// the New hunt form before there is a hunt (browser_link_plan.go). Its
// extension (internal/browserlink) sends the sign-in of a site, so that the agents can test
// as that user, and the traffic of a tab. A link can do that and nothing else, for its hunt
// and the hosts in its scope alone. The scope is what the engine's scope guard goes by.
// Values are stored sealed and shown to nobody but the hunt's agents.

const (
	browserLinkWait      = 20 * time.Second
	browserLinkConnected = 10 * time.Minute // seen since then: the browser is there
	browserLinkName      = 40
	browserSessionBody   = 256 << 10
	browserTrafficBody   = 32 << 20 // as the engine (artex/server/traffic_ingest.go)
	browserTrafficBatch  = 50
	browserHostsMax      = 200 // hosts in one request
	browserLinkPagePath  = "/browser-link"

	browserLinkGone = "This browser is not linked to an AutoAi run any more. Link it again with a new code from AutoAR."
)

// browserLinkExtensionAuth lets a valid MCP token fetch the extension, as /mcp accepts it.
// Everyone else signs in as usual.
func browserLinkExtensionAuth(auth gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		scheme, tok, _ := strings.Cut(c.GetHeader("Authorization"), " ")
		if strings.EqualFold(scheme, "Bearer") {
			if role, _, ok := mcpAuthenticate(strings.TrimSpace(tok)); ok {
				c.Set("auth_sub", "mcp")
				c.Set("auth_role", role)
				c.Next()
				return
			}
		}
		auth(c)
	}
}

func registerBrowserLinkRoutes(r *gin.Engine, auth gin.HandlerFunc) {
	g := r.Group("/api/hunt/engine/browser-links", auth)
	g.POST("", apiBrowserLinkCode)
	g.GET("", apiBrowserLinks)
	g.DELETE("/:id", apiBrowserLinkRemove)
	r.GET("/api/browser-link/extension", browserLinkExtensionAuth(auth), apiBrowserLinkExtension)
	r.GET(browserLinkPagePath, browserLinkPage)
	r.GET(browserLinkPagePath+"/:file", browserLinkPage)

	r.POST("/api/browser-link/claim", claimBrowserLink)
	l := r.Group("/api/browser-link", browserLinkOnly)
	l.GET("", browserLinkState)
	l.DELETE("", browserLinkDisconnect)
	l.PUT("/session", browserLinkSession)
	l.DELETE("/session", browserLinkForget)
	l.POST("/traffic", browserLinkTraffic)
	l.POST("/drive", browserLinkDrive)
	l.POST("/drive/done", browserLinkDriveDone)
	l.DELETE("/drive", browserLinkDriveOver)

	r.POST(huntengine.BrowserSessionsPath, huntEngineTokenOnly, huntBrowserSessions)
	r.POST(huntengine.BrowserDrivePath, huntEngineTokenOnly, huntBrowserDrive)
	r.POST(huntengine.SignInsPath+"/:do", huntEngineTokenOnly, huntSignIns)
}

// ── What the engine says ─────────────────────────────────────────────────────

// browserScope is a hunt as a linked browser sees it.
type browserScope struct {
	Name    string   `json:"name"`
	State   string   `json:"state"` // running | paused | over, and planned before it is started
	Created int64    `json:"created"`
	Sites   []string `json:"sites"`
	In      []bool   `json:"in"` // for each host asked for: in scope
}

func (s browserScope) hunt(task int64) gin.H {
	return gin.H{"id": task, "name": cmp.Or(s.Name, "AutoAi run "+strconv.FormatInt(task, 10))}
}

var errNoBrowserHunt = errors.New("the AutoAi run does not exist any more")

// askBrowserScope asks the engine about a hunt and which of the hosts are in its scope.
func askBrowserScope(ctx context.Context, task int64, hosts []string) (s browserScope, err error) {
	cl, err := huntengine.NewClient()
	if err != nil {
		return s, err
	}
	err = cl.JSON(ctx, http.MethodPost, "/api/autoar/browser-scope", gin.H{"task": task, "hosts": hosts}, &s)
	if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return s, errNoBrowserHunt
	}
	if err == nil && len(s.In) != len(hosts) {
		err = errors.New("the AutoAi engine did not answer for every host")
	}
	if s.Sites == nil {
		s.Sites = []string{}
	}
	return s, err
}

// noBrowserScope is the answer when the engine could not be asked.
func noBrowserScope(err error) *huntError {
	log.Printf("[browser-link] scope: %v", err)
	if errors.Is(err, huntengine.ErrOff) {
		return huntRefuse(http.StatusServiceUnavailable, "The AutoAi engine is not set up.")
	}
	return huntRefuse(http.StatusBadGateway, "The AutoAi engine does not answer right now.")
}

// ── For the hunt's page ──────────────────────────────────────────────────────

// browserLinkHunt is the hunt for a signed-in person. Whoever may add a credential to it may
// link a browser to it, so the engine is asked for its credentials as that person.
func browserLinkHunt(ctx context.Context, c *gin.Context, task int64) (s browserScope, herr *huntError) {
	cl, err := huntengine.NewClient()
	if err != nil {
		return s, noBrowserScope(err)
	}
	err = cl.JSONAs(ctx, firstNonEmptyStr(currentUsername(c), "admin"), huntRoleOf(c), http.MethodGet, fmt.Sprintf("/api/tasks/%d/credentials", task), nil, nil)
	if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) {
		switch ae.Status {
		case http.StatusNotFound:
			return s, huntRefuse(http.StatusNotFound, "This AutoAi run does not exist.")
		case http.StatusForbidden:
			return s, huntRefuse(http.StatusForbidden, "You may not link a browser to this AutoAi run.")
		}
	}
	if err == nil {
		s, err = askBrowserScope(ctx, task, nil)
	}
	if errors.Is(err, errNoBrowserHunt) {
		return s, huntRefuse(http.StatusNotFound, "This AutoAi run does not exist.")
	}
	if err != nil {
		return s, noBrowserScope(err)
	}
	return s, nil
}

func auditBrowserLink(actor string, task int64, action, detail string) {
	hunt := "hunt " + strconv.FormatInt(task, 10)
	if task < 0 {
		hunt = "new AutoAi run"
	}
	auditActor(actor, "hunt.browser."+action, hunt, detail)
}

// browserLinkDBError answers for a database that failed. Its text goes to the log.
func browserLinkDBError(c *gin.Context, err error) {
	log.Printf("[browser-link] %v", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not read or save the link."})
}

// apiBrowserLinkCode makes a code for a hunt.
func apiBrowserLinkCode(c *gin.Context) {
	var in struct {
		Task     int64  `json:"task"`
		Platform string `json:"platform"` // and the handle, for a hunt that is not started
		Handle   string `json:"handle"`
		Name     string `json:"name"` // of the account, for the link to the page
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<12)
	if err := c.ShouldBindJSON(&in); err != nil || in.Task <= 0 && in.Handle == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Name the AutoAi run."})
		return
	}
	name := hitText(in.Name)
	if utf8.RuneCountInString(name) > browserLinkName {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("The name of the account can have %d characters at most.", browserLinkName)})
		return
	}
	if _, err := huntengine.Keys(); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "A browser cannot be linked: sign-ins are stored encrypted, and that needs " + huntengine.SecretEnv + " with at least 32 characters in AutoAR's environment."})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), browserLinkWait)
	defer cancel()
	var s browserScope
	var herr *huntError
	hunt := db.BrowserHunt{Task: in.Task}
	if in.Task > 0 {
		s, herr = browserLinkHunt(ctx, c, in.Task)
		hunt.Created = s.Created
	} else {
		hunt, s, herr = planBrowserHunt(browserPlanOf(c, in.Platform, in.Handle))
	}
	if herr == nil {
		switch {
		case s.State == "over":
			herr = huntRefuse(http.StatusConflict, "This AutoAi run is over.")
		case len(s.Sites) == 0:
			herr = huntRefuse(http.StatusConflict, "This AutoAi run has no scope, so AutoAR cannot tell which sites a browser may send.")
		}
	}
	if herr != nil {
		huntAnswer(c, 0, nil, herr)
		return
	}
	links, err := db.BrowserLinksOf(hunt, time.Now())
	if err != nil {
		browserLinkDBError(c, err)
		return
	}
	if len(links) >= db.BrowserLinksMax {
		c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("This AutoAi run has %d linked browsers. Remove one first.", db.BrowserLinksMax)})
		return
	}
	who := firstNonEmptyStr(currentUsername(c), "admin")
	code, expires, err := db.NewBrowserLinkCode(hunt, who, time.Now())
	if err != nil {
		browserLinkDBError(c, err)
		return
	}
	auditBrowserLink(who, hunt.Task, "code", "")
	c.Header("Cache-Control", "no-store")
	name = cmp.Or(name, freeBrowserName(links))
	c.JSON(http.StatusCreated, gin.H{"code": code, "expires_at": expires.UTC().Format(time.RFC3339), "name": name,
		"path": fmt.Sprintf("%s#browser-link=%s&name=%s&until=%d", browserLinkPagePath, code, url.QueryEscape(name), expires.Unix())})
}

// freeBrowserName is a name for the next account of a hunt: attacker, victim, account 3.
func freeBrowserName(links []db.BrowserLink) string {
	names := []string{"attacker", "victim"}
	for i := 0; ; i++ {
		if i >= len(names) {
			names = append(names, fmt.Sprintf("account %d", i+1))
		}
		if !slices.ContainsFunc(links, func(l db.BrowserLink) bool { return strings.EqualFold(l.Name, names[i]) }) {
			return names[i]
		}
	}
}

// browserLinkPage is the page behind the link with a code. Its script hands the code to the
// extension's popup, so that a person only has to press Connect, and an agent that the person
// lets in does it on the page itself. The code stands after the #,
// which no browser sends: the page is the same for everybody, and nobody has to sign in for it.
func browserLinkPage(c *gin.Context) {
	name := cmp.Or(c.Param("file"), "index.html")
	content, err := browserlink.Files.ReadFile("page/" + name)
	if err != nil {
		c.String(http.StatusNotFound, "Not found")
		return
	}
	h := c.Writer.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-cache")
	c.Data(http.StatusOK, mime.TypeByExtension(path.Ext(name)), content)
}

// dashboardAt is the address of the dashboard for a request that came in at base. A proxy in
// front can leave out that it speaks TLS; the address the operator set for AutoAR says so then.
func dashboardAt(base string) string {
	u, err := url.Parse(publicOrigin())
	if err != nil || u.Host == "" {
		return base
	}
	if at, err := url.Parse(base); base == "" || err == nil && strings.EqualFold(u.Host, at.Host) {
		return u.Scheme + "://" + u.Host
	}
	return base
}

// apiBrowserLinks lists the linked browsers of a hunt, without any value.
func apiBrowserLinks(c *gin.Context) {
	out := []gin.H{}
	var hunt db.BrowserHunt
	there := true
	if handle := c.Query("handle"); handle != "" {
		var err error
		if hunt, there, err = db.PlannedBrowserHunt(browserPlanOf(c, c.Query("platform"), handle)); err != nil {
			browserLinkDBError(c, err)
			return
		}
	} else {
		task, err := strconv.ParseInt(c.Query("task"), 10, 64)
		if err != nil || task <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Name the AutoAi run."})
			return
		}
		ctx, cancel := context.WithTimeout(c.Request.Context(), browserLinkWait)
		defer cancel()
		s, herr := browserLinkHunt(ctx, c, task)
		if herr != nil {
			huntAnswer(c, 0, nil, herr)
			return
		}
		hunt, there = db.BrowserHunt{Task: task, Created: s.Created}, s.State != "over" // then they are about to end (endBrowserLinks)
	}
	if there {
		links, err := db.BrowserLinksOf(hunt, time.Now())
		if err != nil {
			browserLinkDBError(c, err)
			return
		}
		for _, l := range links {
			sites := make([]gin.H, len(l.Sites))
			for i, site := range l.Sites {
				sites[i] = gin.H{"host": site.Host, "cookies": site.Cookies, "authorization": site.Authorization, "updated_at": site.UpdatedAt.UTC().Format(time.RFC3339)}
			}
			out = append(out, gin.H{"id": l.ID, "name": l.Name, "browser": l.Browser, "sites": sites,
				"linked_at": l.LinkedAt.UTC().Format(time.RFC3339), "last_seen": l.LastSeen.UTC().Format(time.RFC3339),
				"seen_seconds_ago": max(0, int(time.Since(l.LastSeen).Seconds())), // an agent reads the time of day wrong
				"connected":        time.Since(l.LastSeen) < browserLinkConnected, "lent": browserIsLent(l.ID)})
		}
	}
	c.JSON(http.StatusOK, gin.H{"links": out})
}

// apiBrowserLinkRemove ends a link and wipes its sign-ins.
func apiBrowserLinkRemove(c *gin.Context) {
	none := gin.H{"error": "This linked browser does not exist."}
	l, ok, err := db.GetBrowserLink(c.Param("id"))
	if err != nil {
		browserLinkDBError(c, err)
		return
	}
	if !ok {
		c.JSON(http.StatusNotFound, none)
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), browserLinkWait)
	defer cancel()
	var s browserScope
	var herr *huntError
	if l.Hunt.Planned() {
		s, herr = ownBrowserPlan(c, l.Hunt)
	} else {
		s, herr = browserLinkHunt(ctx, c, l.Hunt.Task)
	}
	if herr == nil && s.Created != l.Hunt.Created || herr != nil && herr.Status == http.StatusNotFound {
		c.JSON(http.StatusNotFound, none) // its hunt is gone, and the link goes with it (endBrowserLinks)
		return
	}
	if herr != nil {
		huntAnswer(c, 0, nil, herr)
		return
	}
	if err := db.DropBrowserLink(l.ID); err != nil {
		browserLinkDBError(c, err)
		return
	}
	forgetBrowserLink(l.ID)
	auditBrowserLink(firstNonEmptyStr(currentUsername(c), "admin"), l.Hunt.Task, "removed", l.Name)
	c.Status(http.StatusNoContent)
}

// apiBrowserLinkExtension hands out the extension. It knows this dashboard's address, so
// nobody has to type it.
func apiBrowserLinkExtension(c *gin.Context) {
	config, _ := json.Marshal(gin.H{"server": dashboardAt(mcpBaseURL(c))}) // where this signed-in browser is
	files, err := fs.Sub(browserlink.Files, "extension")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The extension could not be read."})
		return
	}
	c.Header("Content-Type", "application/zip")
	c.Header("Content-Disposition", `attachment; filename="autoar-browser-link.zip"`)
	c.Header("Cache-Control", "no-store")
	z := zip.NewWriter(c.Writer)
	put := func(name string, content []byte) error {
		w, err := z.Create(name)
		if err == nil {
			_, err = w.Write(content)
		}
		return err
	}
	err = fs.WalkDir(files, ".", func(name string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && name == "test" {
			return fs.SkipDir
		}
		if err != nil || d.IsDir() || name == "config.json" {
			return err
		}
		content, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		return put(name, content)
	})
	if err = errors.Join(err, put("config.json", config), z.Close()); err != nil {
		log.Printf("[browser-link] extension: %v", err)
	}
}

// ── For the extension ────────────────────────────────────────────────────────

// claimBrowserLink links a browser with a code. It is the one route nobody signs in for, so
// wrong codes lock the address out, as wrong passwords do.
func claimBrowserLink(c *gin.Context) {
	key := "\x00browser-link\x00" + callbackSource(c)
	if d := loginLockRemaining(key); d > 0 {
		tooManyAttempts(c, d)
		return
	}
	var in struct{ Code, Name, Browser string }
	body, ok := browserLinkBody(c, 1<<12, 10*time.Second)
	if !ok {
		return
	}
	if json.Unmarshal(body, &in) != nil {
		loginRecordFailure(key)
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	wrong := func() {
		loginRecordFailure(key)
		c.JSON(http.StatusNotFound, gin.H{"error": "This code is not valid. It works once, for 10 minutes: make a new one in AutoAR."})
	}
	name := clipRunes(hitText(in.Name), browserLinkName)
	if name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Give this browser a name, such as attacker."})
		return
	}
	hunt, ok, err := db.BrowserLinkCodeHunt(in.Code, time.Now())
	if err != nil {
		browserLinkDBError(c, err)
		return
	}
	if !ok {
		wrong()
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), browserLinkWait)
	defer cancel()
	s, err := browserScopeOf(ctx, hunt, nil)
	if err != nil && !errors.Is(err, errNoBrowserHunt) {
		huntAnswer(c, 0, nil, noBrowserScope(err))
		return
	}
	if err != nil || s.Created != hunt.Created || s.State == "over" {
		wrong()
		return
	}
	token, l, err := db.ClaimBrowserLink(in.Code, name, clipRunes(hitText(in.Browser), 60), time.Now())
	switch {
	case errors.Is(err, db.ErrBrowserLinkGone): // somebody else was faster
		wrong()
		return
	case errors.Is(err, db.ErrBrowserLinksFull):
		c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("This AutoAi run has %d linked browsers. Remove one on its page first.", db.BrowserLinksMax)})
		return
	case err != nil:
		browserLinkDBError(c, err)
		return
	}
	loginReset(key)
	auditBrowserLink(l.LinkedBy, l.Hunt.Task, "linked", strings.TrimSpace(l.Name+" "+l.Browser))
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, gin.H{"token": token, "hunt": s.hunt(l.Hunt.Task), "sites": s.Sites, "expires_at": l.ExpiresAt().UTC().Format(time.RFC3339)})
}

// browserLinkOnly lets the token of a link through, and nothing else: the dashboard's do not
// work here, and this one works nowhere else.
func browserLinkOnly(c *gin.Context) {
	scheme, token, _ := strings.Cut(c.GetHeader("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		token = ""
	}
	l, ok, err := db.UseBrowserLink(strings.TrimSpace(token), time.Now())
	if err != nil {
		browserLinkDBError(c, err)
		c.Abort()
		return
	}
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": browserLinkGone})
		return
	}
	c.Set("browser_link", l)
	c.Header("Cache-Control", "no-store")
	c.Next()
}

func browserLinkOf(c *gin.Context) db.BrowserLink {
	l, _ := c.MustGet("browser_link").(db.BrowserLink)
	return l
}

// endBrowserLink wipes a link whose hunt is over or gone.
func endBrowserLink(l db.BrowserLink, why string) {
	forgetBrowserLink(l.ID)
	if err := db.EndBrowserLink(l); err != nil {
		log.Printf("[browser-link] end: %v", err)
		return
	}
	auditBrowserLink(huntAuditActor, l.Hunt.Task, "ended", l.Name+": "+why)
}

// linkedHunt asks for the scope of the link's hunt. It answers for a hunt that is over or
// gone: that is the end of the link.
func linkedHunt(ctx context.Context, c *gin.Context, l *db.BrowserLink, hosts []string) (s browserScope, ok bool) {
	s, err := browserScopeOf(ctx, l.Hunt, hosts)
	if errors.Is(err, errNoBrowserHunt) && l.Hunt.Planned() {
		// Started since this request came in: the link has gone on to the hunt.
		if now, there, e := db.GetBrowserLink(l.ID); e == nil && there && now.Hunt != l.Hunt {
			*l = now
			s, err = browserScopeOf(ctx, l.Hunt, hosts)
		}
	}
	switch {
	case errors.Is(err, errNoBrowserHunt) || err == nil && s.Created != l.Hunt.Created:
		endBrowserLink(*l, "the AutoAi run does not exist any more")
		c.JSON(http.StatusUnauthorized, gin.H{"error": browserLinkGone})
	case err != nil:
		huntAnswer(c, 0, nil, noBrowserScope(err))
	case s.State == "over":
		endBrowserLink(*l, "the AutoAi run is over")
		if c.Request.Method == http.MethodGet { // told once, the next request gets a 401
			c.JSON(http.StatusOK, browserLinkAnswer(*l, s))
			return s, false
		}
		c.JSON(http.StatusUnauthorized, gin.H{"error": "The AutoAi run is over, so this browser is not linked to it any more."})
	default:
		return s, true
	}
	return s, false
}

func browserLinkAnswer(l db.BrowserLink, s browserScope) gin.H {
	hunt := s.hunt(l.Hunt.Task)
	hunt["state"] = s.State
	return gin.H{"hunt": hunt, "sites": s.Sites, "expires_at": l.ExpiresAt().UTC().Format(time.RFC3339)}
}

func browserLinkState(c *gin.Context) {
	l := browserLinkOf(c)
	ctx, cancel := context.WithTimeout(c.Request.Context(), browserLinkWait)
	defer cancel()
	if s, ok := linkedHunt(ctx, c, &l, nil); ok {
		c.JSON(http.StatusOK, browserLinkAnswer(l, s))
	}
}

func browserLinkDisconnect(c *gin.Context) {
	l := browserLinkOf(c)
	if err := db.DropBrowserLink(l.ID); err != nil {
		browserLinkDBError(c, err)
		return
	}
	forgetBrowserLink(l.ID)
	auditBrowserLink(l.LinkedBy, l.Hunt.Task, "disconnected", l.Name)
	c.Status(http.StatusNoContent)
}

// forgetBrowserLink drops what is in memory of a link that has ended.
func forgetBrowserLink(id string) {
	browserLinkPaces.Delete(id)
	dropBrowserDrive(id)
}

// browserLinkPaces are the request rates of the links: 25 sites can be sent at once, and
// then one every two seconds.
var browserLinkPaces sync.Map

func browserLinkPaced(c *gin.Context, l db.BrowserLink) bool {
	pace, _ := browserLinkPaces.LoadOrStore(l.ID, rate.NewLimiter(0.5, 30))
	if pace.(*rate.Limiter).Allow() {
		return true
	}
	c.Header("Retry-After", "10")
	c.JSON(http.StatusTooManyRequests, gin.H{"error": "Too many requests. Try again in a few seconds."})
	return false
}

// browserLinkBody reads a body of at most limit bytes from a sender who needs no longer than
// wait, and answers when there is none.
func browserLinkBody(c *gin.Context, limit int64, wait time.Duration) ([]byte, bool) {
	conn := http.NewResponseController(c.Writer)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, limit))
	if err == nil {
		_ = conn.SetReadDeadline(time.Time{}) // or the request ends while it is worked on
		return body, true
	}
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "The request is too large."})
	} else {
		c.JSON(http.StatusRequestTimeout, gin.H{"error": "The request did not arrive in time."})
	}
	return nil, false
}

// browserSessionAsk is what the extension sends of a site.
type browserSessionAsk struct {
	Site           string            `json:"site"`
	Cookies        []browserCookie   `json:"cookies"`
	Authorizations map[string]string `json:"authorizations"`
	UserAgent      string            `json:"user_agent"`
}

// browserLinkSession stores the sign-in of a site, in the place of what the link sent before.
func browserLinkSession(c *gin.Context) {
	l := browserLinkOf(c)
	if !browserLinkPaced(c, l) {
		return
	}
	var in browserSessionAsk
	body, ok := browserLinkBody(c, browserSessionBody, 30*time.Second)
	if !ok {
		return
	}
	if json.Unmarshal(body, &in) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	site := browserHost(in.Site)
	if site == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The site is not a host name."})
		return
	}
	hosts := in.hosts(site)
	if len(hosts) > browserHostsMax {
		c.JSON(http.StatusBadRequest, gin.H{"error": "This sign-in names too many hosts."})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), browserLinkWait)
	defer cancel()
	s, ok := linkedHunt(ctx, c, &l, hosts)
	if !ok {
		return
	}
	if !s.In[0] {
		if err := db.DropBrowserLinkSite(l.ID, site); err != nil { // from before the scope changed
			log.Printf("[browser-link] %v", err)
		}
		c.JSON(http.StatusForbidden, gin.H{"error": site + " is not in the scope of this AutoAi run."})
		return
	}
	inScope := map[string]bool{}
	for i, h := range hosts {
		inScope[h] = s.In[i]
	}
	session := in.session(site, inScope, time.Now())
	keys, err := huntengine.Keys()
	if err == nil {
		var sealed string
		text, _ := json.Marshal(session)
		if sealed, err = keys.Seal(browserSealName(l.ID, site), string(text)); err == nil {
			err = db.SaveBrowserLinkSite(l.ID, db.BrowserLinkSite{Host: site, Sealed: sealed, Cookies: len(session.Cookies),
				Authorization: len(session.Authorizations) > 0, UpdatedAt: time.Now()})
		}
	}
	switch {
	case errors.Is(err, db.ErrBrowserLinkSitesFull):
		c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("This browser keeps %d sites signed in. Turn one off first.", db.BrowserLinkSitesMax)})
		return
	case errors.Is(err, db.ErrBrowserLinkGone):
		c.JSON(http.StatusUnauthorized, gin.H{"error": browserLinkGone})
		return
	case err != nil:
		browserLinkDBError(c, err)
		return
	}
	if len(session.Cookies)+len(session.Authorizations) > 0 && !l.Hunt.Planned() {
		hintBrowserLink(ctx, l, site)
	}
	c.Status(http.StatusNoContent)
}

// hintBrowserLink tells the hunt of the first sign-in a link has for a site. The next one
// that arrives tries again when it does not work.
func hintBrowserLink(ctx context.Context, l db.BrowserLink, site string) {
	first, err := db.TakeBrowserLinkHint(l.ID, site)
	if err != nil || !first {
		if err != nil {
			log.Printf("[browser-link] hint: %v", err)
		}
		return
	}
	cl, err := huntengine.NewClient()
	if err == nil {
		err = cl.JSON(ctx, http.MethodPost, "/api/autoar/browser-hint", gin.H{"task": l.Hunt.Task, "created": l.Hunt.Created, "site": site, "account": l.Name}, nil)
	}
	if err != nil {
		log.Printf("[browser-link] hint: %v", err)
		if err := db.PutBackBrowserLinkHint(l.ID, site); err != nil {
			log.Printf("[browser-link] hint: %v", err)
		}
		return
	}
	auditBrowserLink(l.LinkedBy, l.Hunt.Task, "site", l.Name+": "+site)
}

func browserLinkForget(c *gin.Context) {
	l, site := browserLinkOf(c), browserHost(c.Query("site"))
	if site == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The site is not a host name."})
		return
	}
	if err := db.DropBrowserLinkSite(l.ID, site); err != nil {
		browserLinkDBError(c, err)
		return
	}
	auditBrowserLink(l.LinkedBy, l.Hunt.Task, "forgot", l.Name+": "+site)
	c.Status(http.StatusNoContent)
}

// browserTrafficSlots are how many batches of traffic are in memory at once.
var browserTrafficSlots = make(chan struct{}, 4)

// browserLinkTraffic gives the exchanges with hosts in scope to the engine's Traffic.
func browserLinkTraffic(c *gin.Context) {
	l := browserLinkOf(c)
	select {
	case browserTrafficSlots <- struct{}{}:
		defer func() { <-browserTrafficSlots }()
	case <-c.Request.Context().Done():
		return
	case <-time.After(10 * time.Second):
		c.Header("Retry-After", "10")
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "Too many requests. Try again in a few seconds."})
		return
	}
	body, ok := browserLinkBody(c, browserTrafficBody, time.Minute)
	if !ok {
		return
	}
	var in struct {
		Exchanges []json.RawMessage `json:"exchanges"`
	}
	if json.Unmarshal(body, &in) != nil || len(in.Exchanges) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	if len(in.Exchanges) > browserTrafficBatch {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("At most %d exchanges go into one request.", browserTrafficBatch)})
		return
	}
	of := make([]string, len(in.Exchanges)) // the host of each, "" for none
	var hosts []string
	for i, raw := range in.Exchanges {
		var e struct {
			URL     string            `json:"url"`
			Headers map[string]string `json:"requestHeaders"`
		}
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		u, err := url.Parse(e.URL)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" {
			continue
		}
		host := browserHost(u.Host)
		for name, value := range e.Headers {
			if strings.EqualFold(name, "Host") && browserHost(value) != host {
				host = "" // it went to another site than its address says
			}
		}
		if of[i] = host; host != "" && !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), time.Minute)
	defer cancel()
	s, ok := linkedHunt(ctx, c, &l, hosts)
	if !ok {
		return
	}
	if l.Hunt.Planned() {
		c.JSON(http.StatusConflict, gin.H{"error": "The AutoAi run is not started yet. Record this tab again when it runs."})
		return
	}
	taken := []json.RawMessage{}
	for i, raw := range in.Exchanges {
		if at := slices.Index(hosts, of[i]); at >= 0 && s.In[at] {
			taken = append(taken, raw)
		}
	}
	var out struct {
		Ingested int `json:"ingested"`
		Failed   int `json:"failed"`
	}
	if len(taken) > 0 {
		cl, err := huntengine.NewClient()
		if err == nil {
			err = cl.JSON(ctx, http.MethodPost, "/api/traffic/ingest", gin.H{"task": l.Hunt.Task, "account": l.Name, "exchanges": taken}, &out)
		}
		if err != nil {
			// Without its words: they can quote what was sent.
			huntAnswer(c, 0, nil, huntEngineFailure("The traffic was not stored", err, false))
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{"ingested": out.Ingested, "failed": out.Failed, "skipped": len(in.Exchanges) - len(taken)})
}

// ── The end of a link ────────────────────────────────────────────────────────

// endBrowserLinks wipes the links nobody uses and those of hunts that are over or gone, and
// the sign-ins of sites that left the scope. While the engine does not answer nobody knows,
// and they stay.
func endBrowserLinks(now time.Time) error {
	if err := db.DropIdleBrowserLinks(now); err != nil {
		return err
	}
	links, err := db.BrowserLinks()
	if err != nil {
		return err
	}
	for _, l := range links {
		hosts := make([]string, len(l.Sites))
		for i, site := range l.Sites {
			hosts[i] = site.Host
		}
		ctx, cancel := context.WithTimeout(context.Background(), browserLinkWait)
		s, err := browserScopeOf(ctx, l.Hunt, hosts)
		cancel()
		if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) {
			return err
		}
		switch {
		case errors.Is(err, errNoBrowserHunt) || err == nil && s.Created != l.Hunt.Created:
			endBrowserLink(l, "the AutoAi run does not exist any more")
		case err != nil:
			return nil // it is off or down, which is reported already
		case s.State == "over":
			endBrowserLink(l, "the AutoAi run is over")
		default:
			for i, host := range hosts {
				if s.In[i] {
					continue
				}
				if err := db.DropBrowserLinkSite(l.ID, host); err != nil {
					return err
				}
				auditBrowserLink(huntAuditActor, l.Hunt.Task, "forgot", l.Name+": "+host+" is not in scope any more")
			}
		}
	}
	return nil
}

// ── Hosts ────────────────────────────────────────────────────────────────────

var browserHostName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)

// browserHost is a host as it is compared: small letters, no port, no dot at the end, an
// address in its usual form. It is "" for what is none.
func browserHost(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, err := netip.ParseAddr(s); err != nil {
		u, err := url.Parse("//" + s)
		if err != nil || u.Host != s { // a path, a user, an escaped letter
			return ""
		}
		s = u.Hostname()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return ""
		}
		return a.Unmap().String()
	}
	s = strings.TrimSuffix(s, ".")
	if len(s) > 253 || !browserHostName.MatchString(s) {
		return ""
	}
	return s
}
