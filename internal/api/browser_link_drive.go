package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// A linked browser that its person lends to the hunt: a switch in the extension, off at first.
// Its agents then open tabs of their own there and work in them with the tool operator_browser
// (artex/server/autoar_operator_browser.go). The extension asks here for their steps and brings
// the results. An agent sees a page only when its host is in the hunt's scope, and it acts only on
// the host it has seen last. A CAPTCHA is left to the person: the extension does not touch it.
//
// Nothing of this is stored. After a restart of AutoAR the extension simply asks again.

const (
	browserDriveBody = 4 << 20 // a screenshot
	browserDriveMost = 40      // steps that wait for one browser
)

// Shorter in tests.
var (
	browserDrivePoll  = 20 * time.Second // Chrome stops an extension that waits 30 for an answer
	browserDriveStep  = 50 * time.Second // the extension gives a page 30
	browserDriveGrace = 10 * time.Second // between two requests of the extension
)

const (
	browserDriveOff   = "No browser is lent to this hunt right now. Go on without one. When this work needs one, ask the operator with ask_operator to switch on Let the hunt use this browser in the extension AutoAR Browser Link."
	browserDriveTaken = "The operator took the browser back. Go on without it."
	browserDriveLate  = "The browser did not answer in time. The step may still have been done: read the page before you repeat it."
)

// browserStep is one step of an agent, for the extension.
type browserStep struct {
	ID     int64  `json:"id"`
	Work   int64  `json:"work"` // each has a tab of its own
	Do     string `json:"do"`
	URL    string `json:"url,omitempty"`
	Ref    *int   `json:"ref,omitempty"`
	Text   string `json:"text,omitempty"`
	Key    string `json:"key,omitempty"`
	Down   *bool  `json:"down,omitempty"`
	Accept bool   `json:"accept,omitempty"`
	On     string `json:"on,omitempty"` // the host the agent has seen, for what acts on a page
}

// browserStepDone is what came of it.
type browserStepDone struct {
	ID         int64           `json:"id"`
	Host       string          `json:"host"`
	Error      string          `json:"error,omitempty"`
	Page       json.RawMessage `json:"page,omitempty"`
	Dialogs    json.RawMessage `json:"dialogs,omitempty"`
	Screenshot string          `json:"screenshot,omitempty"`
}

type browserStepAsk struct {
	step   browserStep
	answer chan browserStepDone // holds one, so nobody waits to give it
}

// browserDrive is one lent browser.
type browserDrive struct {
	asking int       // requests of the extension that wait for a step
	seen   time.Time // the end of the last one
	next   int64
	queue  []*browserStepAsk
	given  map[int64]*browserStepAsk
	wake   chan struct{}    // closed when there is something new
	at     map[int64]string // work -> the host in scope that its agent has seen last
	hinted time.Time        // the hunt was told
	pace   *rate.Limiter
	over   bool
}

var browserDrives = struct {
	sync.Mutex
	of map[string]*browserDrive // by link
}{of: map[string]*browserDrive{}}

// browserDriveOf gives use the browser of a link, one at a time.
func browserDriveOf(link string, use func(*browserDrive)) {
	browserDrives.Lock()
	defer browserDrives.Unlock()
	d := browserDrives.of[link]
	if d == nil {
		d = &browserDrive{given: map[int64]*browserStepAsk{}, wake: make(chan struct{}), at: map[int64]string{}, pace: rate.NewLimiter(5, 40)}
		browserDrives.of[link] = d
	}
	use(d)
}

func (d *browserDrive) lent() bool { return d.asking > 0 || time.Since(d.seen) < browserDriveGrace }

func (d *browserDrive) news() {
	close(d.wake)
	d.wake = make(chan struct{})
}

// browserIsLent reports whether the extension of a link asks for steps.
func browserIsLent(link string) bool {
	browserDrives.Lock()
	defer browserDrives.Unlock()
	d := browserDrives.of[link]
	return d != nil && d.lent()
}

// dropBrowserDrive ends the loan, and what agents wait for with it.
func dropBrowserDrive(link string) {
	browserDrives.Lock()
	defer browserDrives.Unlock()
	d := browserDrives.of[link]
	if d == nil {
		return
	}
	for _, a := range d.given {
		d.queue = append(d.queue, a)
	}
	for _, a := range d.queue {
		a.answer <- browserStepDone{Error: browserDriveTaken}
	}
	d.over = true
	d.news()
	delete(browserDrives.of, link)
}

// ── For the extension ────────────────────────────────────────────────────────

// browserLinkDrive waits for the next step of an agent. Asking is what lends the browser.
func browserLinkDrive(c *gin.Context) {
	l := browserLinkOf(c)
	calm, first := true, false
	browserDriveOf(l.ID, func(d *browserDrive) { calm, first = d.pace.Allow(), !d.lent() })
	if !calm {
		c.Header("Retry-After", "10")
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "Too many requests. Try again in a few seconds."})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), browserLinkWait)
	_, ok := linkedHunt(ctx, c, &l, nil)
	cancel()
	if !ok {
		return
	}
	if first {
		auditBrowserLink(l.LinkedBy, l.Hunt.Task, "lent", l.Name)
	}
	hintBrowserDrive(c.Request.Context(), l)

	end := time.NewTimer(browserDrivePoll)
	defer end.Stop()
	var step *browserStep
	var mine *browserDrive
	browserDriveOf(l.ID, func(d *browserDrive) { mine, d.asking = d, d.asking+1 })
	defer func() { // on this one: when the loan has ended meanwhile, there is a new one or none
		browserDrives.Lock()
		defer browserDrives.Unlock()
		mine.asking, mine.seen = mine.asking-1, time.Now()
	}()
	for {
		var wake chan struct{}
		step, wake = mine.take()
		if step != nil || wake == nil {
			break
		}
		select {
		case <-wake:
			continue
		case <-end.C:
		case <-c.Request.Context().Done():
		}
		break
	}
	c.JSON(http.StatusOK, gin.H{"step": step})
}

// take gives the extension the first step that waits, or what is closed when there may be one.
// It gives neither when the loan has ended.
func (d *browserDrive) take() (*browserStep, chan struct{}) {
	browserDrives.Lock()
	defer browserDrives.Unlock()
	if d.over {
		return nil, nil
	}
	if len(d.queue) == 0 {
		return nil, d.wake
	}
	a := d.queue[0]
	d.queue, d.given[a.step.ID] = d.queue[1:], a
	return &a.step, nil
}

// browserLinkDriveDone takes the result of a step to its agent, without a page that is not in
// the hunt's scope.
func browserLinkDriveDone(c *gin.Context) {
	l := browserLinkOf(c)
	body, ok := browserLinkBody(c, browserDriveBody, time.Minute)
	if !ok {
		return
	}
	var done browserStepDone
	if json.Unmarshal(body, &done) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	host := browserHost(done.Host)
	ctx, cancel := context.WithTimeout(c.Request.Context(), browserLinkWait)
	defer cancel()
	s, ok := linkedHunt(ctx, c, &l, []string{host})
	if !ok {
		return
	}
	if !s.In[0] {
		if len(done.Page) > 0 || done.Error == "" {
			done.Error = "The tab is on a page outside the scope of this hunt now. goto opens one in scope."
		}
		host, done.Host, done.Page, done.Screenshot = "", "", nil, ""
	}
	browserDriveOf(l.ID, func(d *browserDrive) {
		a := d.given[done.ID]
		if a == nil {
			return // nobody waits for it any more
		}
		delete(d.given, done.ID)
		if d.at[a.step.Work] = host; host == "" || a.step.Do == "close" {
			delete(d.at, a.step.Work)
		}
		a.answer <- done
	})
	c.JSON(http.StatusOK, gin.H{})
}

// browserLinkDriveOver is the switch, off.
func browserLinkDriveOver(c *gin.Context) {
	l := browserLinkOf(c)
	if browserIsLent(l.ID) {
		auditBrowserLink(l.LinkedBy, l.Hunt.Task, "took back", l.Name)
	}
	dropBrowserDrive(l.ID)
	c.Status(http.StatusNoContent)
}

// hintBrowserDrive tells the hunt once that it has a browser. A failure is tried again with the
// next request.
func hintBrowserDrive(ctx context.Context, l db.BrowserLink) {
	if l.Hunt.Planned() {
		return
	}
	first := false
	browserDriveOf(l.ID, func(d *browserDrive) {
		if first = d.hinted.IsZero(); first {
			d.hinted = time.Now()
		}
	})
	if !first {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, browserLinkWait)
	defer cancel()
	cl, err := huntengine.NewClient()
	if err == nil {
		err = cl.JSON(ctx, http.MethodPost, "/api/autoar/browser-hint", gin.H{"task": l.Hunt.Task, "created": l.Hunt.Created, "account": l.Name, "lent": true}, nil)
	}
	if err != nil {
		log.Printf("[browser-link] hint: %v", err)
		browserDriveOf(l.ID, func(d *browserDrive) { d.hinted = time.Time{} })
	}
}

// ── For the engine ───────────────────────────────────────────────────────────

// drive hands a step to the browser of a link and waits for what comes of it. why says why it
// was not handed over.
func (b browserStep) drive(ctx context.Context, link string) (done browserStepDone, why string) {
	a := &browserStepAsk{step: b, answer: make(chan browserStepDone, 1)}
	acts := !slices.Contains([]string{"goto", "read", "close"}, b.Do) // on a page that the agent has to have seen
	browserDriveOf(link, func(d *browserDrive) {
		switch {
		case !d.lent():
			why = browserDriveOff
		case len(d.queue)+len(d.given) >= browserDriveMost:
			why = "This browser has too much to do. Try again in a minute."
		case acts && d.at[b.Work] == "":
			why = "You have not seen a page in this browser yet. Open one with goto, or use read."
		default:
			d.next++
			if a.step.ID, a.step.On = d.next, ""; acts {
				a.step.On = d.at[b.Work]
			}
			d.queue = append(d.queue, a)
			d.news()
		}
	})
	if why != "" {
		return done, why
	}
	ctx, cancel := context.WithTimeout(ctx, browserDriveStep)
	defer cancel()
	select {
	case done = <-a.answer:
		return done, ""
	case <-ctx.Done():
	}
	browserDriveOf(link, func(d *browserDrive) {
		d.queue = slices.DeleteFunc(d.queue, func(q *browserStepAsk) bool { return q == a })
		delete(d.given, a.step.ID)
	})
	return browserStepDone{Error: browserDriveLate}, ""
}

// huntBrowserDrive does a step of a worker in a lent browser. The engine has checked the host of
// an address it opens.
func huntBrowserDrive(c *gin.Context) {
	var in struct {
		Task    int64       `json:"task"`
		Created int64       `json:"created"`
		Account string      `json:"account"`
		Step    browserStep `json:"step"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<18)
	if err := c.ShouldBindJSON(&in); err != nil || in.Step.Do == "" || in.Step.Work <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	links, err := db.BrowserLinksOf(db.BrowserHunt{Task: in.Task, Created: in.Created}, time.Now())
	if err != nil {
		browserLinkDBError(c, err)
		return
	}
	var lent, names []string
	for _, l := range links {
		if !browserIsLent(l.ID) {
			continue
		}
		names = append(names, l.Name)
		if in.Account == "" || strings.EqualFold(strings.TrimSpace(in.Account), l.Name) {
			lent = append(lent, l.ID)
		}
	}
	c.Header("Cache-Control", "no-store")
	refuse := func(why string) { c.JSON(http.StatusConflict, gin.H{"error": why}) }
	switch {
	case len(names) == 0:
		refuse(browserDriveOff)
		return
	case len(lent) == 0:
		refuse(fmt.Sprintf("No browser of the account %q is lent to this hunt. There is: %s.", clipRunes(hitText(in.Account), browserLinkName), strings.Join(names, ", ")))
		return
	case len(lent) > 1:
		refuse("Several browsers are lent to this hunt. Name the account: " + strings.Join(names, ", ") + ".")
		return
	}
	done, why := in.Step.drive(c.Request.Context(), lent[0])
	if why != "" {
		refuse(why)
		return
	}
	c.PureJSON(http.StatusOK, done)
}
