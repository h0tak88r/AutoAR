package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Browsers that are linked in the New hunt form, before there is a hunt. AutoAR goes by the
// scope of the program until then. The hunt that its person starts on the program takes them
// over, with the sign-ins they have sent.

// browserPlanOf is the hunt on a program that the signed-in person is about to start.
func browserPlanOf(c *gin.Context, platform, handle string) db.BrowserPlan {
	id := huntProgramIDOf(platform, handle)
	return db.BrowserPlan{By: firstNonEmptyStr(currentUsername(c), "admin"), Platform: id.Platform, Handle: id.Handle}
}

// planBrowserHunt is the plan for a new code.
func planBrowserHunt(b db.BrowserPlan) (h db.BrowserHunt, s browserScope, herr *huntError) {
	p, herr := huntProgramFor(b.Platform, b.Handle)
	if herr != nil {
		return h, s, herr
	}
	if p.Inactive != "" {
		return h, s, huntRefuse(http.StatusConflict, "%s is %s right now, so it cannot be hunted.", p.Name, p.Inactive)
	}
	h, err := db.PlanBrowserHunt(b, time.Now())
	if err != nil {
		log.Printf("[browser-link] plan: %v", err)
		return h, s, huntRefuse(http.StatusInternalServerError, "AutoAR could not save the link.")
	}
	return h, p.browserScope(h, nil), nil
}

// ownBrowserPlan is a plan for the person who made it, and for an admin.
func ownBrowserPlan(c *gin.Context, h db.BrowserHunt) (s browserScope, herr *huntError) {
	b, ok, err := db.GetBrowserPlan(h)
	if err != nil {
		log.Printf("[browser-link] plan: %v", err)
		return s, huntRefuse(http.StatusInternalServerError, "AutoAR could not read the link.")
	}
	if !ok || b.By != firstNonEmptyStr(currentUsername(c), "admin") && huntRoleOf(c) != roleAdmin {
		return s, huntRefuse(http.StatusNotFound, "This linked browser does not exist.")
	}
	return browserScope{State: "planned", Created: h.Created}, nil
}

// browserScopeOf is askBrowserScope for a hunt that may not be started yet.
func browserScopeOf(ctx context.Context, h db.BrowserHunt, hosts []string) (s browserScope, err error) {
	if !h.Planned() {
		return askBrowserScope(ctx, h.Task, hosts)
	}
	b, ok, err := db.GetBrowserPlan(h)
	if err != nil {
		return s, err
	}
	if !ok {
		return s, errNoBrowserHunt
	}
	p, err := loadHuntProgram(b.Platform, b.Handle)
	if errors.Is(err, errHuntNoProgram) {
		return s, errNoBrowserHunt
	}
	if err != nil {
		return s, err
	}
	return p.browserScope(h, hosts), nil
}

// browserScope answers from the program's scope as the engine does from a hunt's
// (artex/server/autoar_session.go).
func (p *huntProgram) browserScope(h db.BrowserHunt, hosts []string) browserScope {
	s := browserScope{Name: "New hunt on " + p.Name, State: "planned", Created: h.Created, Sites: []string{}, In: make([]bool, len(hosts))}
	for i, host := range hosts {
		if _, err := netip.ParseAddr(host); err == nil {
			s.In[i] = p.verdict(host) == "in"
		} else {
			s.In[i] = host != "" && p.reaches(host)
		}
	}
	open := map[string]bool{}
	for _, asset := range p.allowed() {
		open[asset] = true
	}
	for _, a := range p.In {
		site := ""
		if lo, hi, ok := huntAssetRange(a.Asset); ok {
			if site = lo.String(); lo != hi {
				continue
			}
			if lo.Is6() {
				site = "[" + site + "]"
			}
		} else if host, _, wild, mid := huntAssetHost(a.Asset); !mid && huntAssetIsWeb(a) && browserHost(host) != "" {
			if site = host; wild {
				site = "*." + host
			}
		}
		if site != "" && open[strings.TrimSpace(a.Asset)] && len(s.Sites) < browserHostsMax && !slices.Contains(s.Sites, site) {
			s.Sites = append(s.Sites, site)
		}
	}
	return s
}

// startBrowserHunt gives a hunt that was just started the browsers its person linked for it,
// and tells it of their sign-ins. The hunt goes on without them when that fails, and why says so.
func startBrowserHunt(ctx context.Context, b db.BrowserPlan, task int64) (why string) {
	plan, ok, err := db.PlannedBrowserHunt(b)
	if err == nil && !ok {
		return ""
	}
	var s browserScope
	if err == nil {
		s, err = askBrowserScope(ctx, task, nil)
	}
	hunt := db.BrowserHunt{Task: task, Created: s.Created}
	if err == nil {
		err = db.StartBrowserHunt(plan, hunt)
	}
	var links []db.BrowserLink
	if err == nil {
		links, err = db.BrowserLinksOf(hunt, time.Now())
	}
	if err != nil {
		log.Printf("[browser-link] browsers of the new hunt %d: %v", task, err)
		return "Your linked browser could not be given to the hunt. Connect it on the hunt's page, under Credentials."
	}
	for _, l := range links {
		auditBrowserLink(b.By, task, "started", fmt.Sprintf("%s: %d sites", l.Name, len(l.Sites)))
		for _, site := range l.Sites {
			if site.Cookies > 0 || site.Authorization {
				hintBrowserLink(ctx, l, site.Host)
			}
		}
	}
	return ""
}
