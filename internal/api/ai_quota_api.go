package api

import (
	"context"
	"errors"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// aiQuota is what is left for one key of an AI provider, or why that is not known.
type aiQuota struct {
	*brain.Quota
	Error string `json:"error,omitempty"`
	None  bool   `json:"none,omitempty"`    // the provider does not tell
	Later bool   `json:"waiting,omitempty"` // it comes with the next answer
}

type aiKeyQuota struct {
	aiKeyView
	aiQuota
}

var readQuota = func(ctx context.Context, p brain.Provider) (*brain.Quota, error) { return p.Quota(ctx) } // tests answer themselves

// What a provider said counts for a minute: the pages that show it are drawn often.
const quotaFor = time.Minute

type quotaAnswer struct {
	aiQuota
	at time.Time
}

var quotas = struct {
	sync.Mutex
	by map[string]quotaAnswer // by provider id and key
}{by: map[string]quotaAnswer{}}

// forgetQuota makes the next quotaOf ask the provider again.
func forgetQuota(p brain.Provider) {
	quotas.Lock()
	defer quotas.Unlock()
	maps.DeleteFunc(quotas.by, func(k string, _ quotaAnswer) bool { return strings.HasPrefix(k, p.ID+" ") })
}

// quotaOf is what is left for the key p uses now.
func quotaOf(ctx context.Context, p brain.Provider) aiQuota {
	key := p.Key()
	at, now := p.ID+" "+key, time.Now()
	fresh := func(_ string, a quotaAnswer) bool { return now.Sub(a.at) < quotaFor }
	quotas.Lock()
	known, ok := quotas.by[at]
	quotas.Unlock()
	if ok && fresh("", known) {
		return known.aiQuota
	}
	q, err := readQuota(ctx, p.WithKey(key))
	a := aiQuota{Quota: q, None: errors.Is(err, brain.ErrNoQuotaAPI), Later: errors.Is(err, brain.ErrQuotaNotYet)}
	if a.Later || p.AdminOnly() { // nobody was asked
		return a
	}
	if err != nil && !a.None {
		if a.Error = p.Scrub(err.Error()); ctx.Err() != nil {
			return a // the page is gone, that says nothing about the provider
		}
		log.Printf("[ai] quota of %s: %s", p.Name, a.Error)
	}
	quotas.Lock()
	defer quotas.Unlock()
	maps.DeleteFunc(quotas.by, func(k string, a quotaAnswer) bool { return !fresh(k, a) })
	quotas.by[at] = quotaAnswer{a, now}
	return a
}

// GET /api/ai/quota?provider=ID&tz=&refresh=1 (admin): what is left for every key of the
// provider. One that does not tell comes with what AutoAR itself used today.
func apiAIQuota(c *gin.Context) {
	p, ok := providerFromRequest(c, c.Query("provider"))
	if !ok {
		return
	}
	if c.Query("refresh") != "" {
		forgetQuota(p)
	}
	saved := p.Keys()
	keys := make([]aiKeyQuota, len(saved))
	for i, v := range aiKeys(p) {
		if i < len(keys) {
			keys[i].aiKeyView = v
		}
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	for i, k := range saved {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			keys[i].aiQuota = quotaOf(c.Request.Context(), p.WithKey(k))
		})
	}
	wg.Wait()
	out := gin.H{"provider": p.ID, "keys": keys}
	if slices.ContainsFunc(keys, func(k aiKeyQuota) bool { return k.None }) {
		start, _ := today(c, time.Now())
		used, err := db.AIUsageBy("provider", start)
		if err != nil {
			log.Printf("[ai] what %s used today: %v", p.Name, err)
		}
		now := db.AIUsageTotals{}
		for _, u := range used {
			if u.Key == p.ID {
				now = u.AIUsageTotals
			}
		}
		out["today"] = now
	}
	c.JSON(http.StatusOK, out)
}
