package brain

import (
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

type claudePlanEntry struct {
	ID    int64
	Token string // unsealed, plaintext
}

var planPool struct {
	sync.RWMutex
	entries []claudePlanEntry
	next    int
}

// ReloadClaudePlanPool loads enabled plans from DB and unseals their tokens.
func ReloadClaudePlanPool() {
	keys, err := huntengine.Keys()
	if err != nil {
		return
	}
	rows, err := db.EnabledClaudePlanTokens()
	if err != nil {
		return
	}
	var out []claudePlanEntry
	for _, r := range rows {
		plain, err := keys.Open("claude_plan:"+unsealName(r.ID), r.Token)
		if err != nil {
			continue
		}
		out = append(out, claudePlanEntry{ID: r.ID, Token: plain})
	}
	planPool.Lock()
	planPool.entries = out
	planPool.next = 0
	planPool.Unlock()
}

// unsealName reconstructs the seal name. The seal was done with owner+label but
// we only have the id here; the name used at seal time included owner and label.
// Since we can't reconstruct it from id alone, we try opening with the stored
// token's own name. This means we need to query the full plan.
func unsealName(id int64) string {
	p, err := db.GetClaudePlan(id)
	if err != nil || p == nil {
		return ""
	}
	return p.Owner + ":" + p.Label
}

// nextPlanToken returns the next token from the pool (round-robin), touching its
// last_used_at. Returns "" when the pool is empty.
func nextPlanToken() (string, int64) {
	planPool.Lock()
	defer planPool.Unlock()
	if len(planPool.entries) == 0 {
		return "", 0
	}
	e := planPool.entries[planPool.next%len(planPool.entries)]
	planPool.next++
	return e.Token, e.ID
}

// PlanPoolSize returns how many enabled plans are loaded.
func PlanPoolSize() int {
	planPool.RLock()
	defer planPool.RUnlock()
	return len(planPool.entries)
}

func init() {
	// Load once after a short delay so the DB is ready.
	go func() {
		time.Sleep(3 * time.Second)
		ReloadClaudePlanPool()
	}()
}
