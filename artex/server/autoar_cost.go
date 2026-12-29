package server

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// costsFor is how long the costs are kept: the list of hunts is asked for every few seconds,
// and they are worked out from every call of every hunt.
const costsFor = 30 * time.Second

type huntCosts struct {
	mu  sync.Mutex
	at  time.Time
	all map[string]db.HuntCost
}

// huntCost is what the hunt has cost so far, nil when it made no call yet.
func (s *Server) huntCost(id string) *db.HuntCost {
	c := &s.costs
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.at) > costsFor {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second) // for every caller, not for the one that asks
		defer cancel()
		all, err := s.m.PG().HuntCosts(ctx)
		if err != nil {
			log.Printf("[tasks] the cost of the hunts: %v", err)
		} else {
			c.all = all
		}
		c.at = time.Now()
	}
	cost, ok := c.all[id]
	if !ok {
		return nil
	}
	return &cost
}
