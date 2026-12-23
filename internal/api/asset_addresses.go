package api

// Every probe keeps the addresses of the hosts it meets. This pass asks DNS for those of the
// live hosts that have none: only public resolvers get a question, no target does, at most
// 100 names a second and the newest hosts first. It goes through all hosts once a month and
// in between only looks at new ones, so a name without an address is not asked for every day.
// Kill switch: ASSET_ADDRESSES=off (env or setting).

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/scanner/dns"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// assetLookup is a seam for tests.
var assetLookup = dns.Addresses

// assetAddressMark says how far the pass came: from Top down to Next, and it ends at Stop.
type assetAddressMark struct {
	Top  int64 `json:"top"` // ids of hosts
	Next int64 `json:"next"`
	Stop int64 `json:"stop"`
	Full int64 `json:"full"` // when it last began to go through all hosts
}

const assetAddressSetting = "ASSET_ADDRESS_MARK"

// StartAssetAddresses starts the pass.
func StartAssetAddresses() {
	utils.SafeGo("asset-addresses", func() {
		time.Sleep(3 * time.Minute) // after boot-time scans/reconcilers settle
		for {
			asked := 0
			if passEnabled("ASSET_ADDRESSES") {
				utils.GuardedRun("asset-addresses:batch", func() { asked = assetAddressBatch(500, time.Second/100) })
			}
			if asked == 0 {
				time.Sleep(10 * time.Minute)
			}
		}
	})
}

// assetAddressBatch asks for the next size hosts, one every pause, and returns how many it
// asked for: 0 when all are done and when the resolvers do not answer.
func assetAddressBatch(size int, pause time.Duration) int {
	mark := assetAddressMark{}
	raw, err := db.GetSetting(assetAddressSetting)
	if err != nil {
		return 0
	}
	_ = json.Unmarshal([]byte(raw), &mark)
	hosts, err := db.HostsWithoutAddress(mark.Next, mark.Stop, size)
	if err == nil && len(hosts) == 0 {
		mark.Stop = mark.Top
		if now := time.Now(); now.Sub(time.Unix(mark.Full, 0)) > 30*24*time.Hour {
			mark.Stop, mark.Full = 0, now.Unix()
		}
		if mark.Top, err = db.NewestHostID(); err == nil {
			mark.Next = mark.Top + 1
			hosts, err = db.HostsWithoutAddress(mark.Next, mark.Stop, size)
		}
	}
	if err != nil {
		logger.GetLogger().Warnf("[ASSETS] hosts without an address: %v", err)
		return 0
	}

	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		found  = map[string][]string{}
		failed int
		slots  = make(chan struct{}, 50)
		tick   = time.NewTicker(pause)
	)
	defer tick.Stop()
	for i, h := range hosts {
		<-tick.C
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			ips, err := assetLookup(h.Host, i)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed++
			}
			found[h.Host] = ips
		})
	}
	wg.Wait()
	if failed > len(hosts)/2 { // the hosts of a domain whose name servers are gone, or nobody answers
		if _, err := assetLookup("example.com", 0); err != nil {
			logger.GetLogger().Warnf("[ASSETS] the DNS resolvers do not answer: %v", err)
			return 0
		}
	}
	if err := db.SaveAddresses(found, time.Now().Unix()); err != nil {
		logger.GetLogger().Warnf("[ASSETS] addresses: %v", err)
		return 0
	}
	if len(hosts) > 0 {
		mark.Next = hosts[len(hosts)-1].ID
	}
	b, _ := json.Marshal(mark)
	if err := db.SetSetting(assetAddressSetting, string(b)); err != nil {
		return 0
	}
	return len(hosts)
}
