// Package bbcatalog syncs a searchable catalog of bug-bounty programs from the
// operator's authenticated platform accounts and the public bug-bounties.as93.net
// aggregator. Only paying programs are kept — VDPs (recognition/swag-only) are
// dropped so a lookup never surfaces a non-paying program.
package bbcatalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

const as93TTL = 24 * time.Hour

// As93API is where the aggregator answers; tests have their own.
var As93API = "https://bug-bounties.as93.net/api"

// As93Program is one entry of the as93 aggregator's list. Its catalog source is for the
// keyword search only: the domains are what the site's readers wrote down, not a scope
// that a scan may follow.
type As93Program struct {
	Company    string   `json:"company"`
	URL        string   `json:"url"`
	Slug       string   `json:"slug"`
	Rewards    []string `json:"rewards"`
	SafeHarbor string   `json:"safe_harbor"`
	Domains    []string `json:"domains"`
	MinPayout  float64  `json:"min_payout"`
	MaxPayout  float64  `json:"max_payout"`
	Currency   string   `json:"currency"`
	Managed    *bool    `json:"managed"` // there only for the programs of a platform
}

type as93Response struct {
	Meta struct {
		Total     int    `json:"total"`
		Generated string `json:"generated"`
	} `json:"meta"`
	Programs []As93Program `json:"programs"`
}

var (
	as93Mu        sync.Mutex
	as93Cache     []As93Program
	as93FetchedAt time.Time

	as93Fetching sync.Mutex // held during a fetch: whoever comes meanwhile waits for its answer
)

// hasBounty reports whether a program pays a cash bounty (as opposed to a
// recognition/swag-only VDP). The as93 taxonomy tags paying programs "*bounty".
func hasBounty(rewards []string) bool {
	for _, r := range rewards {
		if strings.Contains(strings.ToLower(r), "bounty") {
			return true
		}
	}
	return false
}

// As93Programs returns the bounty-only aggregator programs. It serves the
// in-memory cache and refreshes in the background when older than 24h; the first
// call (cold cache) fetches synchronously.
func As93Programs() ([]As93Program, error) {
	cached, fresh := as93Cached()
	if len(cached) == 0 {
		return refreshAs93()
	}
	if !fresh && as93Fetching.TryLock() {
		utils.SafeGo("catalog:as93-refresh", func() {
			defer as93Fetching.Unlock()
			_, _ = readAs93() // ignore the error, keep serving the cache
		})
	}
	return cached, nil
}

// ForgetAs93 empties what was read of the aggregator, for tests.
func ForgetAs93() {
	as93Mu.Lock()
	as93Cache, as93FetchedAt = nil, time.Time{}
	as93Mu.Unlock()
	as93DetailMu.Lock()
	clear(as93Details)
	as93DetailMu.Unlock()
}

func as93Cached() (list []As93Program, fresh bool) {
	as93Mu.Lock()
	defer as93Mu.Unlock()
	return as93Cache, len(as93Cache) > 0 && time.Since(as93FetchedAt) <= as93TTL
}

// as93Get reads one answer of the site's API.
func as93Get(path string) ([]byte, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest(http.MethodGet, As93API+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AutoAR-catalog")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("as93 fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("as93 fetch: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

func refreshAs93() ([]As93Program, error) {
	as93Fetching.Lock()
	defer as93Fetching.Unlock()
	if cached, fresh := as93Cached(); fresh {
		return cached, nil // somebody else has just read it
	}
	return readAs93()
}

// readAs93 fetches, filters to bounty-only, and replaces the cache.
func readAs93() ([]As93Program, error) {
	body, err := as93Get("/programs.json")
	if err != nil {
		return nil, err
	}
	var parsed as93Response
	var wrongType *json.UnmarshalTypeError // one odd field of one program: the rest is read
	if err := json.Unmarshal(body, &parsed); err != nil && !errors.As(err, &wrongType) {
		return nil, fmt.Errorf("as93 parse: %w", err)
	}
	// A 200 with no programs (schema change, error page served as JSON) must
	// not replace the cache — nor, downstream, wipe the as93 catalog source.
	if len(parsed.Programs) == 0 {
		return nil, fmt.Errorf("as93 fetch: response carried no programs")
	}

	bounty := make([]As93Program, 0, len(parsed.Programs))
	for _, p := range parsed.Programs {
		if hasBounty(p.Rewards) {
			bounty = append(bounty, p)
		}
	}

	as93Mu.Lock()
	as93Cache = bounty
	as93FetchedAt = time.Now()
	as93Mu.Unlock()
	return bounty, nil
}
