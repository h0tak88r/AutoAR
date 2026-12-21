package rawhttp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Barrier-synchronized race engine.
//
// Each round pre-dials Parallel connections, waits for all of them to be ready,
// then releases every goroutine at once so the requests hit the server as close
// to simultaneously as goroutine scheduling allows. An optional between-rounds
// request is sent serially between rounds (e.g. to reset or re-read state).
// Responses are grouped into buckets keyed by (status, body-skeleton, header
// fingerprint, Set-Cookie presence): more than one bucket for identical
// concurrent requests is the race signal.
//
// Safety: the run is refused unless the planned total wire requests stays within
// MaxTotalRequests, Rounds is 1..MaxRounds and Parallel is >= 1. The Client is
// already bound to a single scope-checked host.

// RaceConfig describes a race run.
type RaceConfig struct {
	Request    *RawRequest // the request raced in every slot of every round
	Parallel   int         // concurrent requests per round (>= 1)
	Rounds     int         // number of rounds (1..MaxRounds)
	BetweenReq *RawRequest // optional, sent once between consecutive rounds
}

// plannedTotal is the total wire requests the config will send.
func (cfg RaceConfig) plannedTotal() int {
	total := cfg.Parallel * cfg.Rounds
	if cfg.BetweenReq != nil && cfg.Rounds > 1 {
		total += cfg.Rounds - 1
	}
	return total
}

// Validate enforces the safety ceilings. It returns a descriptive error and
// does not send anything when the config is out of bounds.
func (cfg RaceConfig) Validate() error {
	if cfg.Request == nil {
		return fmt.Errorf("rawhttp: race requires a request")
	}
	if cfg.Parallel < 1 {
		return fmt.Errorf("rawhttp: parallel must be >= 1")
	}
	if cfg.Rounds < 1 || cfg.Rounds > MaxRounds {
		return fmt.Errorf("rawhttp: rounds must be between 1 and %d", MaxRounds)
	}
	if total := cfg.plannedTotal(); total > MaxTotalRequests {
		return fmt.Errorf("refused: %d planned wire requests exceeds the %d-request hard cap (authorized race testing, not load testing)", total, MaxTotalRequests)
	}
	return nil
}

// SlotResult is one request's outcome within the race.
type SlotResult struct {
	Round    int
	Index    int
	Response *RawResponse
	Err      string
}

// Bucket groups responses that look alike.
type Bucket struct {
	Fingerprint string   `json:"fingerprint"`
	Count       int      `json:"count"`
	StatusCode  int      `json:"status_code"`
	HeaderNames []string `json:"header_names"`
	SetCookie   bool     `json:"set_cookie"`
	BodyPreview string   `json:"body_preview"`
	IsError     bool     `json:"is_error,omitempty"`
	Sample      struct {
		Round int `json:"round"`
		Index int `json:"index"`
	} `json:"sample"`
}

// RaceResult is the outcome of a race run.
type RaceResult struct {
	Host      string   `json:"host"`
	Target    string   `json:"target"`
	Rounds    int      `json:"rounds"`
	Parallel  int      `json:"parallel"`
	TotalSent int      `json:"total_sent"`
	Buckets   []Bucket `json:"buckets"`
	ElapsedMs int64    `json:"elapsed_ms"`
	Signal    string   `json:"signal"`
	Note      string   `json:"note"`
}

// Race runs the configured race and returns the bucketed result.
func (c *Client) Race(ctx context.Context, cfg RaceConfig) (*RaceResult, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	start := time.Now()
	var all []SlotResult
	for round := 1; round <= cfg.Rounds; round++ {
		all = append(all, c.runRound(ctx, round, cfg.Parallel, cfg.Request)...)
		if cfg.BetweenReq != nil && round < cfg.Rounds {
			_, _ = c.Send(ctx, cfg.BetweenReq)
		}
	}
	res := &RaceResult{
		Host:      c.host,
		Target:    cfg.Request.Target,
		Rounds:    cfg.Rounds,
		Parallel:  cfg.Parallel,
		TotalSent: len(all),
		Buckets:   bucketResults(all),
		ElapsedMs: time.Since(start).Milliseconds(),
		Note:      "identical concurrent requests; more than one bucket means they did not all take the same path",
	}
	if len(res.Buckets) > 1 {
		res.Signal = "multiple response buckets => possible race condition, confirm by hand"
	} else {
		res.Signal = "single response bucket => no divergence observed"
	}
	return res, nil
}

// runRound pre-dials Parallel connections, releases them at a barrier and
// collects the results. A connection that fails to dial still produces a
// SlotResult (an error slot) so the counts stay honest.
func (c *Client) runRound(ctx context.Context, round, parallel int, req *RawRequest) []SlotResult {
	results := make([]SlotResult, parallel)
	var ready sync.WaitGroup
	var done sync.WaitGroup
	release := make(chan struct{})
	ready.Add(parallel)
	done.Add(parallel)

	for i := 0; i < parallel; i++ {
		go func(idx int) {
			defer done.Done()
			conn, derr := c.dial(ctx)
			ready.Done()
			<-release
			if derr != nil {
				results[idx] = SlotResult{Round: round, Index: idx, Err: derr.Error()}
				return
			}
			defer conn.Close()
			resp, err := c.exchange(conn, req.Clone())
			sr := SlotResult{Round: round, Index: idx, Response: resp}
			if err != nil {
				sr.Err = err.Error()
			}
			results[idx] = sr
		}(i)
	}

	ready.Wait()   // every goroutine has dialed and is parked on <-release
	close(release) // fire the whole round at once
	done.Wait()
	return results
}

var (
	wsRun    = regexp.MustCompile(`\s+`)
	digitRun = regexp.MustCompile(`\d+`)
)

// bodySkeleton normalizes a body so responses that differ only in volatile
// tokens (ids, timestamps) collapse together while genuinely different bodies
// stay apart: digit runs become "#", whitespace runs collapse, and the result
// is capped.
func bodySkeleton(body []byte) string {
	s := string(body)
	s = wsRun.ReplaceAllString(s, " ")
	s = digitRun.ReplaceAllString(s, "#")
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// bucketResults groups slot results by their response fingerprint.
func bucketResults(results []SlotResult) []Bucket {
	byKey := map[string]*Bucket{}
	var order []string
	for _, r := range results {
		var key string
		var b *Bucket
		if r.Response == nil || (r.Err != "" && r.Response.StatusLine == "") {
			msg := r.Err
			if msg == "" {
				msg = "no response"
			}
			key = "error:" + msg
			if existing := byKey[key]; existing != nil {
				b = existing
			} else {
				b = &Bucket{Fingerprint: key, IsError: true, BodyPreview: msg}
				b.Sample.Round, b.Sample.Index = r.Round, r.Index
				byKey[key] = b
				order = append(order, key)
			}
			b.Count++
			continue
		}
		resp := r.Response
		names := resp.HeaderNames()
		skel := bodySkeleton(resp.Body)
		raw := fmt.Sprintf("%d|%s|cookie=%v|%s", resp.StatusCode, strings.Join(names, ","), resp.HasSetCookie(), skel)
		sum := sha256.Sum256([]byte(raw))
		key = hex.EncodeToString(sum[:8])
		if existing := byKey[key]; existing != nil {
			b = existing
		} else {
			b = &Bucket{
				Fingerprint: key,
				StatusCode:  resp.StatusCode,
				HeaderNames: names,
				SetCookie:   resp.HasSetCookie(),
				BodyPreview: skel,
			}
			b.Sample.Round, b.Sample.Index = r.Round, r.Index
			byKey[key] = b
			order = append(order, key)
		}
		b.Count++
	}

	buckets := make([]Bucket, 0, len(order))
	for _, k := range order {
		buckets = append(buckets, *byKey[k])
	}
	// Largest bucket first, stable on fingerprint for determinism.
	sort.SliceStable(buckets, func(i, j int) bool {
		if buckets[i].Count != buckets[j].Count {
			return buckets[i].Count > buckets[j].Count
		}
		return buckets[i].Fingerprint < buckets[j].Fingerprint
	})
	return buckets
}
