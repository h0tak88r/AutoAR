package agent

import (
	"crypto/sha256"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
)

// The recorded traffic does not say which exchanges were released together.
// This registry keeps that for the last RaceHTTP calls, in memory only: ids,
// statuses and checksums, never a header or a body. After a restart a batch is
// unknown, which judgeRace reads as a doubt.

const (
	maxRaceBatchesPerTask = 64
	maxRaceBatches        = 1024
	maxRaceAnswer         = 64 << 10 // of a body that is compared
)

type raceAttempt struct {
	exchangeID string
	round      int
	request    [sha256.Size]byte
	safe       bool // GET, HEAD or OPTIONS, which should change nothing
	status     int  // 0 without an answer
	accepted   bool // 2xx, or a redirect that is not to a login page
	answer     [sha256.Size]byte
}

type raceBatch struct {
	task     string
	attempts []raceAttempt
}

type raceRegistry struct {
	mu      sync.Mutex
	batches []*raceBatch // the oldest first, never changed once added
}

var raceBatches raceRegistry

func (r *raceRegistry) add(b *raceBatch) {
	r.mu.Lock()
	defer r.mu.Unlock()
	first, count := -1, 0
	for i, old := range r.batches {
		if old.task == b.task {
			if first < 0 {
				first = i
			}
			count++
		}
	}
	switch {
	case count >= maxRaceBatchesPerTask:
		r.batches = slices.Delete(r.batches, first, first+1)
	case len(r.batches) >= maxRaceBatches:
		r.batches = slices.Delete(r.batches, 0, 1)
	}
	r.batches = append(r.batches, b)
}

// find returns the batch of the task that holds the exchange, nil without one.
func (r *raceRegistry) find(task, exchangeID string) *raceBatch {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, b := range r.batches {
		if b.task == task && slices.ContainsFunc(b.attempts, func(a raceAttempt) bool { return a.exchangeID == exchangeID }) {
			return b
		}
	}
	return nil
}

// DropRaceBatches forgets the batches of a deleted task.
func DropRaceBatches(taskID int64) {
	raceBatches.mu.Lock()
	defer raceBatches.mu.Unlock()
	task := strconv.FormatInt(taskID, 10)
	raceBatches.batches = slices.DeleteFunc(raceBatches.batches, func(b *raceBatch) bool { return b.task == task })
}

// Two answers to one request often differ in an id or a time alone.
var raceVolatileRe = regexp.MustCompile(`[0-9a-fA-F]{12,}|\d+`)

// newRaceBatch reads the attempts of a RaceHTTP call, which holds the requests
// of the first round, then those of the second, and so on.
func newRaceBatch(task string, requests []wire.RawHTTPRequest, attempts []wire.RawHTTPResult) *raceBatch {
	b := &raceBatch{task: task, attempts: make([]raceAttempt, 0, len(attempts))}
	for i, a := range attempts {
		req := requests[i%len(requests)]
		method := strings.ToUpper(wireRequestMethod(req))
		out := raceAttempt{
			exchangeID: a.ExchangeID, round: i / len(requests), status: a.StatusCode,
			safe:    method == "GET" || method == "HEAD" || method == "OPTIONS",
			request: sha256.Sum256(slices.Concat([]byte(req.URL), []byte{0}, a.RequestHead, []byte{0}, a.RequestBody)),
		}
		headers := make([]traffic.HARHeader, len(a.Headers))
		for j, h := range a.Headers {
			headers[j] = traffic.HARHeader{Name: h.Name, Value: h.Value}
		}
		x := citedExchange{AccessExchange: traffic.AccessExchange{URL: req.URL, Answer: traffic.NewAccessAnswer(a.StatusCode, headers, a.ResponseBody, true)}}
		body := x.Answer.Body
		if !x.Answer.Whole {
			body = a.ResponseBody
		}
		body = body[:min(len(body), maxRaceAnswer)]
		out.accepted = x.succeeded() || x.redirects() && !x.toLogin()
		out.answer = sha256.Sum256(raceVolatileRe.ReplaceAll(slices.Concat([]byte(x.header("Location")), []byte{0}, body), []byte("#")))
		b.attempts = append(b.attempts, out)
	}
	return b
}

// refusedBySecond reports an answer that a request gets because another one was
// there first. A login or a rate limit refuses for another reason.
func refusedBySecond(status int) bool {
	return status >= 400 && status < 500 && status != 401 && status != 408 && status != 429
}

// wonTwice reports whether the request of the cited exchange was accepted more
// than once in a round, always with the same answer, although the target refuses
// its repetition: in this batch, or in the serial control when controlRefused says
// so. Two kinds of accepted answer can be a success and a polite refusal, and prove
// nothing.
func (b *raceBatch) wonTwice(cited string, controlRefused func(exchangeID string) bool) bool {
	type key struct {
		round   int
		request [sha256.Size]byte
	}
	wins := map[key][]raceAttempt{}
	refused := map[[sha256.Size]byte]bool{}
	for _, a := range b.attempts {
		if a.accepted && !a.safe {
			k := key{a.round, a.request}
			wins[k] = append(wins[k], a)
		}
		if refusedBySecond(a.status) || controlRefused(a.exchangeID) {
			refused[a.request] = true
		}
	}
	for k, won := range wins {
		other := func(a raceAttempt) bool { return a.status != won[0].status || a.answer != won[0].answer }
		if len(won) > 1 && refused[k.request] && !slices.ContainsFunc(won, other) &&
			slices.ContainsFunc(b.attempts, func(a raceAttempt) bool { return a.exchangeID == cited && a.request == k.request }) {
			return true
		}
	}
	return false
}

// wonOnce reports a batch of one repeated request, every attempt of which was
// answered, where the target accepted a single one of all rounds and refused the
// others. A coupon that every round redeems once was redeemed too often, and wrong
// codes that are all refused can be more than the target lets anyone try.
func (b *raceBatch) wonOnce() bool {
	wins := 0
	for _, a := range b.attempts {
		if a.request != b.attempts[0].request || !a.accepted && (a.status < 400 || a.status > 499) {
			return false
		}
		if a.accepted {
			wins++
		}
	}
	return wins == 1
}
