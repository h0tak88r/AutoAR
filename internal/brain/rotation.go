package brain

import (
	"errors"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// A provider can have several API keys, in one setting and separated by commas. AutoAR
// stays with one until the provider refuses it, lets that one rest and goes on with the
// next at once. With a single key nothing of this happens.

// The kinds of a Rest.
const (
	NoCredit = "credit" // the account is empty
	BadKey   = "key"    // the key is refused
	Limited  = "limit"  // a rate or usage limit
)

const (
	restAccount = 30 * time.Minute // someone has to fix the account
	restRefused = 5 * time.Minute
	restLimited = time.Minute
)

// Rest is why a key is left alone, and until when.
type Rest struct {
	Kind   string    `json:"kind"`
	Reason string    `json:"reason"`
	Until  time.Time `json:"until"`
}

var rotation = struct {
	sync.Mutex
	inUse map[string]string // by provider id
	rests map[string]Rest   // by provider id and key
}{inUse: map[string]string{}, rests: map[string]Rest{}}

// SplitKeys reads a list of keys, in order and without doubles.
func SplitKeys(list string) []string {
	var keys []string
	for _, k := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) }) {
		if k = strings.Trim(k, `"'`); k != "" && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// Keys returns the saved keys. The CLI's token is always one.
func (p Provider) Keys() []string {
	v := strings.TrimSpace(os.Getenv(p.KeyEnv))
	if p.cli && v != "" {
		return []string{v}
	}
	return SplitKeys(v)
}

// WithKey is p with this key and no other.
func (p Provider) WithKey(key string) Provider {
	p.key = key
	return p
}

// Key returns the key for the next call, "" when none is saved.
func (p Provider) Key() string {
	if p.key != "" {
		return p.key
	}
	keys := p.Keys()
	if len(keys) == 0 {
		return ""
	}
	rotation.Lock()
	defer rotation.Unlock()
	return p.pick(keys)
}

// pick returns the key in use or the first after it that does not rest. When all of
// them do, it is the one whose rest ends first. The caller holds the lock.
func (p Provider) pick(keys []string) string {
	from := max(slices.Index(keys, rotation.inUse[p.ID]), 0)
	now := time.Now()
	var first string
	var soonest time.Time
	for i := range keys {
		k := keys[(from+i)%len(keys)]
		until := rotation.rests[p.ID+" "+k].Until
		if !until.After(now) {
			return k
		}
		if first == "" || until.Before(soonest) {
			first, soonest = k, until
		}
	}
	return first
}

// Refused lets key rest and returns the one to go on with, "" when there is none.
func (p Provider) Refused(key string, r Rest) string {
	keys := p.Keys()
	n := slices.Index(keys, key)
	if n < 0 || len(keys) < 2 {
		return ""
	}
	rotation.Lock()
	defer rotation.Unlock()
	at := p.ID + " " + key
	now := time.Now()
	known := rotation.rests[at].Until.After(now)
	if !known || r.Until.After(rotation.rests[at].Until) {
		rotation.rests[at] = r
	}
	next := p.pick(keys)
	if now := rotation.inUse[p.ID]; now == key || !slices.Contains(keys, now) {
		rotation.inUse[p.ID] = next
	}
	resting := rotation.rests[p.ID+" "+next].Until.After(now)
	if !known { // else a call that ran at the same time has said it
		then := "no other key is free"
		if !resting {
			then = "going on with key " + strconv.Itoa(slices.Index(keys, next)+1)
		}
		log.Printf("[ai] %s: key %d rests until %s, %s: %s", p.Name, n+1, r.Until.Format("15:04:05"), then, p.Scrub(r.Reason))
	}
	if resting || p.key != "" {
		return ""
	}
	return next
}

// Resting returns the rest of key, if it has one now.
func (p Provider) Resting(key string) (Rest, bool) {
	rotation.Lock()
	defer rotation.Unlock()
	r := rotation.rests[p.ID+" "+key]
	return r, r.Until.After(time.Now())
}

// WakeKeys ends the rests of all keys: what they are asked for or pay with has changed.
func (p Provider) WakeKeys() {
	rotation.Lock()
	defer rotation.Unlock()
	for _, k := range p.Keys() {
		delete(rotation.rests, p.ID+" "+k)
	}
}

// worked ends the rest of a key that answered.
func (p Provider) worked(key string) {
	rotation.Lock()
	defer rotation.Unlock()
	delete(rotation.rests, p.ID+" "+key)
}

// refusal reads an error reply as one about the key. ok is false when another key
// would get the same reply.
func refusal(status int, err error) (r Rest, ok bool) {
	r = Rest{Reason: err.Error()}
	wait := restAccount
	switch {
	case errors.Is(err, errNotBilled):
		r.Kind = NoCredit
	case status == http.StatusUnauthorized:
		r.Kind = BadKey
	case status == http.StatusForbidden:
		r.Kind, wait = BadKey, restRefused
	case status == http.StatusTooManyRequests:
		r.Kind, wait = Limited, restLimited
	default:
		return r, false
	}
	r.Until = time.Now().Add(wait)
	return r, true
}
