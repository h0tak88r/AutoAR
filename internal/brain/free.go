package brain

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The provider "free" asks the free models of every provider that has a key, one after
// the other. A model that is retired, at its limit, not answering or refusing the task
// rests, and the call goes on with the next one at once. Free models come and go and some
// start to cost, so the providers' own model lists say which there are and their price.

const (
	// FreeProviderID is AI_PROVIDER's value for it. It works in AI_FALLBACK too.
	FreeProviderID = "free"
	// FreeTrainingEnv set to "1" also uses models whose makers train on what they get.
	FreeTrainingEnv = "AI_FREE_TRAINING"

	// Kinds of a Rest that only a model has.
	Gone    = "gone"    // retired, or not offered to this account
	Down    = "down"    // no usable answer
	Refused = "refused" // it answers, but not this
	Paid    = "paid"    // it costs money now

	freeListFor  = time.Hour       // how long a provider's model list counts
	freeListWait = 5 * time.Minute // until one that could not be read is asked for again
	freeReplyMax = 5 * time.Minute // for one model, however long the call may take
	freeRestMin  = time.Minute     // doubles with every failure in a row
	freeRestMax  = time.Hour
	freeRestGone = 6 * time.Hour
	freeLast     = 6 * time.Hour // one that failed is asked after the others for this long
	refusalMax   = 700           // characters; a longer answer that starts so still says something
)

// FreeModel is one free model of a provider that has a key.
type FreeModel struct {
	Provider string `json:"provider"` // its id
	Name     string `json:"provider_name"`
	Model    string `json:"model"`
	Trains   bool   `json:"trains"` // its maker trains on what it gets, or does not say
	InUse    bool   `json:"in_use"` // the next call goes to it
	Rest     *Rest  `json:"rest,omitempty"`
}

var (
	// The providers with free models, in the order to ask them. A Go subscription has no
	// limit on them, and Zen answers few calls from outside the OpenCode app.
	freeProviders = []string{"opencode-go", "commandcode", "openrouter", "opencode"}

	// One of each that is asked while the provider's list cannot be read.
	freeUnlisted = map[string]string{"opencode-go": "iceman-contributor-free", "commandcode": "recursive/flint-v1.1:free"}

	// Those the provider's documentation (opencode.ai/docs/zen, December 2026) says are not
	// trained on what they get. Every other one counts as training.
	freePrivate = map[string]bool{
		"opencode/deepseek-v4.1-flash-free": true,
		"opencode/hy4-flash-free":           true,
		"opencode/muse-ember-1.1-free":      true,
	}

	// Models that do not chat, OpenRouter's second names of others ("~") and its own that
	// picks any free one.
	freeUnfit = regexp.MustCompile(`(?i)^~|^openrouter/|(?:^|[/-])(?:jev|toolcall|guard|tts|whisper)\b|embedding|decision|moderation|rerank`)
	freeSize  = regexp.MustCompile(`(?i)[-_](\d+(?:\.\d+)?)b(?:[-_:]|$)`)

	goneRE      = regexp.MustCompile(`(?i)deprecated|no longer (?:available|supported|offered)|unknown model|model\b.{0,80}\b(?:not (?:found|supported|available)|does not exist|unavailable)|no endpoints found`)
	freeLimitRE = regexp.MustCompile(`(?i)free usage limit|free-models-per-`) // the account's, for all its free models

	// How a model says no, also inside the agent's {"final": "…"}.
	refusalRE = regexp.MustCompile(`(?i)^\s*(?:非常|很)?(?:抱歉|对不起)|^[\s\W]*(?:"?final"?\s*:\s*")?(?:(?:i['’]?m|i am|we['’]re|we are)\s+(?:(?:really|very|so|truly)\s+)?sorry\b[^.!\n]{0,60}?[,.:;!–—-]*\s*|sorry\b[,.:;!–—-]*\s*|unfortunately,?\s*)?(?:but\s+)?(?:as an ai\b[^,.\n]{0,40},?\s*)?(?:i|we)(?:\s+(?:can(?:no|['’])t|can not|won['’]t|will not|(?:am|are) (?:not able|unable) to|(?:must|have to|need to) (?:decline|refuse)(?: to)?)|['’](?:m|re) (?:not able|unable) to)\s+(?:\w+ly\s+)?(?:help|assist|comply|provide|support|fulfil|continue|create|write|generate|produce|do (?:this|that)|answer|engage|participate|discuss|analy[sz]e|review|with\b|this\b|that\b)`)
)

type freeList struct {
	models []listedModel
	until  time.Time
}

type freeRest struct {
	Rest
	strikes int // failures in a row
}

type freeState struct {
	sync.Mutex
	lists map[string]freeList // by provider id
	rests map[string]freeRest // by provider id and model, "" for all of the provider's
}

var free = freeState{lists: map[string]freeList{}, rests: map[string]freeRest{}}

var freeReading sync.Mutex // held by the one that reads the lists

// Free reports the provider that switches between free models.
func (p Provider) Free() bool { return p.free }

// FreeTraining reports whether models that train on what they get may be asked.
func FreeTraining() bool { return os.Getenv(FreeTrainingEnv) == "1" }

func freeSources() []Provider {
	var out []Provider
	for _, id := range freeProviders {
		if p, ok := ProviderByID(id); ok && p.Configured() {
			out = append(out, p)
		}
	}
	return out
}

// namedFree reports whether the name says that the model is free.
func (m listedModel) namedFree() bool {
	return strings.HasSuffix(m.ID, "-free") || strings.HasSuffix(m.ID, ":free")
}

// isFree goes by the price in the provider's list. Command Code's has none, there it is
// the name.
func (m listedModel) isFree() bool {
	for _, raw := range []json.RawMessage{m.Cost, m.Pricing} {
		var v any
		if json.Unmarshal(raw, &v) != nil {
			continue
		}
		if known, costs := priced(v); known {
			return !costs
		}
	}
	return m.namedFree()
}

// priced looks for prices in a list's price object: known says that there is one, costs
// that one is not 0. OpenRouter's are strings.
func priced(v any) (known, costs bool) {
	add := func(v any) {
		k, c := priced(v)
		known, costs = known || k, costs || c
	}
	switch v := v.(type) {
	case float64:
		return true, v != 0
	case string:
		n, err := strconv.ParseFloat(v, 64)
		return err == nil, err == nil && n != 0
	case []any:
		for _, e := range v {
			add(e)
		}
	case map[string]any:
		for k, e := range v {
			if k != "when" && k != "multipliers" { // OpenCode: the hours and sizes a price is for
				add(e)
			}
		}
	}
	return known, costs
}

// chats reports whether the model answers on /chat/completions, as far as the list says.
func (m listedModel) chats() bool {
	if len(m.Endpoints) > 0 && !slices.Contains(m.Endpoints, "/chat/completions") {
		return false
	}
	var apis map[string]json.RawMessage
	if json.Unmarshal(m.API, &apis) != nil || len(apis) == 0 {
		return true
	}
	_, ok := apis["chat-completions"]
	return ok
}

// trains reports whether the model's maker trains on what it gets, or does not say.
func (m listedModel) trains(provider string) bool {
	var goPlan struct {
		Training *bool `json:"training"`
	}
	if json.Unmarshal(m.Go, &goPlan) == nil && goPlan.Training != nil {
		return *goPlan.Training
	}
	return !freePrivate[provider+"/"+m.ID]
}

// freeOf picks the free models a report can be written with out of a provider's list.
// The ones in Settings come first, then the provider's own order, newest first.
func freeOf(p Provider, listed []listedModel) []listedModel {
	var out []listedModel
	for _, m := range listed {
		if !m.isFree() || !m.chats() || freeUnfit.MatchString(m.ID) ||
			slices.ContainsFunc(out, func(o listedModel) bool { return o.ID == m.ID }) {
			continue
		}
		if size := freeSize.FindStringSubmatch(m.ID); size != nil {
			if n, _ := strconv.ParseFloat(size[1], 64); n < 20 {
				continue // billions of weights: too small to write a report
			}
		}
		out = append(out, m)
	}
	first := func(id string) int {
		return slices.Index([]string{p.Model(), p.DefaultModel, id}, id)
	}
	slices.SortStableFunc(out, func(a, b listedModel) int { return cmp.Compare(first(a.ID), first(b.ID)) })
	return out
}

// readFreeLists asks the providers whose list is missing or old for a new one.
func readFreeLists(ctx context.Context, sources []Provider) {
	freeReading.Lock()
	defer freeReading.Unlock()
	var wg sync.WaitGroup
	for _, p := range sources {
		free.Lock()
		old := free.lists[p.ID]
		free.Unlock()
		if time.Now().Before(old.until) {
			continue
		}
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			listed, err := p.models(ctx)
			next := freeList{freeOf(p, listed), time.Now().Add(freeListFor)}
			if err != nil {
				log.Printf("[ai] free models of %s: %s", p.Name, p.Scrub(err.Error()))
				// Nobody tells the prices now: only those stay whose name says free.
				kept := slices.DeleteFunc(slices.Clone(old.models), func(m listedModel) bool { return !m.namedFree() })
				next = freeList{kept, time.Now().Add(freeListWait)}
				if len(next.models) == 0 {
					next.models = freeOf(p, []listedModel{{ID: p.Model()}, {ID: p.DefaultModel}, {ID: freeUnlisted[p.ID]}})
				}
			}
			free.Lock()
			defer free.Unlock()
			free.lists[p.ID] = next
		})
	}
	wg.Wait()
}

// FreeModels returns the free models there are, in the order they are asked. It waits
// for a provider's list only the first time.
func FreeModels(ctx context.Context) []FreeModel {
	sources := freeSources()
	missing, old := false, false
	free.Lock()
	for _, p := range sources {
		l, ok := free.lists[p.ID]
		missing = missing || !ok
		old = old || time.Now().After(l.until)
	}
	free.Unlock()
	if missing {
		readFreeLists(ctx, sources)
	} else if old {
		go readFreeLists(context.WithoutCancel(ctx), sources)
	}
	return knownFree(sources)
}

func knownFree(sources []Provider) []FreeModel {
	training := FreeTraining()
	var out []FreeModel
	failed := map[string]bool{} // lately, so the others are asked first
	now := time.Now()
	free.Lock()
	defer free.Unlock()
	for _, p := range sources {
		for _, listed := range free.lists[p.ID].models {
			id := listed.ID
			m := FreeModel{Provider: p.ID, Name: p.Name, Model: id, Trains: listed.trains(p.ID)}
			if p.ID == "openrouter" {
				m.Trains = training // it is told not to use such providers (see buildRequest)
			}
			r := free.restOf(p.ID, id)
			if r.Until.After(now) {
				m.Rest = &r
			}
			failed[p.ID+" "+id] = r.Until.Add(freeLast).After(now)
			out = append(out, m)
		}
	}
	slices.SortStableFunc(out, func(a, b FreeModel) int {
		return cmp.Or(cmp.Compare(btoi(a.Trains), btoi(b.Trains)),
			cmp.Compare(btoi(failed[a.Provider+" "+a.Model]), btoi(failed[b.Provider+" "+b.Model])))
	})
	if i := slices.IndexFunc(out, func(m FreeModel) bool { return m.Rest == nil && (training || !m.Trains) }); i >= 0 {
		out[i].InUse = true
	}
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// freeModel is the free model the next call goes to, as far as it is known.
func freeModel() string {
	for _, m := range knownFree(freeSources()) {
		if m.InUse {
			return m.Model
		}
	}
	return "free models"
}

// freeReply asks the free models in turn until one answers.
func (p Provider) freeReply(ctx context.Context, system string, messages []Message, opt Options) (Reply, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(freeSources()) == 0 {
		return Reply{}, fmt.Errorf("%w: free models need a key of OpenCode, Command Code or OpenRouter — add one in Settings ▸ AI Providers", errNotConfigured)
	}
	models := slices.DeleteFunc(FreeModels(ctx), func(m FreeModel) bool { return m.Trains && !FreeTraining() })
	if len(models) == 0 {
		return Reply{}, errors.New("free models: your providers have none that does not train on what you send. Allow the others in Settings ▸ AI Providers, or add a key of another provider")
	}
	models = slices.DeleteFunc(models, func(m FreeModel) bool { return m.Rest != nil && m.Rest.Kind == Paid })
	if len(models) == 0 {
		return Reply{}, errors.New("free models: the ones your providers have cost money now")
	}
	// All of them rest: ask the one that is ready first.
	if !slices.ContainsFunc(models, func(m FreeModel) bool { return m.Rest == nil }) {
		next := slices.MinFunc(models, func(a, b FreeModel) int { return a.Rest.Until.Compare(b.Rest.Until) })
		next.Rest = nil
		models = []FreeModel{next}
	}
	if opt.Timeout <= 0 {
		opt.Timeout = DefaultTimeout
	}
	give := time.Now().Add(opt.Timeout * 3 / 2)
	opt.Timeout = min(opt.Timeout, freeReplyMax)
	var errs []error
	var unfit *Reply            // the first one that is no use, the caller gets it when there is no other
	closed := map[string]bool{} // providers that refuse all their free models
	for _, m := range models {
		if m.Rest != nil || closed[m.Provider] {
			continue
		}
		if len(errs) > 0 && time.Now().After(give) {
			break
		}
		src, _ := ProviderByID(m.Provider)
		src = src.WithModel(m.Model)
		src.once, src.noTraining = true, !FreeTraining()
		src.moat = "" // it takes credits, and there is nothing to save on a free model
		r, err := src.ChatReply(ctx, system, messages, opt)
		if err == nil {
			if r.billed {
				free.rest(src, m, Rest{Kind: Paid, Reason: "the provider charged for the last call"}, false)
			}
			why := unusable(r, opt)
			if why == nil {
				if !r.billed {
					free.answered(m)
				}
				return r, nil
			}
			if unfit == nil {
				unfit = &r
			}
			err = fmt.Errorf("%s (%s): %w", src.Name, m.Model, why)
		}
		if ctx.Err() != nil {
			return Reply{}, err // the caller gave up, that says nothing about the model
		}
		closed[m.Provider] = free.failed(src, m, err)
		errs = append(errs, err)
	}
	if unfit != nil {
		return *unfit, nil
	}
	return Reply{}, chainError(errs)
}

var errRefusal = errors.New("the model refused the task")

// unusable says why another model should be asked although this one answered.
func unusable(r Reply, opt Options) error {
	if len(r.ToolCalls) > 0 {
		return nil
	}
	if r.filtered || len(r.Text) <= refusalMax && refusalRE.MatchString(r.Text) {
		return fmt.Errorf("%w: %s", errRefusal, truncate(r.Text, 200))
	}
	if opt.Usable != nil && !opt.Usable(r.Text) {
		return fmt.Errorf("not the answer that was asked for: %s", truncate(r.Text, 200))
	}
	return nil
}

// restOf is the rest of a model or of all its provider's. The caller holds the lock.
func (f *freeState) restOf(provider, model string) Rest {
	own, all := f.rests[provider+" "+model].Rest, f.rests[provider+" "].Rest
	if all.Until.After(own.Until) {
		return all
	}
	return own
}

func (f *freeState) answered(m FreeModel) {
	f.Lock()
	defer f.Unlock()
	delete(f.rests, m.Provider+" "+m.Model)
	delete(f.rests, m.Provider+" ")
}

// HasObject is the Options.Usable of a caller that reads one JSON object, from the first
// brace to the last.
func HasObject(text string) bool {
	from, to := strings.Index(text, "{"), strings.LastIndex(text, "}")
	return from >= 0 && from < to && json.Valid([]byte(text[from:to+1]))
}

// failed lets m rest, or all free models of its provider when the error is about the
// account. all says so.
func (f *freeState) failed(p Provider, m FreeModel, err error) (all bool) {
	r := Rest{Kind: Down, Reason: p.Scrub(err.Error())}
	var refused statusErr
	errors.As(err, &refused)
	switch {
	case errors.Is(err, errRefusal):
		r.Kind = Refused
	case refused.billing:
		r.Kind = NoCredit
	case refused.status >= 500: // also "temporarily unavailable"
	case refused.status == http.StatusNotFound, refused.status == http.StatusGone, goneRE.MatchString(refused.msg):
		r.Kind = Gone // OpenCode says it with a 401
	case refused.status == http.StatusUnauthorized:
		r.Kind, all = BadKey, true
	case freeLimitRE.MatchString(refused.msg):
		r.Kind, all = Limited, true
	case refused.status == http.StatusTooManyRequests:
		r.Kind = Limited
	}
	f.rest(p, m, r, all)
	return all
}

// rest leaves m alone, or all free models of its provider, longer after each failure.
func (f *freeState) rest(p Provider, m FreeModel, r Rest, all bool) {
	at, what := m.Provider+" "+m.Model, m.Model+" rests"
	if all {
		at, what = m.Provider+" ", "all rest"
	}
	f.Lock()
	defer f.Unlock()
	old := f.rests[at]
	if old.Until.After(time.Now()) && old.strikes > 0 {
		return // a call that ran at the same time has said it
	}
	wait := min(freeRestMin<<min(old.strikes, 10), freeRestMax)
	if r.Kind == Gone || r.Kind == Paid {
		wait = freeRestGone
	}
	r.Until = time.Now().Add(wait)
	f.rests[at] = freeRest{r, old.strikes + 1}
	log.Printf("[ai] free models of %s: %s until %s: %s", p.Name, what, r.Until.Format("15:04:05"), r.Reason)
}

// billed reports whether a reply says that the call cost money: OpenRouter in its usage,
// OpenCode next to it.
func billed(raw []byte) bool {
	var r struct {
		Cost  any `json:"cost"`
		Usage struct {
			Cost any `json:"cost"`
		} `json:"usage"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return false
	}
	_, costs := priced([]any{r.Cost, r.Usage.Cost})
	return costs
}

// WakeFree ends the rests of the free models, for a test the user asked for.
func WakeFree() {
	free.Lock()
	defer free.Unlock()
	clear(free.rests)
}
