package agent

import (
	"context"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// Spend per target host against what it gave, to keep a task from pouring its
// budget into one host because it already spent much there. It is advice for the
// planner and a tie-break between intents of the same priority. It caps nothing.

const (
	hostYieldFinding = 5.0  // worth of a finding, in facts
	hostYieldFacts   = 5    // facts of one run that count
	hostSpendDecay   = 0.95 // weight that older runs keep after each later run
	hostMinRuns      = 3    // runs on a host before it gets a pressure
	hostMinTaskRuns  = 5    // runs of the task before any host gets one
	hostMinShare     = 0.1  // share of the requests of a run below which a host is not charged
	hostBudgetShown  = 8
	maxHostBudget    = 512 // hosts, and intents under way, kept per task

	// HostPressureHigh is the pressure from which an intent on the host goes after
	// the other intents of the same priority.
	HostPressureHigh = 0.25
)

// HostPressure is one host of a task: totals since the server started, and Mu,
// from 0 (no reason to hold back) towards 1 (it took most of the recent spend and
// gave much less for it than the other hosts).
type HostPressure struct {
	Host     string
	Runs     int
	Spent    Spend
	Findings int
	Facts    int
	Mu       float64
}

type hostSpend struct {
	HostPressure
	tokens, cost, yield, weight float64 // recent, decayed; weight counts runs
}

// HostBudget meters the hosts of one task. The zero value is ready to use.
type HostBudget struct {
	mu            sync.Mutex
	hosts         map[string]*hostSpend
	requests      map[int64]map[string]int // running intent -> host -> requests
	finished      map[int64]struct{}       // finished intents whose late requests are ignored
	finishedOrder []int64                  // FIFO order of finished, capped at maxHostBudget
	runs          int
	unpricedRuns  int
	unpriced      bool // a run had no cost: compare tokens
	last          map[string]float64
}

// HostAllocation identifies one finished run's host shares so cost reconciled
// after Finish can be applied to the same hosts.
type HostAllocation struct {
	owner      *HostBudget
	runSeq     int
	shares     map[string]float64
	costMicros int64
	unpriced   bool
}

// Start opens a run of intentID, clearing any finished tombstone and stale
// request counts so a re-run starts empty and counts its own requests.
func (b *HostBudget) Start(intentID int64) {
	if b == nil || intentID <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.requests, intentID)
	if _, ok := b.finished[intentID]; ok {
		delete(b.finished, intentID)
		if i := slices.Index(b.finishedOrder, intentID); i >= 0 {
			b.finishedOrder = slices.Delete(b.finishedOrder, i, i+1)
		}
	}
}

func (b *HostBudget) markFinishedLocked(intentID int64) {
	if intentID <= 0 {
		return
	}
	if b.finished == nil {
		b.finished = map[int64]struct{}{}
	}
	if _, ok := b.finished[intentID]; ok {
		return
	}
	if len(b.finished) >= maxHostBudget && len(b.finishedOrder) > 0 {
		delete(b.finished, b.finishedOrder[0])
		copy(b.finishedOrder, b.finishedOrder[1:])
		b.finishedOrder = b.finishedOrder[:len(b.finishedOrder)-1]
	}
	b.finished[intentID] = struct{}{}
	b.finishedOrder = append(b.finishedOrder, intentID)
}

// Request counts one request of a running intent to a host.
func (b *HostBudget) Request(intentID int64, host string) {
	if b == nil || intentID <= 0 || host == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, done := b.finished[intentID]; done {
		return
	}
	if b.requests == nil {
		b.requests = map[int64]map[string]int{}
	}
	m := b.requests[intentID]
	if m == nil {
		if len(b.requests) >= maxHostBudget {
			return
		}
		m = map[string]int{}
		b.requests[intentID] = m
	}
	if _, ok := m[host]; ok || len(m) < maxHostBudget {
		m[host]++
	}
}

// Finish charges a finished run to the hosts it sent requests to, by their share
// of the requests. A run that sent none is charged to no host.
func (b *HostBudget) Finish(intentID int64, spent Spend, wrote WriteCounts) {
	b.FinishAllocation(intentID, spent, wrote)
}

// FinishAllocation is Finish returning an allocation handle for reconciling
// late cost updates into the same hosts (nil when nothing was charged).
func (b *HostBudget) FinishAllocation(intentID int64, spent Spend, wrote WriteCounts) *HostAllocation {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	requests := b.requests[intentID]
	delete(b.requests, intentID)
	b.markFinishedLocked(intentID)
	if spent.Turns == 0 {
		return nil
	}
	total := 0
	for _, n := range requests {
		total += n
	}
	charged := 0
	for host, n := range requests {
		if float64(n) < hostMinShare*float64(total) {
			delete(requests, host)
			continue
		}
		charged += n
	}
	if charged == 0 {
		return nil
	}
	for _, h := range b.hosts {
		h.tokens *= hostSpendDecay
		h.cost *= hostSpendDecay
		h.yield *= hostSpendDecay
		h.weight *= hostSpendDecay
	}
	b.runs++
	unpriced := spent.CostMicros <= 0
	if unpriced {
		b.unpricedRuns++
		b.unpriced = true
	}
	yield := hostYieldFinding*float64(wrote.Findings) + float64(min(wrote.Facts, hostYieldFacts))
	shares := make(map[string]float64, len(requests))
	for host, n := range requests {
		h := b.hosts[host]
		if h == nil {
			if len(b.hosts) >= maxHostBudget {
				continue
			}
			if b.hosts == nil {
				b.hosts = map[string]*hostSpend{}
			}
			h = &hostSpend{HostPressure: HostPressure{Host: host}}
			b.hosts[host] = h
		}
		share := float64(n) / float64(charged)
		shares[host] = share
		part := Spend{
			Tokens:     int64(math.Round(share * float64(spent.Tokens))),
			Turns:      int64(math.Round(share * float64(spent.Turns))),
			CostMicros: int64(math.Round(share * float64(spent.CostMicros))),
		}
		h.Runs++
		h.Spent.Tokens += part.Tokens
		h.Spent.Turns += part.Turns
		h.Spent.CostMicros += part.CostMicros
		h.Findings += wrote.Findings
		h.Facts += wrote.Facts
		h.tokens += share * float64(spent.Tokens)
		h.cost += share * float64(spent.CostMicros)
		h.yield += share * yield
		h.weight++
	}
	if len(shares) == 0 {
		return nil
	}
	return &HostAllocation{
		owner:      b,
		runSeq:     b.runs,
		shares:     shares,
		costMicros: max(spent.CostMicros, 0),
		unpriced:   unpriced,
	}
}

// AddCostMicros applies cost reconciled after FinishAllocation to the same
// hosts, decayed to match any runs that finished in the meantime.
func (b *HostBudget) AddCostMicros(alloc *HostAllocation, costMicros int64) {
	if b == nil || alloc == nil || alloc.owner != b || costMicros <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	oldCost := alloc.costMicros
	newCost := oldCost + costMicros
	alloc.costMicros = newCost
	decay := math.Pow(hostSpendDecay, float64(max(0, b.runs-alloc.runSeq)))
	for host, share := range alloc.shares {
		h := b.hosts[host]
		if h == nil {
			continue
		}
		oldPart := int64(math.Round(share * float64(oldCost)))
		newPart := int64(math.Round(share * float64(newCost)))
		h.Spent.CostMicros += newPart - oldPart
		h.cost += share * float64(costMicros) * decay
	}
	if alloc.unpriced && alloc.costMicros > 0 {
		alloc.unpriced = false
		if b.unpricedRuns > 0 {
			b.unpricedRuns--
		}
		b.unpriced = b.unpricedRuns > 0
	}
}

// Pressure computes Mu for the hosts that keep accepts (nil keeps all), highest
// first. It is nil when there is nothing to compare: fewer than two hosts, or too
// few runs.
//
// With S the recent spend of a host, Y its recent yield, and a the average recent
// spend per host and run, the rate of a host is (Y+1)/(S+a): the added terms keep
// one lucky or empty run from deciding. Mu is the share of the host in the recent
// spend times how far its rate is below the rate of all hosts together.
func (b *HostBudget) Pressure(keep func(host string) bool) []HostPressure {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	hosts := make([]hostSpend, 0, len(b.hosts))
	for _, h := range b.hosts {
		hosts = append(hosts, *h)
	}
	runs, unpriced := b.runs, b.unpriced
	b.mu.Unlock()

	kept := hosts[:0]
	for _, h := range hosts {
		if keep == nil || keep(h.Host) {
			kept = append(kept, h)
		}
	}
	hosts = kept
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Host < hosts[j].Host })
	spend := func(h hostSpend) float64 {
		if unpriced {
			return h.tokens
		}
		return h.cost
	}
	var sumS, sumY, weight float64
	for _, h := range hosts {
		sumS += spend(h)
		sumY += h.yield
		weight += h.weight
	}
	var out []HostPressure
	last := map[string]float64{}
	if len(hosts) >= 2 && runs >= hostMinTaskRuns && sumS > 0 {
		a := sumS / weight
		k := float64(len(hosts))
		all := (sumY + k) / (sumS + k*a)
		for _, h := range hosts {
			p := h.HostPressure
			if h.Runs >= hostMinRuns {
				rate := (h.yield + 1) / (spend(h) + a)
				p.Mu = math.Round(100*spend(h)/sumS*max(0, 1-rate/all)) / 100
			}
			last[p.Host] = p.Mu
			out = append(out, p)
		}
		sort.SliceStable(out, func(i, j int) bool { return out[i].Mu > out[j].Mu })
	}
	b.mu.Lock()
	b.last = last
	b.mu.Unlock()
	return out
}

// HighHosts lists the hosts that had a high pressure when Pressure last ran.
func (b *HostBudget) HighHosts() []string {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for host, mu := range b.last {
		if mu >= HostPressureHigh {
			out = append(out, host)
		}
	}
	sort.Strings(out)
	return out
}

// SpendMeter adds up the calls of one run, with or without a budget.
type SpendMeter struct {
	mu     sync.Mutex
	factor float64
	spent  Spend
}

func NewSpendMeter() *SpendMeter { return &SpendMeter{factor: BudgetCacheFactorFromEnv()} }

func (m *SpendMeter) Record(u llm.Usage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.spent = addUsage(m.spent, u, 0, m.factor)
}

func (m *SpendMeter) Spent() Spend {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.spent
}

// HostCooldown is a host that banned this client for a while.
type HostCooldown struct {
	Host   string
	Until  time.Time
	Status int
	Stated bool // the host gave the end itself
}

// HostSignals is what the engine knows about the hosts of a task at the start of
// a planner round, and about the branches of its work.
type HostSignals struct {
	Cooldowns []HostCooldown
	Pressure  []HostPressure
	Spent     []SpentBranch
}

type hostSignalsKey struct{}

// WithHostSignals attaches the host signals of one planner round to ctx.
func WithHostSignals(ctx context.Context, s HostSignals) context.Context {
	return context.WithValue(ctx, hostSignalsKey{}, s)
}

const hostCooldownNote = "These hosts refuse this client for now. ARTEX starts no intent on them, keeps the open ones, sends one light request when the cooldown ends and goes on by itself. Do not add an intent that is already open, and do not look for a way around the ban. Plan work on the other hosts, or work that needs no request."

const hostBudgetNote = "Advice, not a limit. mu goes from 0 to 1: a high mu means that the host took much of the recent spend and gave less for it than the others. What was already spent on it is no reason to go on: prefer another host or a new approach, unless you hold a concrete lead there."

// addHostSignals writes the host signals of the round to its overview. The host
// names come from requests, so only the characters of a host name are kept.
func addHostSignals(ctx context.Context, overview map[string]any) {
	s, _ := ctx.Value(hostSignalsKey{}).(HostSignals)
	if len(s.Cooldowns) > 0 {
		hosts := make([]map[string]any, 0, len(s.Cooldowns))
		for _, c := range s.Cooldowns[:min(len(s.Cooldowns), hostBudgetShown)] {
			hosts = append(hosts, map[string]any{
				"host": plainHost(c.Host), "until": c.Until.UTC().Format(time.RFC3339), "http_status": c.Status, "end_given_by_host": c.Stated,
			})
		}
		overview["host_cooldowns"] = map[string]any{"note": hostCooldownNote, "hosts": hosts}
	}
	if len(s.Pressure) > 0 {
		hosts := make([]map[string]any, 0, len(s.Pressure))
		for _, p := range s.Pressure[:min(len(s.Pressure), hostBudgetShown)] {
			h := map[string]any{
				"host": plainHost(p.Host), "mu": p.Mu, "runs": p.Runs, "tokens": p.Spent.Tokens, "turns": p.Spent.Turns,
				"findings": p.Findings, "facts": p.Facts,
			}
			if p.Spent.CostMicros > 0 {
				h["cost"] = FormatCostMicros(p.Spent.CostMicros)
			}
			hosts = append(hosts, h)
		}
		overview["host_budget"] = map[string]any{"note": hostBudgetNote, "hosts": hosts}
	}
	if len(s.Spent) > 0 {
		overview["verify_budget"] = verifyBudgetSignal(s.Spent)
	}
}

func plainHost(host string) string {
	host = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-:[]", r) {
			return r
		}
		return -1
	}, host)
	return host[:min(len(host), 120)]
}
