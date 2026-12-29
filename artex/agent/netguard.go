package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/sandbox"
)

// NetworkGuard connects the agents to the scope guard (package scopeguard),
// which decides on every connection of the processes they start. The run is the
// one in ctx (RunInfoFrom).
type NetworkGuard struct {
	// ShellEnv is the environment that gives a process the run's network identity.
	ShellEnv func(ctx context.Context) []string
	// Policy is the scope of the run, for what the server sends itself.
	Policy func(ctx context.Context) *sandbox.EgressPolicy
	// Refused is a note on the hosts refused to the hunt since t, or "". call is the
	// input and the output of the tool: a host that did not answer is news only to the
	// worker whose command names it, not to the others of the hunt.
	Refused func(ctx context.Context, since time.Time, call string) string
	// Send is asked before a request of RawHTTP or RaceHTTP goes out, one of total that its
	// call sends without a pause (wireguard.go). It puts on h what the program demands and
	// waits for the hunt's rate. An error means: send nothing.
	Send func(ctx context.Context, method, url string, h http.Header, body []byte, total int) error
	// Ask puts a host that the scope of a hunt does not list before the operator, for the
	// tool network_access. It does not wait. status and next are what the agent reads.
	Ask func(ctx context.Context, taskID int64, host, reason string) (status, next string, err error)
}

var networkGuard atomic.Pointer[NetworkGuard]

// SetNetworkGuard installs the guard; nil means there is none.
func SetNetworkGuard(g *NetworkGuard) { networkGuard.Store(g) }

// NetworkGuarded reports whether the scope guard is on.
func NetworkGuarded() bool { return networkGuard.Load() != nil }

// EgressEnforced reports whether a run may reach the hosts of its scope only,
// through the sandbox's proxy or the scope guard.
func EgressEnforced() bool { return SandboxRequired() || NetworkGuarded() }

func networkEnv(ctx context.Context) []string {
	if g := networkGuard.Load(); g != nil {
		return g.ShellEnv(ctx)
	}
	return nil
}

// askThroughGuard answers network_access when the scope guard is on, which needs no Docker
// for it. false: there is no guard to ask.
func askThroughGuard(ctx context.Context, taskID int64, host, reason string) (actool.Result, bool) {
	g := networkGuard.Load()
	if g == nil || g.Ask == nil || taskID <= 0 || SandboxRequired() {
		return actool.Result{}, false
	}
	status, next, err := g.Ask(ctx, taskID, host, reason)
	if err != nil {
		return actool.Errorf("NETWORK_POLICY_UNAVAILABLE: " + err.Error() + "; the operator was not asked and nothing was opened"), true
	}
	res, err := jsonResult(map[string]any{"host": host, "status": status, "next_action": next, "connection_attempted": false})
	return res, err == nil
}

// WithRefusals adds to a tool's result which hosts the scope guard refused while
// it ran: the program itself often reports a failed connection and no more.
func WithRefusals(t actool.CoreTool) actool.CoreTool { return refusalTool{t} }

type refusalTool struct{ actool.CoreTool }

func (t refusalTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	start := time.Now()
	res, err := t.CoreTool.Call(ctx, in, tc)
	return noteRefusals(ctx, start, in, res), err
}

func noteRefusals(ctx context.Context, start time.Time, in json.RawMessage, res actool.Result) actool.Result {
	g := networkGuard.Load()
	if g == nil {
		return res
	}
	if note := g.Refused(ctx, start, string(in)+res.Flatten()); note != "" {
		res.Content = append(res.Content[:len(res.Content):len(res.Content)], actool.Text(note).Content...)
	}
	return res
}

// networkGuardBlock tells an agent about the network its commands are in.
func networkGuardBlock() string {
	if !NetworkGuarded() {
		return ""
	}
	var b strings.Builder
	b.WriteString(`
[Network: a scope guard is on. Operator setting, not a target fact.]
Commands and tools reach the hosts in scope only. For any other host you get an HTTP 403 with the header X-Artex-Refused, a failed TLS handshake, a closed connection or a refused DNS answer, and the result of the command names the host. That is the guard's answer, not the target's.
When such a host belongs to the target, or your check cannot go on without it, ask for it once with network_access, if you have that tool, and give your own reason. It works here without Docker. The operator opens the host for this hunt with one click. Do not wait for it: go on with other work. A host that the program excludes, a private address and a host the operator refused stay closed, by any program or address.
A request that deletes or changes something is refused when a recorded answer shows that it belongs to somebody else. Any other reaches the target and cannot be undone: delete only what this task created or what its test accounts own, and when you do not know whose something is, read it first.
The guard answers every connection first, so a plain "connected" does not prove an open port: use nmap or curl, or wait for data.
`)
	if p := egress.CurrentProfile(); p.RPS > 0 {
		fmt.Fprintf(&b, "At most %s requests a second go to one host. A 429 with the header X-Artex-Refused is this limit, not the target: use fewer threads and a lower rate.",
			strconv.FormatFloat(p.RPS, 'f', -1, 64))
		if p.Burst > 1 {
			fmt.Fprintf(&b, " Up to %d requests leave at the same moment when nothing was sent to the host for %s seconds.",
				min(p.Burst, 10), strconv.FormatFloat(float64(p.Burst)/p.RPS, 'f', -1, 64))
		}
		b.WriteString("\n")
	}
	return b.String()
}
