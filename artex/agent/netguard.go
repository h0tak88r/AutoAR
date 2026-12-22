package agent

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"

	actool "github.com/Autumn-27/norma/tool"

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

// networkGuardBlock tells an agent what a refusal of the scope guard looks like.
func networkGuardBlock() string {
	if !NetworkGuarded() {
		return ""
	}
	return `[Scope guard: on. Set by the operator, not a target fact.]
Every connection and every DNS lookup of your commands is checked against the scope of this hunt, whatever program makes it and however it connects. A host out of scope is refused before anything is sent to it. You see an HTTP 403 with the header X-Artex-Refused, a failed TLS handshake, a closed connection or a refused DNS answer, and the result of your command names the host.
A refusal is final. Do not repeat the request, do not look for another way to the host, and do not report the refusal as behavior of the target. Go on with what is in scope.
Deleting is checked too: while traffic is recorded, a request that deletes (DELETE, a method override, a path such as /delete) passes only for what this hunt created itself on that host or what is known to belong to one of its test accounts. Read it with its owner's session first, or create one, then delete that id. A change of something that an answer shows to be a stranger's is refused as well. Hold yourself to the same rule where no check can see it: a change of state that removes data, a WebSocket message, a request of another tool.
A 429 with the header X-Artex-Refused comes from the rate limit of this hunt, not from the target: lower the rate and the number of threads of your tool.
A program that connects by itself, without the proxy of the environment, is always connected to the guard first. A plain "connected" is therefore no proof of an open port: wait for data from the server, or use nmap or curl.
`
}
