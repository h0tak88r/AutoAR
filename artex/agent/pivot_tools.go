package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// factSubtypePivot tags the facts of the tunnel registry of a task. Like a capability
// or a hypothesis such a fact is an entry of a ledger, not an observation of a target.
const factSubtypePivot = db.FactSubtypeNetworkPivot

const (
	pivotMaxNote     = 200
	pivotExecTimeout = 15_000 // milliseconds
)

// pivot is a tunnel that somebody opened in the task's worker container with the usual
// tools, such as the SOCKS5 port of "ssh -D". The tools here only record it and tell
// the egress proxy. There is no field for a credential.
type pivot struct {
	ID int64 `json:"id,omitempty"`
	sandbox.Tunnel
	Via    string `json:"via,omitempty"`
	Note   string `json:"note,omitempty"`
	Routed bool   `json:"routed"` // the egress proxy sends connections into it
}

func isPivotNode(n *db.Node) bool {
	var p struct {
		Subtype string `json:"subtype"`
	}
	return json.Unmarshal(n.Payload, &p) == nil && p.Subtype == factSubtypePivot
}

// pivots returns the registered tunnels of the task, newest first.
func (t *ToolSet) pivots(ctx context.Context) ([]pivot, error) {
	nodes, err := t.ts.FactsBySubtypeContext(ctx, factSubtypePivot)
	if err != nil {
		return nil, err
	}
	var out []pivot
	for _, n := range nodes {
		var p struct {
			Tunnel pivot `json:"tunnel"`
		}
		if isInactiveChainNode(n) || json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		p.Tunnel.ID = n.ID
		out = append(out, p.Tunnel)
	}
	return out, nil
}

func pivotIDs(list []pivot) []int64 {
	ids := make([]int64, len(list))
	for i, p := range list {
		ids[i] = p.ID
	}
	return ids
}

// pivotLocks holds a lock for each exploration, a channel with one place: the list that the
// runner got last must be the one in the ledger.
var pivotLocks sync.Map

// lockPivots waits for the lock until ctx ends: whoever has it can wait for a slow runner.
func (t *ToolSet) lockPivots(ctx context.Context) (unlock func(), err error) {
	v, _ := pivotLocks.LoadOrStore(t.ts.ID(), make(chan struct{}, 1))
	lock := v.(chan struct{})
	select {
	case lock <- struct{}{}:
		return func() { <-lock }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// stalePivots has the tasks whose last change failed: SandboxRunInfo.TaskID to *ToolSet. The
// runner can hold another list than the ledger, or the ledger another state than the runner
// said. The next command of the task, or the next tool here that hands over a list, ends that. A
// restart of the panel forgets it; then list_pivots with check=true does.
var stalePivots sync.Map

// markStale notes whether the runner and the ledger of the task can differ.
func (t *ToolSet) markStale(ctx context.Context, stale bool) {
	info, ok := SandboxRunInfoFromContext(ctx)
	if ok && stale {
		stalePivots.Store(info.TaskID, &ToolSet{ts: t.ts})
	} else if ok {
		stalePivots.Delete(info.TaskID)
	}
}

// routePivots makes list the tunnels that the egress proxy of the task uses. It returns
// false when there is no such proxy or the runner does not know tunnels.
func routePivots(ctx context.Context, list []pivot, notifyUnavailable bool) (bool, error) {
	if !SandboxRequired() {
		return false, nil
	}
	tunnels := make([]sandbox.Tunnel, len(list))
	for i, p := range list {
		tunnels[i] = p.Tunnel
	}
	resp, err := execInSandbox(withBashSandboxExecMeta(ctx, bashSandboxExecMeta{tunnels: &tunnels}), []string{"true"}, "", pivotExecTimeout, nil, notifyUnavailable)
	return resp.TunnelsRouted, err
}

// handOver gives the runner the list of the ledger as it is after change, and then stores change,
// which gets what the runner says. The caller holds the lock.
func (t *ToolSet) handOver(ctx context.Context, list []pivot, notifyUnavailable bool, change func(routed bool) db.PivotChange) (id int64, routed bool, err error) {
	routed, err = routePivots(ctx, list, notifyUnavailable)
	if err == nil {
		id, err = t.ts.ChangePivots(ctx, change(routed))
	}
	t.markStale(ctx, err != nil)
	return id, routed, err
}

// routeAgain gives the runner the list of the ledger and stores there whether it is routed now.
func (t *ToolSet) routeAgain(ctx context.Context, list []pivot, notifyUnavailable bool) (bool, error) {
	_, routed, err := t.handOver(ctx, list, notifyUnavailable, func(routed bool) db.PivotChange {
		return db.PivotChange{Keep: pivotIDs(list), Routed: routed}
	})
	return routed, err
}

// pivotRestoreTime is how long a tool here goes on after its call has ended; only tests change it.
var pivotRestoreTime = 5 * time.Second

// restorePivots gives the runner the list of the ledger again after a change that failed: it
// can have taken the new one when only its answer was lost. A call that was cancelled does
// this too, but whoever stops the worker does not wait long for it. The caller holds the lock.
func (t *ToolSet) restorePivots(ctx context.Context, list []pivot) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pivotRestoreTime)
	defer cancel()
	// The answer of the store can be lost as well: what it holds now counts. It gets a small part
	// of the time, because a command that is cut off costs the task its worker.
	read, done := context.WithTimeout(ctx, pivotRestoreTime/5)
	defer done()
	if now, err := t.pivots(read); err == nil {
		list = now
	}
	_, _ = t.routeAgain(ctx, list, false)
	// A commit that was cut off can take place after this: the next command asks again.
	t.markStale(ctx, true)
}

// repairPivots gives the runner the list of the ledger when it can hold another one. The
// command that waits for this runs in any case, and a failure does not pause the task. Nobody
// calls it with the lock held: the tools here run a command only after the runner took their list.
func repairPivots(ctx context.Context, taskID string) {
	v, stale := stalePivots.Load(taskID)
	if !stale {
		return
	}
	t := v.(*ToolSet)
	unlock, err := t.lockPivots(ctx)
	if err != nil {
		return
	}
	defer unlock()
	if _, stale = stalePivots.Load(taskID); !stale { // another command was faster
		return
	}
	if list, err := t.pivots(ctx); err == nil {
		_, _ = t.routeAgain(ctx, list, false)
	}
}

// pivotProbe says for each pair of type and port in its arguments whether the listener
// answers on the address of the container, which is where the egress proxy connects.
const pivotProbe = `answers() (
  exec 3<>"/dev/tcp/$1/$2" || exit 1
  [ "$3" = socks5 ] || exit 0
  printf '\005\001\000' >&3
  [ "$(timeout 3 head -c 2 <&3 | od -An -tx1 | tr -d ' \n')" = 0500 ] || exit 2
)
own=$(hostname -i)
while [ $# -gt 1 ]; do
  (
    answers "${own%% *}" "$2" "$1"
    case $? in
    0) echo "$2 up" ;;
    2) echo "$2 other" ;;
    *) if answers 127.0.0.1 "$2"; then echo "$2 loopback"; else echo "$2 down"; fi ;;
    esac
  ) &
  shift 2
done 2>/dev/null
wait`

const pivotUp = "answers"

var pivotStates = map[string]string{
	"up":       pivotUp,
	"other":    "accepts connections but does not answer as a SOCKS5 proxy without a login",
	"loopback": "listens on 127.0.0.1 only: bind it to 0.0.0.0, the egress proxy connects from another container",
	"down":     "does not accept connections",
}

// probePivots returns what the listener of each tunnel does, by port.
func probePivots(ctx context.Context, list []pivot) (map[int]string, error) {
	out := map[int]string{}
	if !SandboxRequired() { // the commands of the worker run next to this process
		for _, p := range list {
			out[p.Port] = pivotStates["down"]
			if conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p.Port)), 3*time.Second); err == nil {
				conn.Close()
				out[p.Port] = pivotUp
			}
		}
		return out, nil
	}
	// A listener that accepts nothing more holds the connection attempt for minutes. The
	// script has to end before pivotExecTimeout: a command over its time limit costs the
	// task its worker container, with every tunnel in it.
	argv := []string{"timeout", "10", "bash", "-c", pivotProbe, "pivots"}
	for _, p := range list {
		argv = append(argv, p.Type, strconv.Itoa(p.Port))
		out[p.Port] = "gave no answer in time"
	}
	resp, err := ExecInSandbox(ctx, argv, "", pivotExecTimeout, nil)
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(resp.Stdout) {
		port, state, _ := strings.Cut(strings.TrimSpace(line), " ")
		if n, err := strconv.Atoi(port); err == nil && out[n] != "" && pivotStates[state] != "" {
			out[n] = pivotStates[state]
		}
	}
	return out, nil
}

// approvedRanges returns the address ranges that the operator approved for the task: in
// a sandbox those that the egress proxy lets through.
func (t *ToolSet) approvedRanges(ctx context.Context) ([]string, error) {
	if SandboxRequired() {
		info, err := CurrentSandboxRunInfo(ctx)
		return info.ScopeCIDRs, err
	}
	if t.as == nil {
		return nil, errors.New("no asset store")
	}
	rows, err := t.as.ListTaskScope(t.taskID)
	var out []string
	for _, r := range rows {
		if r.ApprovedByOperator && !r.Expanded && r.Net != "" {
			out = append(out, db.FormatScopeCIDRWire(r.Net, r.Port))
		}
	}
	return out, err
}

var (
	pivotViaRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)
	// pivotLoginRe finds the password in the commands that usually open a tunnel (sshpass,
	// chisel, plink), which the redaction of a checkpoint does not know.
	pivotLoginRe = regexp.MustCompile(`(\bsshpass\s+(?:-[^p\s]\S*\s+)*-p\s*|(?:^|\s)(?:--auth|-pw)(?:\s+|=)|\bSSHPASS=)` + checkpointShellArg)
)

// checkPivot returns p in canonical form, or why it cannot be a tunnel of this task.
func (t *ToolSet) checkPivot(ctx context.Context, p pivot) (pivot, error) {
	one, err := sandbox.ValidateTunnels([]sandbox.Tunnel{p.Tunnel})
	if err != nil {
		return p, err
	}
	p.Tunnel = one[0]
	// Quoted last: only then is a marker that was spread over lines in one piece.
	p.Note = quoteHookRefusals(checkpointPiece(pivotLoginRe.ReplaceAllString(p.Note, "${1}[redacted]"), pivotMaxNote))
	p.Via = strings.TrimSpace(p.Via)
	via, err := netip.ParseAddr(p.Via)
	if err != nil && p.Via != "" && !pivotViaRe.MatchString(p.Via) || via.Zone() != "" { // a zone can be any text
		return p, errors.New("via is the address or the host name of the host that the tunnel goes through, without a user or a port")
	}
	if err == nil && sandbox.RangesCover(p.CIDRs, via.String()) {
		return p, fmt.Errorf("the tunnel goes through %s, which is inside the ranges behind it: its own connection would be sent into the tunnel. Leave that host out of cidrs", via)
	}
	ranges, err := t.approvedRanges(ctx)
	if err != nil {
		return p, fmt.Errorf("cannot read the approved scope of the task: %w", err)
	}
	behind := p.CIDRs
	if p.To != "" {
		behind = []string{p.To}
	}
	for _, r := range behind {
		if !sandbox.RangesCover(ranges, r) {
			return p, fmt.Errorf("%s is not inside one approved address range of the task. A tunnel does not extend the scope: name only approved ranges, or ask the operator to approve this one first", r)
		}
	}
	return p, nil
}

func (p pivot) summary() string {
	where := strings.Join(p.CIDRs, ", ") + p.To
	if p.Via != "" {
		where += " through " + p.Via
	}
	return fmt.Sprintf("Tunnel registered: %s listener on port %d of the worker leads to %s", p.Type, p.Port, where)
}

const (
	pivotUse       = "Connect to these addresses as to any other target, with the proxy settings that the worker has: the egress proxy checks the scope, logs the connection and sends it into the tunnel. Do not point a tool at the listener itself, that would leave out both. Use addresses: a name behind the tunnel does not resolve here. Tools that run outside of the worker, such as RawHTTP and WebFetch, take the same way."
	pivotNotRouted = "Recorded only. No egress proxy of this installation sends connections into tunnels (the sandbox is off, runs on Kubernetes, or its runner is older)."
	// pivotsNote goes before the frame that holds the tunnels of a brief: the other
	// workers do not see the answer of register_pivot.
	pivotsNote = "pivots below are tunnels into networks without a direct route. When routed is true, connect to the addresses behind it as to any other target, from your commands and with tools such as RawHTTP and WebFetch: the egress proxy sends the connection into the tunnel. Do not point a tool at the listener itself, that would leave out the scope check and the log.\n"
)

func (t *ToolSet) registerPivot() actool.CoreTool {
	// Without a sandbox the worker is this host, and a listener on all its addresses
	// would let others into the network behind the tunnel.
	bind := "The listener must be bound to 127.0.0.1, not to 0.0.0.0."
	if SandboxRequired() {
		bind = "The listener must be bound to 0.0.0.0, not to 127.0.0.1."
	}
	return writeTool("register_pivot",
		"Register a tunnel that is already open in this task's worker container, such as the SOCKS5 port of an ssh -D or a port forward: the egress proxy then sends connections to the approved ranges behind it through the tunnel, and every worker of the task learns about it. This opens no tunnel and extends no scope. "+bind+" Never put a credential in any field.",
		obj(map[string]any{
			"type":  map[string]any{"type": "string", "enum": sandbox.TunnelTypes, "description": "socks5 (without a login), http (a proxy that takes CONNECT), or forward (a plain port that leads to one address:port)"},
			"port":  intp("port of the listener in the worker container"),
			"cidrs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "socks5 and http: the approved address ranges behind the tunnel"},
			"to":    str("forward: the one address:port behind it, such as 10.20.0.5:443"),
			"via":   str("address or name of the host that the tunnel goes through, without user or port"),
			"note":  str("optional: what it is for, or how to open it again, without credentials"),
			"check": map[string]any{"type": "boolean", "description": "default true: register it only when the listener answers"},
		}, "type", "port"),
		t.needExploration("register_pivot", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				pivot
				Check *bool `json:"check"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			creds, err := t.ts.TaskCredentialsContext(ctx, t.taskID)
			if err != nil {
				return actool.Errorf("not registered: " + err.Error()), nil
			}
			var secrets []db.TaskSecret
			for _, c := range creds {
				for _, secret := range c.SecretValues() {
					if len(secret.Value) > 3 { // a shorter one is a part of many words
						secrets = append(secrets, secret)
					}
				}
			}
			a.Note = chatbridge.MaskSecrets(a.Note, secrets)
			p, err := t.checkPivot(ctx, a.pivot)
			if err != nil {
				return actool.Errorf("not registered: " + err.Error()), nil
			}
			if a.Check == nil || *a.Check {
				states, err := probePivots(ctx, []pivot{p})
				if err != nil {
					return actool.Errorf("not registered: the listener could not be checked: " + err.Error()), nil
				}
				if state := states[p.Port]; state != pivotUp {
					return actool.Errorf(fmt.Sprintf("not registered: port %d of the worker %s", p.Port, state)), nil
				}
			}
			intent, err := t.runningIntentContext(ctx)
			if err != nil {
				return actool.Errorf("not registered: " + err.Error()), nil
			}
			unlock, err := t.lockPivots(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer unlock()
			have, err := t.pivots(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			next := []pivot{p}
			var replaced []int64
			for _, old := range have {
				if old.Port == p.Port {
					replaced = append(replaced, old.ID)
				} else {
					next = append(next, old)
				}
			}
			if len(next) > sandbox.MaxTunnels {
				return actool.Errorf(fmt.Sprintf("not registered: the task has %d tunnels already, remove one that is closed", sandbox.MaxTunnels)), nil
			}
			id, routed, err := t.handOver(ctx, next, true, func(routed bool) db.PivotChange {
				p.ID, p.Routed = 0, routed
				return db.PivotChange{
					New: map[string]any{
						"subtype": factSubtypePivot, "summary": p.summary(), "tunnel": p,
						"source": factSourceInference, "provenance": factProvenanceUnverified, "confidence": "inferred",
					},
					Origin: t.worker, Intent: intent, End: replaced, Keep: pivotIDs(next[1:]), Routed: routed,
				}
			})
			if err != nil {
				t.restorePivots(ctx, have)
				return actool.Errorf("not registered: " + err.Error()), nil
			}
			t.countWrite(&t.writes.Facts)
			p.ID = id
			out := map[string]any{"tunnel": p, "use": pivotUse}
			if !routed {
				out["use"] = pivotNotRouted
			}
			if len(replaced) > 0 {
				out["replaced"] = replaced
			}
			return jsonResult(out)
		}))
}

func (t *ToolSet) listPivots() actool.CoreTool {
	return writeTool("list_pivots",
		"List the tunnels that are registered for this task (register_pivot), newest first. With check=true each listener is tried and the list is given to the egress proxy again. Do that when connections to addresses behind a tunnel fail: the listener is gone after a pause of the task, a change of its scope or a restart of the worker, and has to be opened again.",
		obj(map[string]any{
			"check": map[string]any{"type": "boolean", "description": "default false"},
		}),
		t.needExploration("list_pivots", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Check bool `json:"check"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			unlock, err := t.lockPivots(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer unlock()
			list, err := t.pivots(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			list = append([]pivot{}, list...) // never null
			if !a.Check {
				return jsonResult(map[string]any{"tunnels": list})
			}
			routed, err := t.routeAgain(ctx, list, true)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			states := map[int]string{}
			if len(list) > 0 {
				if states, err = probePivots(ctx, list); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			for i := range list {
				list[i].Routed = routed
			}
			return jsonResult(map[string]any{"tunnels": list, "routed": routed, "listener_by_port": states})
		}))
}

func (t *ToolSet) removePivot() actool.CoreTool {
	return writeTool("remove_pivot",
		"Remove a tunnel from the registry of this task by its id (list_pivots). The egress proxy stops sending connections into it. The listener itself stays open: end its process yourself.",
		obj(map[string]any{"id": idp("id of the tunnel")}, "id"),
		t.needExploration("remove_pivot", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := pid(a.ID)
			unlock, err := t.lockPivots(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer unlock()
			list, err := t.pivots(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rest := slices.DeleteFunc(slices.Clone(list), func(p pivot) bool { return p.ID == id })
			if len(rest) == len(list) {
				return actool.Errorf(fmt.Sprintf("no registered tunnel has the id %d, see list_pivots", id)), nil
			}
			if _, _, err := t.handOver(ctx, rest, true, func(routed bool) db.PivotChange {
				return db.PivotChange{End: []int64{id}, Keep: pivotIDs(rest), Routed: routed}
			}); err != nil {
				t.restorePivots(ctx, list)
				return actool.Errorf("the tunnel stays registered: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"removed": id, "tunnels_left": len(rest)})
		}))
}
