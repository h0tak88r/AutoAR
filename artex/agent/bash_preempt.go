package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// BashLoopSession is the per-call handle the worker receives when a Bash tool
// call starts. CallToken is the per-call attribution token for sandbox mode,
// ProxyURL rewrites recording-proxy URLs for local Bash mode, Command (optional)
// reads the text of the command before it runs, and Finish unregisters the call
// and returns what the proxy has to say about it, or "".
type BashLoopSession struct {
	CallToken string
	ProxyURL  func(rawURL string) string
	Command   func(command string)
	Finish    func() string
}

// BashLoopHooks connects a Bash tool call to the recording proxy's active-call
// tracker. Begin receives the task id, the intent the call belongs to (0 outside
// of a worker) and a cancel callback for the command's own execution; invoking it
// never cancels the worker's work context.
type BashLoopHooks struct {
	Begin func(taskID string, intentID int64, cancel func()) BashLoopSession
}

type bashLoopHooksKey struct{}

// WithBashLoopHooks attaches the proxy's Bash loop hooks to ctx.
func WithBashLoopHooks(ctx context.Context, h BashLoopHooks) context.Context {
	if h.Begin == nil {
		return ctx
	}
	return context.WithValue(ctx, bashLoopHooksKey{}, h)
}

func bashLoopHooksFrom(ctx context.Context) (BashLoopHooks, bool) {
	if ctx == nil {
		return BashLoopHooks{}, false
	}
	h, ok := ctx.Value(bashLoopHooksKey{}).(BashLoopHooks)
	return h, ok && h.Begin != nil
}

type bashSandboxExecMeta struct {
	callToken string
	execID    string
	tunnels   *[]sandbox.Tunnel // the tunnels of the task from now on (routePivots)
}

type bashSandboxExecMetaKey struct{}

func withBashSandboxExecMeta(ctx context.Context, meta bashSandboxExecMeta) context.Context {
	return context.WithValue(ctx, bashSandboxExecMetaKey{}, meta)
}

func bashSandboxExecMetaFrom(ctx context.Context) bashSandboxExecMeta {
	if ctx == nil {
		return bashSandboxExecMeta{}
	}
	meta, _ := ctx.Value(bashSandboxExecMetaKey{}).(bashSandboxExecMeta)
	return meta
}

func newBashExecID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("agent: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

func rewriteBashProxyEnv(env []string, rewrite func(string) string) []string {
	if len(env) == 0 || rewrite == nil {
		return env
	}
	out := make([]string, len(env))
	for i, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok && isBashProxyEnvVar(k) {
			if next := rewrite(v); next != "" {
				out[i] = k + "=" + next
				continue
			}
		}
		out[i] = kv
	}
	return out
}

func isBashProxyEnvVar(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
		return true
	default:
		return false
	}
}

func bashLoopTaskID(ctx context.Context) string {
	if info, ok := SandboxRunInfoFromContext(ctx); ok && strings.TrimSpace(info.TaskID) != "" {
		return strings.TrimSpace(info.TaskID)
	}
	if id := TrafficTaskIDFrom(ctx); id != "" {
		return id
	}
	if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
		return strconv.FormatInt(ri.TaskID, 10)
	}
	return ""
}

func appendBashLoopDigest(res actool.Result, digest string) actool.Result {
	digest = strings.TrimSpace(digest)
	if digest == "" {
		return res
	}
	res.Content = append(res.Content, llm.TextBlock("\n\n"+digest))
	return res
}
