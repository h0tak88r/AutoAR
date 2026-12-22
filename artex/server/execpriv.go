package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/scopeguard"
)

// Agent process privilege. The server keeps running as root (the Docker image does),
// and every process the agent can start (Bash, the interactive shell, custom tools,
// stdio MCP servers) runs as the executor identity below instead. Without this a
// prompt-injected command runs as root in the same container: it reads /app/keys,
// the config file and /proc/<server-pid>/environ with root's rights.
//
// The drop is applied to the child, never to the server: SysProcAttr.Credential for
// the processes ARTEX starts itself, and for the processes the Norma library starts
// (Bash, shell, MCP stdio) a shim in the same binary that drops and then execs the
// real program. See execpriv_unix.go.

// Default executor identity. It is a numeric id, not a system account: the kernel
// accepts any uid. Override it with -exec-uid and -exec-gid.
const (
	DefaultExecUID = 10001
	DefaultExecGID = 10001
)

// execDropArg is the argv marker of the MCP drop shim:
// artex __artex-exec-drop <uid> <gid>[,<group>...] -- <command> <args...>.
const execDropArg = "__artex-exec-drop"

// envScanProxy names the scope guard as a SOCKS5 proxy, for its nmap.
const envScanProxy = "ARTEX_SCAN_PROXY"

// ExecPrivilege is the identity agent processes run under. The zero value is
// disabled: children keep the server's identity, which is the state before this
// change and is logged as such.
type ExecPrivilege struct {
	Enabled bool
	UID     uint32
	GID     uint32
	// ScriptDir is where custom-tool scripts are written for the executor to run.
	// PrepareExecPrivilege creates it and sets it: root-owned, outside the workspace
	// tree the executor can write.
	ScriptDir string
	// NetGID, set by forRun under the scope guard, is the primary group of a
	// process instead of GID, which it then keeps for access to files. It tells
	// the guard which run a connection belongs to.
	NetGID uint32
	// Home, set along with NetGID, replaces the shared executor home (runhome.go).
	Home string
	// PerRun gives every hunt and every chat a user and folders of its own
	// (runowner.go). It is set when the scope guard is to be on.
	PerRun bool
	// FileGID, set along with NetGID, is the group of the run's folders, and
	// SourceGID that of the hunt whose finding the run tests again.
	FileGID, SourceGID uint32
	// Tag, when set, is one more group of a process and all its children, by
	// which killTagged finds them (run_browser.go).
	Tag uint32
}

// forRun is p for a process of the run in ctx. Without a run, or when the guard
// has no group for it, the process keeps GID, which reaches no network.
func (p ExecPrivilege) forRun(ctx context.Context) ExecPrivilege {
	return p.forOwner(guardOwner(agent.RunInfoFrom(ctx)))
}

func (p ExecPrivilege) forOwner(o scopeguard.Owner) ExecPrivilege {
	if g := scopeGuardFor.Load(); g != nil && p.Enabled {
		if gid, err := g.GID(o); err == nil {
			p.NetGID = gid
			p.UID, _ = o.UID()
			if o.Browser { // it saves files for the run, and has a home of its own (run_browser.go)
				o.Browser = false
				p.FileGID, _ = o.UID()
			} else {
				p.FileGID, p.SourceGID = p.UID, sourceGID(o)
				p.Home = runHome(o)
			}
		}
	}
	return p
}

// groups are the primary group and the supplementary groups of a process.
func (p ExecPrivilege) groups() (uint32, []uint32) {
	if p.NetGID == 0 {
		return p.GID, []uint32{p.GID}
	}
	return p.NetGID, append(append([]uint32{p.NetGID}, p.fileGroups()...), p.GID)
}

// fileGroups are the groups of the hunts whose folders a process may enter.
func (p ExecPrivilege) fileGroups() []uint32 {
	var out []uint32
	for _, g := range []uint32{p.FileGID, p.SourceGID} {
		if g != 0 {
			out = append(out, g)
		}
	}
	return out
}

// ResolveExecPrivilege turns the -exec-uid and -exec-gid options into an
// ExecPrivilege. A negative uid disables the drop explicitly. explicit reports
// whether the operator set either option: an explicit drop that cannot be applied
// is an error (fail closed), while the default degrades to a single log line.
func ResolveExecPrivilege(uid, gid int, explicit bool) (ExecPrivilege, error) {
	if uid < 0 {
		logExecOnce("[exec] agent processes keep the server's identity (-exec-uid=%d): no privilege drop", uid)
		return ExecPrivilege{}, nil
	}
	if uid == 0 || gid <= 0 || uid > 1<<31-1 || gid > 1<<31-1 {
		return ExecPrivilege{}, fmt.Errorf("-exec-uid and -exec-gid must name an unprivileged id (got uid %d, gid %d; 0 is root)", uid, gid)
	}
	p := ExecPrivilege{Enabled: true, UID: uint32(uid), GID: uint32(gid)}
	if !execPrivilegeSupported() {
		return p.unavailable(explicit, "the privilege drop is not supported on this platform")
	}
	if !serverIsRoot() {
		return p.unavailable(explicit, "the server is not root, so it cannot start agent processes as another user")
	}
	return p, nil
}

// unavailable answers a drop that cannot be applied: an error when the operator asked
// for it, otherwise a disabled privilege with one log line that says so.
func (p ExecPrivilege) unavailable(explicit bool, why string) (ExecPrivilege, error) {
	if explicit {
		return ExecPrivilege{}, fmt.Errorf("agent process isolation cannot be applied: %s", why)
	}
	logExecOnce("[exec] same-uid isolation unavailable: %s; agent processes run with the server's identity", why)
	return ExecPrivilege{}, nil
}

var execLogOnce sync.Map

// logExecOnce logs a message once per distinct text for the life of the process.
func logExecOnce(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if _, loaded := execLogOnce.LoadOrStore(msg, true); !loaded {
		log.Print(msg)
	}
}

// execIDString renders an executor id for the environment and the shim arguments.
func execIDString(id uint32) string { return strconv.FormatUint(uint64(id), 10) }

// execIDList renders ids separated by commas.
func execIDList(ids []uint32) string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = execIDString(id)
	}
	return strings.Join(out, ",")
}

// WithSharedBrowser turns the shared browser on or off (sharedbrowser.go). Off
// keeps the previous behavior: each agent run's browser MCP launches its own
// private headless browser.
// DefaultSharedBrowserLockTimeout is the default expiry for an idle operator
// take-over lock or an ask_operator browser hold.
const DefaultSharedBrowserLockTimeout = 15 * time.Minute

func WithSharedBrowser(on bool) Option {
	return func(s *Server) { s.sharedBrowserOn = on }
}

// WithSharedBrowserHeaded opts the shared browser out of headless mode so an
// operator can complete an interactive login in a real Chromium window. It
// requires DISPLAY on the server host; with false the browser stays headless.
func WithSharedBrowserHeaded(on bool) Option {
	return func(s *Server) { s.sharedBrowserHeaded = on }
}

// WithSharedBrowserLockTimeout configures how long an idle operator take-over
// lock or ask_operator hold keeps the shared browser before expiring.
func WithSharedBrowserLockTimeout(d time.Duration) Option {
	return func(s *Server) {
		if d > 0 {
			s.sharedBrowserLockTimeout = d
		}
	}
}

// WithExecPrivilege sets the identity agent processes run under. The binary passes the
// result of ResolveExecPrivilege; tests and other callers keep the zero value.
func WithExecPrivilege(p ExecPrivilege) Option {
	return func(s *Server) { s.execPriv = p }
}

// execDropCommand returns the command line that runs command as the executor
// identity. The MCP stdio client starts its command with exec.Command and offers no
// credential, so the command becomes the server binary in drop mode (RunExecShim).
func execDropCommand(p ExecPrivilege, command string, args []string) (string, []string, error) {
	if !p.Enabled {
		return command, args, nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", nil, fmt.Errorf("locate the server binary for the privilege drop: %w", err)
	}
	_, groups := p.groups() // the primary one comes first
	if p.Tag != 0 {
		groups = append(groups, p.Tag)
	}
	out := []string{execDropArg, execIDString(p.UID), execIDList(groups), "--", command}
	return self, append(out, args...), nil
}
