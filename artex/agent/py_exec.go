package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// py_exec runs Python code in an interpreter that lives as long as the task runs,
// so one call can use the variables and the HTTP sessions of an earlier one. The
// interpreter is py_exec.py: a child of the server without the sandbox, an orphan
// in the worker container with it.

const pyExecToolName = "py_exec"

// PyExecEnv switches the tool off for a deployment ("off"). Unset or empty is on.
const PyExecEnv = "ARTEX_PY_EXEC"

const (
	pyExecMaxCode     = 64 * 1024
	pyExecMaxOutput   = 512 * 1024
	pyExecMaxStatus   = 8 * 1024 // an honest status line has at most half of it
	pyExecMaxSessions = 4
	pyExecDefTimeout  = 60000
	pyExecMaxTimeout  = 300000
	// pyExecRunnerMargin is added to the timeout of the runner, which answers its
	// own timeout by removing the container. It covers the start of the
	// interpreter (10 seconds at most) and the kill after the real deadline.
	pyExecRunnerMargin = 20000
	pyExecStartTimeout = 10 * time.Second
	// pyExecSpare is how many processes a worker container, which has 512 and counts
	// threads too, needs for the next commands of the workers.
	pyExecSpare = 64
)

var (
	pyExecSessionRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	// pyExecBusyWait is how long a call waits for the session of another call.
	pyExecBusyWait = 5 * time.Second
	// pyExecPids begins the names of the files with the process limit of a container
	// (cgroup v2).
	pyExecPids  = "/sys/fs/cgroup/pids."
	pyExecFlags = []string{"-I", "-B", "-u"}
	// pyExecRequestEnv are the variables each request carries, ENV in py_exec.py.
	pyExecRequestEnv = []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "all_proxy", "no_proxy", "NODE_USE_ENV_PROXY",
		"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS",
	}
)

//go:embed py_exec.py
var pyExecSource string

const pyExecDescription = "Run Python code in a persistent interpreter: variables, functions, imports and logged-in HTTP sessions stay for the next call. " +
	"Use it when the work needs several linked steps or a loop (log in, follow tokens, decode, parse, compare many answers), so that one call replaces many Bash calls. Use Bash for plain commands. " +
	"Only what the code prints comes back. " +
	"Preloaded: json, re, base64, hashlib, urllib.parse, pathlib, SHARED_DIR (the task's ../shared) and, when requests is installed, http = requests.Session(). Import http.client under another name, or it replaces that http. HTTP clients follow the proxy of the environment: leave it in place. " +
	"Each call starts in your work directory. End the threads of a call before it returns, and give a process that stays in the background a file for its output, because the output of the call closes with it. " +
	"Sessions are shared by the workers of the task, at most 4: use a session name of your own for state that must stay yours. " +
	"A timeout stops the interpreter and its variables are lost: keep long loops in several calls, and print how far each one got, because the same code with the same output again and again counts as polling."

// PyExecEnabled reports whether ARTEX_PY_EXEC leaves the tool on.
func PyExecEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(PyExecEnv))) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

type taskLifetimeKey struct{}

// WithTaskLifetime attaches the context whose end closes the py_exec sessions of
// the task: the task's exec context, which pause, goal met, deletion and shutdown
// cancel. Runs without it (chats, retests) do not get the tool.
func WithTaskLifetime(ctx, life context.Context) context.Context {
	return context.WithValue(ctx, taskLifetimeKey{}, life)
}

func taskLifetimeFrom(ctx context.Context) context.Context {
	life, _ := ctx.Value(taskLifetimeKey{}).(context.Context)
	return life
}

// dropUnavailablePyExec removes py_exec from a run that cannot use it. The catalog
// row stays, as for the ghidra tools.
func dropUnavailablePyExec(ctx context.Context, tools []actool.CoreTool) []actool.CoreTool {
	if PyExecEnabled() && taskLifetimeFrom(ctx) != nil && !SandboxContextMissing(ctx) && (runtime.GOOS != "windows" || SandboxRequired()) {
		return tools
	}
	return slices.DeleteFunc(slices.Clone(tools), func(t actool.CoreTool) bool { return t.Name() == pyExecToolName })
}

// PyExecCommand returns the command line that runs the host's Python with args
// under the identity of the agent's shell, that of the run in ctx.
type PyExecCommand func(ctx context.Context, args []string) (name string, argv []string, err error)

var pyExecCommand atomic.Pointer[PyExecCommand]

// SetPyExecCommand sets how py_exec starts Python outside the sandbox.
func SetPyExecCommand(f PyExecCommand) { pyExecCommand.Store(&f) }

func (t *ToolSet) pyExec() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        pyExecToolName,
		Description: pyExecDescription,
		Schema: obj(map[string]any{
			"code":       str("Python source, at most 64 KiB"),
			"session":    map[string]any{"type": "string", "description": "session name: letters, digits, - and _, at most 32 (default \"default\")", "default": "default"},
			"timeout_ms": intp("timeout in ms (default 60000, max 300000)"),
			"reset":      map[string]any{"type": "boolean", "description": "restart the interpreter of this session before the code runs"},
		}, "code"),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: runPyExec,
	})
}

type pyExecInput struct {
	Code      string  `json:"code"`
	Session   *string `json:"session"`
	TimeoutMS int     `json:"timeout_ms"`
	Reset     bool    `json:"reset"`
}

// pyExecCall is one validated call.
type pyExecCall struct {
	code, session string
	timeoutMS     int
	reset         bool
	who           string // the intent that calls
}

func parsePyExecInput(input json.RawMessage) (pyExecCall, error) {
	var in pyExecInput
	if err := json.Unmarshal(input, &in); err != nil {
		return pyExecCall{}, fmt.Errorf("invalid py_exec arguments: %w", err)
	}
	call := pyExecCall{code: in.Code, session: "default", reset: in.Reset, timeoutMS: clampInt(in.TimeoutMS, pyExecDefTimeout, 1, pyExecMaxTimeout)}
	if in.Session != nil {
		call.session = *in.Session
	}
	switch {
	case strings.TrimSpace(in.Code) == "":
		return call, errors.New("code is required")
	case len(in.Code) > pyExecMaxCode:
		return call, fmt.Errorf("code has %d bytes, the limit is %d: write a module to the work directory and import it", len(in.Code), pyExecMaxCode)
	case strings.Contains(in.Code, "\x00"):
		return call, errors.New("code contains a NUL byte")
	case !pyExecSessionRe.MatchString(call.session):
		return call, errors.New("session must be 1 to 32 letters, digits, - or _")
	}
	return call, nil
}

// pyExecSaid is the status line of the interpreter. The code of the call can write
// one itself, so nothing else is read from it.
type pyExecSaid struct {
	Exit  int    `json:"exit"`  // 1 after an exception
	Prev  string `json:"prev"`  // the other intent that used the session last
	Names string `json:"names"` // what it left there
}

// pyExecStatus is what is known of a call besides its output. In the sandbox the
// client of py_exec.py writes it as JSON.
type pyExecStatus struct {
	pyExecSaid
	Line       string   `json:"line"`    // the status line, from the client
	New        bool     `json:"new"`     // the interpreter was started for this call
	Timeout    bool     `json:"timeout"` // this and the next two: the interpreter is gone
	Stopped    bool     `json:"stopped"`
	Died       bool     `json:"died"`
	Crowded    bool     `json:"crowded"` // too: what the code left fills the container
	Cut        bool     `json:"cut"`
	Full       []string `json:"full"`  // no free session: the names in use
	Error      string   `json:"error"` // the code did not run
	sendFailed bool     // local channel write failed before the code ran
}

func runPyExec(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	call, err := parsePyExecInput(input)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	life, taskID := taskLifetimeFrom(ctx), bashLoopTaskID(ctx)
	if life == nil || taskID == "" {
		return actool.Errorf("Error: py_exec works only for the worker of a running task; use Bash"), nil
	}
	if tc == nil {
		tc = &actool.ToolContext{}
	}
	call.who = strconv.FormatInt(RunInfoFrom(ctx).IntentID, 10)
	return withBashLoop(ctx, tc, call.code, func(ctx context.Context, tc *actool.ToolContext, preempted *atomic.Bool) (actool.Result, error) {
		began := time.Now()
		var python []string
		if !SandboxRequired() {
			// Before the session is opened: a host without Python uses up no name.
			var err error
			if python, err = localPyExecCommand(ctx, "-", "local"); err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			// A running interpreter compiles the code itself before it runs any of it.
			if call.reset || !pyInterpreterRuns(taskID, call.session) {
				if problem := checkPyExecCode(ctx, call.code); problem != "" {
					return call.result(tc, problem+"\n", pyExecStatus{pyExecSaid: pyExecSaid{Exit: 1}}, false), nil
				}
			}
		}
		s, err := openPySession(ctx, life, taskID, call)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		defer func() { <-s.slot }()
		var out string
		var st pyExecStatus
		if python != nil {
			out, st = s.runLocal(ctx, call, tc, python)
		} else {
			var failed *actool.Result
			if out, st, failed = call.runInSandbox(ctx, taskID, tc, preempted); failed != nil {
				return *failed, nil
			}
		}
		if st.Error != "" {
			return actool.Errorf("Error: the code did not run: " + st.Error), nil
		}
		if st.Full != nil {
			return actool.Errorf("Error: " + pyExecFullError(st.Full).Error()), nil
		}
		return noteRefusals(ctx, began, input, call.result(tc, out, st, preempted != nil && preempted.Load())), nil
	})
}

// result renders the output and, after it, what the model has to know about the
// state of the session.
func (c pyExecCall) result(tc *actool.ToolContext, out string, st pyExecStatus, preempted bool) actool.Result {
	out = actool.Capture(tc, out)
	if strings.TrimSpace(out) == "" {
		out = "(the code printed nothing)"
	}
	failed := st.Exit != 0
	note := func(format string, args ...any) { out += "\n\n[" + fmt.Sprintf(format, args...) + "]" }
	if st.Cut {
		note("output cut at %d KiB", pyExecMaxOutput/1024)
	}
	if st.New && !c.reset {
		// Also in the first call: a worker that goes on after a pause or a restart
		// of the server still reads of its variables in its transcript.
		note("new interpreter: session %q holds nothing of earlier calls", c.session)
	}
	if st.Names != "" {
		note("session %q was last used by intent #%s and still holds its names: %s", c.session, st.Prev, st.Names)
	}
	const lost = "the interpreter was stopped and its variables are lost"
	switch {
	case preempted:
		note("stopped by proxy loop preemption; %s", lost)
		return actool.Text(out)
	case st.Timeout:
		note("timed out after %d ms; %s", c.timeoutMS, lost)
		failed = true
	case st.Stopped:
		note("the call was cancelled; %s", lost)
		failed = true
	case st.Died:
		note("the interpreter ended while the code ran; its variables are lost")
		failed = true
	case st.Crowded:
		note("the code left so many threads or processes that too few are free for other commands; %s. End them within the call, for example with \"with ThreadPoolExecutor(50) as pool:\"", lost)
		failed = true
	case failed:
		note("exit code %d", st.Exit)
	}
	if failed {
		return actool.Errorf(out)
	}
	return actool.Text(out)
}

// pyTask holds the sessions of a task, under pyExecMu.
type pyTask struct {
	id       string
	life     context.Context
	sessions map[string]*pySession
	closed   bool
	stop     func() bool // ends the wait for life
}

// pySession is one named interpreter. The fields below slot belong to the call
// that holds the slot, but who and proc change only under pyExecMu.
type pySession struct {
	task *pyTask
	slot chan struct{} // one call at a time
	who  string        // the intent whose code runs or ran last
	proc *pyProc       // without the sandbox
	over time.Time     // AutoAR: when the run of who ended; under pyExecMu
}

var (
	pyExecMu sync.Mutex
	pyTasks  = map[string]*pyTask{}
)

func pyExecFullError(names []string) error {
	return fmt.Errorf("the task already has %d py_exec sessions (%s): use one of these names, with reset: true for a clean interpreter", len(names), strings.Join(names, ", "))
}

var errPyExecTaskStopped = errors.New("the task has stopped")

// openPySession returns the session of the call with its slot taken.
func openPySession(ctx, life context.Context, taskID string, call pyExecCall) (*pySession, error) {
	pyExecMu.Lock()
	t := pyTasks[taskID]
	if t != nil && t.life.Err() != nil {
		t.closeLocked() // the task was resumed before its AfterFunc ran
		t = nil
	}
	if life.Err() != nil || ctx.Err() != nil {
		pyExecMu.Unlock()
		return nil, errPyExecTaskStopped
	}
	if t == nil {
		t = &pyTask{id: taskID, life: life, sessions: map[string]*pySession{}}
		t.stop = context.AfterFunc(life, func() {
			pyExecMu.Lock()
			defer pyExecMu.Unlock()
			t.closeLocked()
		})
		pyTasks[taskID] = t
	}
	s := t.sessions[call.session]
	if s == nil {
		if !SandboxRequired() && len(t.sessions) >= pyExecMaxSessions {
			t.closeOverLocked() // AutoAR
		}
		// In the sandbox the container counts its interpreters: a name of this map can
		// belong to one that ended with an earlier container.
		if !SandboxRequired() && len(t.sessions) >= pyExecMaxSessions {
			names := slices.Sorted(maps.Keys(t.sessions))
			pyExecMu.Unlock()
			return nil, pyExecFullError(names)
		}
		s = &pySession{task: t, slot: make(chan struct{}, 1)}
		t.sessions[call.session] = s
	}
	s.over = time.Time{} // AutoAR
	pyExecMu.Unlock()

	timer := time.NewTimer(pyExecBusyWait)
	defer timer.Stop()
	select {
	case s.slot <- struct{}{}:
	case <-ctx.Done():
		return nil, errPyExecTaskStopped
	case <-timer.C:
		pyExecMu.Lock()
		defer pyExecMu.Unlock()
		return nil, fmt.Errorf("session %q is still running code of intent #%s: use another session name", call.session, s.who)
	}
	pyExecMu.Lock()
	s.who, s.over = call.who, time.Time{} // AutoAR: the run before it may have ended meanwhile
	pyExecMu.Unlock()
	return s, nil
}

// closeLocked ends the sessions of a task. A later call of a task that runs again
// opens a new entry. The caller holds pyExecMu. In the sandbox the interpreters go
// with the container: pause and delete kill its processes, the end of the task
// removes it.
func (t *pyTask) closeLocked() {
	if t.closed {
		return
	}
	t.closed = true
	t.stop()
	delete(pyTasks, t.id)
	for _, s := range t.sessions {
		if s.proc != nil {
			s.proc.kill()
		}
	}
}

// ClosePyExecSessions ends the py_exec sessions of a task that reached a terminal
// status. It does not wait for the processes.
func ClosePyExecSessions(taskID string) {
	pyExecMu.Lock()
	defer pyExecMu.Unlock()
	if t := pyTasks[taskID]; t != nil {
		t.closeLocked()
	}
}

// ---------- in the worker container ----------

func (c pyExecCall) runInSandbox(ctx context.Context, taskID string, tc *actool.ToolContext, preempted *atomic.Bool) (string, pyExecStatus, *actool.Result) {
	dir := taskID
	if !sandboxShellTaskIDRe.MatchString(taskID) {
		sum := sha256.Sum256([]byte(taskID))
		dir = hex.EncodeToString(sum[:8])
	}
	opt, _ := json.Marshal(map[string]any{
		"dir": "/tmp/artex-py-" + dir, "session": c.session, "who": c.who, "reset": c.reset,
		"timeout_ms": c.timeoutMS, "cap": pyExecMaxSessions, "max_output": pyExecMaxOutput, "max_status": pyExecMaxStatus,
		"pids": pyExecPids, "spare": pyExecSpare,
	})
	argv := append([]string{"python3"}, pyExecFlags...)
	// The prefix of the worker image, which -I would ignore in the environment.
	argv = append(argv, "-X", "pycache_prefix="+sandbox.WorkerPycachePrefix, "-c", pyExecSource,
		"client", string(opt), base64.URLEncoding.EncodeToString([]byte(c.code)))
	// Like tmux, the interpreter outlives the command that starts it, so it must
	// not inherit the temporary path approvals: sandboxShellExec drops them.
	resp, err := sandboxShellExec(ctx, argv, tc, c.timeoutMS+pyExecRunnerMargin)
	if err != nil {
		res := sandboxExecError(pyExecToolName, err, preempted)
		if errors.Is(err, sandbox.ErrWorkerReplaced) {
			res.Content = append(res.Content, llm.TextBlock(" The variables of all py_exec sessions of the task are lost."))
		}
		return "", pyExecStatus{}, &res
	}
	var st pyExecStatus
	first, out, ok := strings.Cut(resp.Stdout, "\n")
	if ok && json.Unmarshal([]byte(first), &st) == nil {
		_ = json.Unmarshal([]byte(st.Line), &st.pyExecSaid)
		return FormatSandboxOutput(out, resp.Stderr), st, nil
	}
	// The client did not get to run or was killed.
	var res actool.Result
	switch refused := sandboxRefusal(resp); {
	case preempted != nil && preempted.Load():
		res = formatPreemptedSandboxExecResult(resp, tc)
	case refused != nil:
		res = actool.Errorf("Error: " + refused.Error())
	case resp.ExitCode == 127:
		res = actool.Errorf("Error: python3 is not available in the worker image; use Bash")
	case resp.ExitCode == 137 || resp.ExitCode == 255:
		// SIGKILL, of the wrapper (137) or of its child (255).
		res = actool.Errorf("Error: the call was killed: with the worker container of the task, which is replaced when another command times out or is cancelled, or by a kill command that matched python3. The variables of all py_exec sessions of the task may be lost; check them before you run the code again.")
	default:
		res = formatSandboxExecResult(resp, tc)
	}
	return "", st, &res
}

// ---------- without the sandbox ----------

// localPyExecCommand is the command line of the host's Python with args after the flags.
func localPyExecCommand(ctx context.Context, args ...string) ([]string, error) {
	set := pyExecCommand.Load()
	if set == nil {
		return nil, errors.New("py_exec is not set up on this server; use Bash")
	}
	name, argv, err := (*set)(ctx, slices.Concat(pyExecFlags, args))
	if err != nil {
		return nil, err
	}
	return append([]string{name}, argv...), nil
}

// pyInterpreterRuns reports whether a local session has an interpreter.
func pyInterpreterRuns(taskID, session string) bool {
	pyExecMu.Lock()
	defer pyExecMu.Unlock()
	t := pyTasks[taskID]
	if t == nil {
		return false
	}
	s := t.sessions[session]
	return s != nil && s.proc != nil && !s.proc.ended()
}

// checkPyExecCode compiles the code of a call in a process of its own and returns what
// is wrong with it. It runs before the call opens its session or resets it, so bad code
// costs neither a session name nor the variables. "" is also the answer of a check that
// did not work: the interpreter then finds out.
func checkPyExecCode(ctx context.Context, code string) string {
	argv, err := localPyExecCommand(ctx, "-c", pyExecSource, "check")
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, pyExecStartTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(code) // it can hold secrets, and a command line is public
	cmd.WaitDelay = time.Second
	out, _ := cmd.Output()
	var answer struct {
		Problem string `json:"problem"`
	}
	_ = json.Unmarshal(out, &answer)
	return answer.Problem
}

// pyExecRequest is one line on the channel of a local interpreter.
type pyExecRequest struct {
	Code string            `json:"code"`
	Cwd  string            `json:"cwd"`
	Env  map[string]string `json:"env"`
	Who  string            `json:"who"`
	Mark string            `json:"mark"` // ends the output, before the status line
}

func (s *pySession) runLocal(ctx context.Context, call pyExecCall, tc *actool.ToolContext, python []string) (string, pyExecStatus) {
	// As Norma's Bash: the server's environment, no pagers or prompts, then the
	// proxy, CA and task variables of the run. The last entry of a name counts.
	env := slices.Concat(os.Environ(), []string{"PAGER=cat", "GIT_PAGER=cat", "SYSTEMD_PAGER=cat", "DEBIAN_FRONTEND=noninteractive"}, tc.Env)
	cwd, err := filepath.Abs(tc.WorkingDir)
	if err != nil {
		return "", pyExecStatus{Error: err.Error()}
	}
	req := pyExecRequest{Cwd: cwd, Who: call.who, Env: map[string]string{}}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && slices.Contains(pyExecRequestEnv, k) {
			req.Env[k] = v
		}
	}
	if s.proc != nil && call.reset {
		s.proc.kill()
	}
	started := s.proc == nil || s.proc.ended()
	if started {
		if err := s.start(ctx, python, cwd, env, req); err != nil {
			return "", pyExecStatus{Error: err.Error()}
		}
	}
	out, err := newPyOutput()
	if err != nil {
		return "", pyExecStatus{Error: err.Error()}
	}
	req.Code = call.code
	text, st := s.proc.run(ctx, req, out, time.Duration(call.timeoutMS)*time.Millisecond)
	if !started && st.sendFailed {
		// The reused interpreter exited between calls before cmd.Wait() closed
		// p.dead, so the request never reached it. Start a fresh one and run.
		started = true
		empty := req
		empty.Code = ""
		if err := s.start(ctx, python, cwd, env, empty); err != nil {
			return "", pyExecStatus{Error: err.Error()}
		}
		out, err = newPyOutput()
		if err != nil {
			return "", pyExecStatus{Error: err.Error()}
		}
		text, st = s.proc.run(ctx, req, out, time.Duration(call.timeoutMS)*time.Millisecond)
	}
	st.New = started
	return text, st
}

// start starts the interpreter of the session and waits until it answers an empty
// request, so the start does not count as time of the code.
func (s *pySession) start(ctx context.Context, python []string, cwd string, env []string, empty pyExecRequest) error {
	out, err := newPyOutput()
	if err != nil {
		return err
	}
	defer out.w.Close()
	if err := s.startProc(ctx, python, cwd, env, out.w); err != nil {
		return err
	}
	text, st := s.proc.run(ctx, empty, out, pyExecStartTimeout)
	if ctx.Err() != nil {
		return errPyExecTaskStopped
	}
	if st.Timeout || st.Died {
		return errors.New("Python did not start: " + text)
	}
	return nil
}

// startProc does so under pyExecMu, so a task that ends meanwhile either refuses the
// start or finds the process.
func (s *pySession) startProc(ctx context.Context, python []string, cwd string, env []string, out *os.File) (err error) {
	pyExecMu.Lock()
	defer pyExecMu.Unlock()
	if s.task.closed || s.task.life.Err() != nil || ctx.Err() != nil {
		return errPyExecTaskStopped
	}
	s.proc, err = startPyProc(python, cwd, env, out)
	return err
}

// pyProc is a local interpreter, the leader of its own process group.
type pyProc struct {
	pid     int
	channel *net.UnixConn // its descriptor 3, for the requests
	killed  atomic.Bool
	dead    chan struct{} // the process has ended
}

// ended reports whether the interpreter can take no request. A killed one may need
// a moment to die.
func (p *pyProc) ended() bool {
	select {
	case <-p.dead:
		return true
	default:
		return p.killed.Load()
	}
}

func (p *pyProc) kill() {
	if !p.ended() {
		p.killed.Store(true)
		killGroup(p.pid)
	}
}

// run sends one request with the pipe for its output and collects the output. Unless
// the interpreter answers in time it is killed.
func (p *pyProc) run(ctx context.Context, req pyExecRequest, out *pyOutput, timeout time.Duration) (string, pyExecStatus) {
	req.Mark = string(out.mark)
	line, _ := json.Marshal(req)
	if err := p.send(append(line, '\n'), out.w); err != nil {
		out.w.Close()
		p.kill()
		_ = out.r.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		<-out.done
		out.keep(len(out.rest))
		return string(out.head), pyExecStatus{Died: true, Cut: out.cut, sendFailed: true}
	}
	out.w.Close()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var st pyExecStatus
	select {
	case <-out.done:
	case <-p.dead:
	case <-ctx.Done():
		st.Stopped = true
	case <-timer.C:
		st.Timeout = true
	}
	if st.Stopped || st.Timeout {
		p.kill()
		select {
		case <-p.dead:
		case <-time.After(2 * time.Second):
		}
	}
	// All that the interpreter wrote is in the pipe by now, but a process that left
	// its group can hold the pipe open.
	_ = out.r.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	<-out.done
	if out.status == nil {
		out.keep(len(out.rest))
		st.Died = !st.Stopped && !st.Timeout
		p.kill()
	} else {
		_ = json.Unmarshal(out.status, &st.pyExecSaid)
	}
	st.Cut = out.cut
	return string(out.head), st
}

// pyOutput reads the output of one call, which ends with the mark and a status line,
// and keeps its first bytes. It is class Output of py_exec.py.
type pyOutput struct {
	r, w       *os.File
	mark       []byte
	head, rest []byte
	cut        bool
	status     []byte
	done       chan struct{} // the status line is there, or nothing writes any more
}

func newPyOutput() (*pyOutput, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	o := &pyOutput{r: r, w: w, mark: []byte(newBashExecID()), done: make(chan struct{})}
	go func() {
		defer close(o.done)
		defer r.Close()
		buf := make([]byte, 32*1024)
		for o.status == nil {
			n, err := r.Read(buf)
			o.feed(buf[:n])
			if err != nil {
				return
			}
		}
	}()
	return o, nil
}

func (o *pyOutput) feed(chunk []byte) {
	o.rest = append(o.rest, chunk...)
	at := bytes.Index(o.rest, o.mark)
	if at < 0 {
		o.keep(max(0, len(o.rest)-len(o.mark)+1))
		return
	}
	o.keep(at)
	line, _, ended := bytes.Cut(o.rest[len(o.mark):], []byte("\n"))
	if ended || len(line) > pyExecMaxStatus {
		o.status = line
	}
}

func (o *pyOutput) keep(n int) {
	room := pyExecMaxOutput - len(o.head)
	o.cut = o.cut || n > room
	o.head = append(o.head, o.rest[:min(n, room)]...)
	o.rest = o.rest[n:]
}
