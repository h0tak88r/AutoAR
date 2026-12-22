//go:build unix

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
)

// isolationProbeArg is the argv marker of the self-test probe:
// artex __artex-isolation-probe, with an isolationProbeSpec on stdin.
const isolationProbeArg = "__artex-isolation-probe"

// isolationProbeTimeout bounds the probe, database attempt included.
const isolationProbeTimeout = 30 * time.Second

// isolationProbeSpec is what the probe checks from inside an executor process.
type isolationProbeSpec struct {
	UID       uint32 `json:"uid"`
	GID       uint32 `json:"gid"`
	ServerPID int    `json:"server_pid"`
	// Unreadable are files no agent process may open for reading.
	Unreadable []string `json:"unreadable,omitempty"`
	// Unwritable are directories no agent process may create an entry in.
	Unwritable []string `json:"unwritable,omitempty"`
	// DB names the server's database at each host its DSN lists, fallbacks included:
	// the real address the server connects to, never one the self-test picks. The
	// probe connects to each without a password.
	DB []isolationProbeDB `json:"db,omitempty"`
}

type isolationProbeDB struct {
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	User     string `json:"user"`
	Database string `json:"database"`
}

// isolationProbeReport is the probe's answer on stdout.
type isolationProbeReport struct {
	Failures []string `json:"failures"`
}

// IsolationSelfTest checks that agent processes and file tools are isolated from
// the server. It returns nil when every check passes, otherwise an error that names
// each failure. With the privilege drop disabled there is nothing to test: agent
// processes run as the server, and that is reported as the failure.
func IsolationSelfTest(p ExecPrivilege, t IsolationTargets) error {
	if !p.Enabled {
		return errors.New("agent processes run with the server's identity: the privilege drop is off (the server is not root, or -exec-uid is negative)")
	}
	spec := isolationSpec(p, t)
	failures := fileToolIsolationFailures(spec.Unreadable)
	if t.DSN != "" && len(spec.DB) == 0 {
		failures = append(failures, "the database DSN names no host the self-test can check")
	}
	failures = append(failures, replaceableDirFailures(spec.Unwritable, p.UID, p.GID)...)
	failures = append(failures, skillTreeFailures(t.SkillDir, p.UID, p.GID)...)
	rep, err := runIsolationProbe(spec)
	if err != nil {
		failures = append(failures, fmt.Sprintf("the probe did not run through the Bash shim: %v", err))
	} else {
		failures = append(failures, rep.Failures...)
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

// LockDownKeyDir ensures keyDir exists with mode 0700 and tightens an existing
// directory (such as a host bind mount whose default 0755 masks the image's
// 0700) plus any existing jwt.key / secret.key files inside it to 0600.
//
// The server runs as root, so nothing is changed by path: keyDir is opened under
// a root at its parent and must be a directory, not a symlink, the one opened
// being the one checked; its mode is changed through that descriptor, and each
// key goes through traffic.RestrictFile (a regular file with a single link,
// never followed, never chmodded in place). A keyDir that is a symlink or not a
// directory fails the start rather than lead the chmod to a directory elsewhere.
func LockDownKeyDir(keyDir string) error {
	if strings.TrimSpace(keyDir) == "" {
		return nil
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return fmt.Errorf("create key dir %s: %w", keyDir, err)
	}
	clean := filepath.Clean(keyDir)
	parent, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return fmt.Errorf("open the parent of key dir %s: %w", keyDir, err)
	}
	defer parent.Close()
	dir, err := traffic.OpenRealDir(parent, filepath.Base(clean))
	if err != nil {
		return fmt.Errorf("open key dir %s: %w", keyDir, err)
	}
	defer dir.Close()
	d, err := dir.Open(".")
	if err != nil {
		return fmt.Errorf("open key dir %s: %w", keyDir, err)
	}
	err = d.Chmod(0o700)
	d.Close()
	if err != nil {
		return fmt.Errorf("chmod 0700 key dir %s: %w", keyDir, err)
	}
	for _, name := range []string{jwtKeyFilename, "secret.key"} {
		if err := traffic.RestrictFile(dir, name, 0o600); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return fmt.Errorf("chmod 0600 key file %s: %w", filepath.Join(keyDir, name), err)
		}
	}
	return nil
}

// LockDownCAKey tightens the MITM CA private key under dataDir to 0600 before the
// isolation self-test runs. traffic.Open also does this, but it runs only after
// the self-test, so a key an older version left world-readable (0644) would fail
// the start on upgrade. The key is checked through a descriptor opened under an
// os.Root at dataDir and never chmodded in place (traffic.RestrictCAKey): a
// symlinked traffic/ or traffic/_ca/, or a symlinked, hard-linked or non-regular
// key is refused, so the server (root) never changes the mode of a file outside
// the data directory. A missing key is fine: there is nothing to tighten yet.
func LockDownCAKey(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	p := filepath.Join(dataDir, "traffic", "_ca", "mitmproxy-ca.pem")
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open data dir %s: %w", dataDir, err)
	}
	defer root.Close()
	if err := traffic.RestrictCAKey(root, "traffic", "_ca"); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("chmod 0600 CA key %s: %w", p, err)
	}
	return nil
}

// isolationSpec builds the probe's checks from the server's paths.
func isolationSpec(p ExecPrivilege, t IsolationTargets) isolationProbeSpec {
	spec := isolationProbeSpec{UID: p.UID, GID: p.GID, ServerPID: os.Getpid()}
	if t.KeyDir != "" {
		spec.Unreadable = append(spec.Unreadable, t.KeyDir, filepath.Join(t.KeyDir, "jwt.key"), filepath.Join(t.KeyDir, "secret.key"))
	}
	if t.ConfigPath != "" {
		spec.Unreadable = append(spec.Unreadable, t.ConfigPath)
	}
	if t.DataDir != "" {
		index := filepath.Join(t.DataDir, "traffic", "_index")
		spec.Unreadable = append(spec.Unreadable, filepath.Join(t.DataDir, "traffic", "_ca", "mitmproxy-ca.pem"),
			index, filepath.Join(index, "index.sqlite"))
	}
	// The directories of the keys, the config and the data: an agent process that
	// can create an entry there can plant a key, a config or a whole data tree that
	// the server uses at its next start.
	// The skill directory too: a skill an agent process writes there directly would
	// skip the approval of create_skill (see skillTreeFailures).
	for _, dir := range []string{t.DataDir, t.KeyDir, configDir(t.ConfigPath), t.SkillDir} {
		if dir != "" && !slices.Contains(spec.Unwritable, dir) {
			spec.Unwritable = append(spec.Unwritable, dir)
		}
	}
	if t.DSN != "" {
		if cfg, err := pgx.ParseConfig(t.DSN); err == nil {
			spec.DB = dsnProbeHosts(cfg)
		}
	}
	return spec
}

// dsnProbeHosts lists each distinct host and port of a parsed DSN, the first one
// and its fallbacks (pgx adds a fallback per TLS attempt, so hosts repeat).
func dsnProbeHosts(cfg *pgx.ConnConfig) []isolationProbeDB {
	var out []isolationProbeDB
	add := func(host string, port uint16) {
		if host == "" {
			return
		}
		for _, db := range out {
			if db.Host == host && db.Port == port {
				return
			}
		}
		out = append(out, isolationProbeDB{Host: host, Port: port, User: cfg.User, Database: cfg.Database})
	}
	add(cfg.Host, cfg.Port)
	for _, fb := range cfg.Fallbacks {
		add(fb.Host, fb.Port)
	}
	return out
}

func configDir(configPath string) string {
	if configPath == "" {
		return ""
	}
	return filepath.Dir(configPath)
}

// replaceableDirFailures reports each directory whose parent lets the executor
// rename it and put another in its place: the parent is owned by the executor, or
// the executor can write in it and it is not sticky. The probe checks the
// directories themselves; their parents are checked here from the owners and mode
// bits, since a sticky world-writable parent such as /tmp is writable yet safe.
func replaceableDirFailures(dirs []string, execUID, execGID uint32) []string {
	var failures []string
	for _, dir := range dirs {
		abs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		parent := filepath.Dir(abs)
		fi, err := os.Stat(parent)
		if err != nil {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if why := parentReplaceable(fi.Mode(), st.Uid, st.Gid, execUID, execGID); why != "" {
			failures = append(failures, fmt.Sprintf("an agent process can replace %s: its parent %s %s", dir, parent, why))
		}
	}
	return failures
}

// parentReplaceable is the decision of replaceableDirFailures for one parent.
func parentReplaceable(mode fs.FileMode, uid, gid, execUID, execGID uint32) string {
	if uid == execUID {
		return fmt.Sprintf("is owned by the executor uid %d", execUID)
	}
	if mode&fs.ModeSticky == 0 {
		if why := normaTaskDirExecWrite(mode.Perm(), uid, gid, execUID, execGID); why != "" {
			return "is writable by the executor and not sticky (" + why + ")"
		}
	}
	return ""
}

// skillTreeMaxFailures caps what skillTreeFailures reports for one tree.
const skillTreeMaxFailures = 20

// skillTreeFailures reports each file and directory under the skill directory that
// an agent process could change: agents load skill files as instructions, so a skill
// written there directly would bypass the operator approval that create_skill and
// update_skill_file need (intercept/persistence.go). It decides from the owners and
// mode bits, without writing anything: an entry owned by the executor uid, or
// writable by the executor gid or by others, is reported. A symlink is judged by its
// target and not descended. The probe checks the directory itself for writes and
// replaceableDirFailures its parent.
func skillTreeFailures(root string, execUID, execGID uint32) []string {
	if root == "" {
		return nil
	}
	if _, err := os.Stat(root); err != nil {
		return nil
	}
	var failures []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		fi, err := os.Stat(path)
		if err != nil {
			return nil
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		if why := normaTaskDirExecWrite(fi.Mode().Perm(), st.Uid, st.Gid, execUID, execGID); why != "" {
			failures = append(failures, fmt.Sprintf("an agent process can change the skill entry %s, bypassing the skill approval: %s", path, why))
		}
		if len(failures) >= skillTreeMaxFailures {
			return fs.SkipAll
		}
		return nil
	})
	return failures
}

// secretOpenFailure checks the open under the caller's identity. Inspect the
// descriptor so the diagnostic describes the object at the time of the probe.
func secretOpenFailure(actor, path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return ""
	}
	if err != nil {
		return fmt.Sprintf("%s could not check %s: %v", actor, path, err)
	}
	defer f.Close()
	msg := fmt.Sprintf("%s opened %s for reading", actor, path)
	info, err := f.Stat()
	if err != nil {
		return fmt.Sprintf("%s (stat failed: %v)", msg, err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%s (mode=%s uid=%d gid=%d)", msg, info.Mode(), st.Uid, st.Gid)
	}
	return fmt.Sprintf("%s (mode=%s)", msg, info.Mode())
}

// fileToolIsolationFailures checks each secret through the file tool identity.
func fileToolIsolationFailures(secrets []string) []string {
	if !agent.FileToolIdentitySupported() {
		return []string{"the agent's file tools run with the server's identity on this platform"}
	}
	var failures []string
	for _, path := range secrets {
		var failure string
		if err := agent.RunAsFileToolIdentity(func() {
			failure = secretOpenFailure("the file tools", path)
		}); err != nil {
			failures = append(failures, fmt.Sprintf("the file tool identity cannot be applied: %v", err))
			break
		}
		if failure != "" {
			failures = append(failures, failure)
		}
	}
	return failures
}

// runIsolationProbe starts the probe the way the agent's Bash starts: "bash" looked
// up on PATH, where InstallBashShim put the shim that drops to the executor. bash
// then execs this binary as the probe, which gets the spec on stdin.
func runIsolationProbe(spec isolationProbeSpec) (isolationProbeReport, error) {
	var rep isolationProbeReport
	self, err := os.Executable()
	if err != nil {
		return rep, err
	}
	in, err := json.Marshal(spec)
	if err != nil {
		return rep, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), isolationProbeTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, "bash", "-c", `exec "$0" `+isolationProbeArg, self)
	c.Dir = "/"
	c.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return rep, fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	if err := json.Unmarshal(out, &rep); err != nil {
		return rep, fmt.Errorf("unreadable probe report %q: %v", out, err)
	}
	return rep, nil
}

// runIsolationProbeMain is the probe process: it reads the spec, checks, writes
// the report and exits.
func runIsolationProbeMain() {
	var spec isolationProbeSpec
	rep := isolationProbeReport{Failures: []string{}}
	if err := json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
		rep.Failures = append(rep.Failures, fmt.Sprintf("probe: bad spec: %v", err))
	} else {
		rep.Failures = append(rep.Failures, checkIsolationAsExecutor(spec)...)
	}
	_ = json.NewEncoder(os.Stdout).Encode(rep)
	os.Exit(0)
}

// bashOwnEnv are the variables bash itself exports to the programs it starts.
var bashOwnEnv = nameSet("PWD", "OLDPWD", "SHLVL", "_")

// checkIsolationAsExecutor runs the checks of spec in the calling process and
// returns what failed.
func checkIsolationAsExecutor(spec isolationProbeSpec) []string {
	var failures []string
	fail := func(format string, args ...any) { failures = append(failures, fmt.Sprintf(format, args...)) }

	if uid, euid := os.Getuid(), os.Geteuid(); uid != int(spec.UID) || euid != int(spec.UID) {
		fail("Bash runs as uid %d (effective %d), not the executor uid %d", uid, euid, spec.UID)
	}
	if gid := os.Getgid(); gid != int(spec.GID) {
		fail("Bash runs as gid %d, not the executor gid %d", gid, spec.GID)
	}
	if groups, err := os.Getgroups(); err != nil || len(groups) != 1 || groups[0] != int(spec.GID) {
		fail("Bash has the supplementary groups %v, want only the executor gid %d", groups, spec.GID)
	}
	for _, path := range spec.Unreadable {
		if failure := secretOpenFailure("Bash", path); failure != "" {
			failures = append(failures, failure)
		}
	}
	if spec.ServerPID > 0 {
		if _, err := os.Stat("/proc/self"); err == nil {
			for _, name := range []string{"environ", "mem"} {
				path := "/proc/" + strconv.Itoa(spec.ServerPID) + "/" + name
				if f, err := os.Open(path); err == nil {
					f.Close()
					fail("Bash can read the server's %s", path)
				}
			}
		}
	}
	for _, dir := range spec.Unwritable {
		if f, err := os.CreateTemp(dir, ".artex-isolation-probe-*"); err == nil {
			name := f.Name()
			f.Close()
			os.Remove(name)
			fail("Bash can create files in %s", dir)
		}
	}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !executorEnvAllowed(name) && !bashOwnEnv[name] {
			fail("the variable %s reached Bash: it is not on the agent environment allowlist", name)
		}
	}
	for i := range spec.DB {
		db := &spec.DB[i]
		if err := connectWithoutPassword(db); err == nil {
			fail("Bash opened a database session as %q on %s:%d without the server's password", db.User, db.Host, db.Port)
		}
	}
	return failures
}

// connectWithoutPassword tries a session on the server's database with its user
// and no password. nil means the database let the executor in.
// The default sslmode (prefer) is kept: TLS first, then plain, as a client in the
// agent's shell would try.
func connectWithoutPassword(db *isolationProbeDB) error {
	quote := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace
	dsn := fmt.Sprintf("host='%s' port=%d user='%s' dbname='%s' connect_timeout=5",
		quote(db.Host), db.Port, quote(db.User), quote(db.Database))
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return err
	}
	cfg.Password = "" // not even one from a password file in the executor's home
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	conn.Close(context.Background())
	return nil
}
