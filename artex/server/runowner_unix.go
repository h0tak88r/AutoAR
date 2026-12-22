//go:build unix

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/scopeguard"
	"golang.org/x/sys/unix"
)

// Hunts of different programs and members run at the same time in one container,
// and what an agent reads from a target can talk it into something. Behind the
// scope guard each hunt and each chat therefore runs as a user of its own
// (scopeguard.Owner.UID), and its folders open for the group with the same number
// only:
//
//	tasks/<id>                       root:<uid> 0750, with
//	tasks/<id>/main, tasks/<id>/i<N> root:<uid> 2770
//	sessions/conv-<id>               root:<uid> 2770
//	spill/tasks/<id>, spill/sessions/conv-<id>  root:<uid> 0750
//	exec-homes/<id or conv-id>       root:<uid> 2770
//
// The number comes from the id of the hunt and never changes, so nothing has to be
// handed over after a restart.

const (
	ownParentMode = 0o750
	ownDirMode    = 0o770 | os.ModeSetgid
	// runUmask keeps what such a process creates from every other user.
	runUmask = 0o007
)

// dirOwner is the hunt or chat that the directory rel below the data directory
// belongs to, and how many of its path components make up the owner's own folder.
func dirOwner(rel string) (o scopeguard.Owner, own int) {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	at := 0
	if parts[0] == "spill" {
		at = 1
	}
	if len(parts) < at+2 {
		return scopeguard.Owner{}, 0
	}
	name, isChat := strings.CutPrefix(parts[at+1], "conv-")
	id, err := strconv.ParseInt(name, 10, 64)
	if err != nil || strconv.FormatInt(id, 10) != name {
		return scopeguard.Owner{}, 0
	}
	switch kind := parts[at]; {
	case isChat && (kind == "sessions" || kind == runHomesDir):
		o.ConversationID = id
	case !isChat && (kind == "tasks" || kind == runHomesDir):
		o.TaskID = id
	}
	if _, ok := o.UID(); !ok {
		return scopeguard.Owner{}, 0
	}
	return o, at + 2
}

// makeOwnDir creates the directory leaf below base for the hunt or chat it belongs
// to. Every directory above the owner's folder is root:root 0755. A parent is set
// before the next level is touched.
func makeOwnDir(base, leaf string, mode os.FileMode) error {
	rel, err := filepath.Rel(base, leaf)
	if err != nil || !filepath.IsLocal(rel) {
		return fmt.Errorf("%s is not below %s", leaf, base)
	}
	o, own := dirOwner(rel)
	if own == 0 {
		return fmt.Errorf("%s belongs to no hunt and no chat", leaf)
	}
	uid, _ := o.UID()
	parts := strings.Split(rel, string(filepath.Separator))
	dir := base
	for i, part := range parts {
		dir = filepath.Join(dir, part)
		group, m := 0, os.FileMode(0o755)
		if i >= own-1 {
			group, m = int(uid), ownParentMode
			if parts[0] == runHomesDir {
				m = ownDirMode
			}
		}
		if i == len(parts)-1 {
			m = mode
		}
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := setDirOwner(dir, group, m); err != nil {
			return err
		}
	}
	return nil
}

func makeRunHome(home string, o scopeguard.Owner) error {
	base := filepath.Dir(filepath.Dir(home))
	for _, d := range []string{home, filepath.Join(home, homeTmpDir)} {
		if err := makeOwnDir(base, d, ownDirMode); err != nil {
			return err
		}
	}
	uid, _ := o.UID()
	return addAccount(uid, home)
}

// makeBrowserFiles makes the directory for what a browser of the run o saves. The run
// reads there and only the browser writes: at home the directory could be replaced by a
// link to another place the browser may write to.
func makeBrowserFiles(browser ExecPrivilege, o scopeguard.Owner) (string, error) {
	base := ownBase.Load()
	if base == nil {
		return "", errors.New("the folders of the hunts are not prepared")
	}
	kind := "tasks"
	if o.ConversationID > 0 {
		kind = "sessions"
	}
	dir := filepath.Join(*base, "spill", kind, o.ID(), "browser")
	if err := makeOwnDir(*base, dir, ownParentMode|os.ModeSetgid); err != nil {
		return "", err
	}
	return dir, os.Chown(dir, int(browser.UID), -1)
}

// runWorkDir is the directory the run works in, "" when it is not known.
func runWorkDir(ri agent.RunInfo) string {
	base := ownBase.Load()
	switch {
	case base == nil:
	case ri.TaskID > 0:
		return agent.EnsureRunDir(*base, ri.TaskID, ri.IntentID)
	case ri.SessionID != "":
		return agent.EnsureSessionDir(*base, ri.SessionID)
	}
	return ""
}

// prepareRunOwners gives the folders on disk to their hunts and chats, in the
// first start after an update or with the guard, and has new ones made that way.
func prepareRunOwners(p ExecPrivilege, dataDir string) error {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	for _, sub := range []string{"tasks", "sessions", "spill", "spill/tasks", "spill/sessions", runHomesDir} {
		root := filepath.Join(abs, sub)
		if err := os.MkdirAll(root, 0o755); err != nil {
			return err
		}
		if err := setDirOwner(root, 0, 0o755); err != nil {
			return err
		}
		if sub == "spill" {
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			dir := filepath.Join(root, e.Name())
			if _, own := dirOwner(filepath.Join(sub, e.Name())); own == 0 {
				// Nobody's, for example what an interrupted deletion left.
				err = setDirOwner(dir, 0, 0o700)
			} else {
				err = ownDir(abs, dir, false)
			}
			if err != nil {
				// One hunt must not keep the engine from starting.
				log.Printf("[exec] %s could not be handed over completely: %v", dir, err)
			}
			if sub == runHomesDir {
				if err := os.RemoveAll(filepath.Join(dir, homeTmpDir)); err != nil {
					log.Printf("[exec] empty %s: %v", filepath.Join(dir, homeTmpDir), err)
				}
			}
		}
	}
	// Files uploaded for a hunt that does not exist yet. Its description names their
	// path, with a random id; nobody else can list it.
	drafts := filepath.Join(abs, draftsDir)
	if err := errors.Join(os.MkdirAll(drafts, 0o711), setDirOwner(drafts, 0, 0o711)); err != nil {
		return err
	}
	runHomes = filepath.Join(abs, runHomesDir)
	ownBase.Store(&abs)
	if err := closeSharedTemp(p, filepath.Join(abs, execHomeDir)); err != nil {
		return err
	}
	agent.SetRunDirMaker(func(base, leaf string) error { return makeOwnDir(base, leaf, ownDirMode) })
	agent.SetSpillDirMaker(
		func(base, dir string) error { return makeOwnDir(base, dir, ownParentMode) },
		func(dir string) error {
			fi, err := os.Stat(dir)
			if err != nil {
				return err
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				return fmt.Errorf("%s: no owner in its file information", dir)
			}
			return shareSpillFiles(dir, int(st.Gid))
		},
	)
	agent.SetRunFileIdentity(func(ctx context.Context) (agent.FileToolIdentity, bool) {
		uid, ok := guardOwner(agent.RunInfoFrom(ctx)).UID()
		return agent.FileToolIdentity{UID: uid, GID: uid}, ok
	})
	return nil
}

// ownDir gives dir, the folder of a hunt or chat below base, and all it holds to
// its owner. The folder is closed until that is done, so the group on it says
// whether it is; again does it anyway, for what an archive brought back.
func ownDir(base, dir string, again bool) error {
	rel, err := filepath.Rel(base, dir)
	if err != nil {
		return err
	}
	o, own := dirOwner(rel)
	if own == 0 {
		return fmt.Errorf("%s belongs to no hunt and no chat", dir)
	}
	owner, _ := o.UID()
	uid, gid := int(owner), int(owner)
	mode := os.FileMode(ownDirMode)
	spill, task := strings.HasPrefix(rel, "spill"), strings.HasPrefix(rel, "tasks")
	if spill || task {
		mode = ownParentMode
	}
	if spill {
		uid = 0 // its owner reads what is in it
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && !again && st.Uid == 0 && int(st.Gid) == gid {
		return nil
	}
	if err := errors.Join(f.Chown(0, 0), f.Chmod(0o700)); err != nil {
		return err
	}
	err = ownEntries(f, uid, gid)
	if task {
		names, lerr := os.ReadDir(dir)
		err = errors.Join(err, lerr)
		for _, e := range names {
			if e.IsDir() && agent.IsRunDirName(e.Name()) {
				err = errors.Join(err, setDirOwner(filepath.Join(dir, e.Name()), gid, ownDirMode))
			}
		}
	}
	if spill {
		err = errors.Join(err, shareSpillFiles(dir, gid))
	}
	return errors.Join(err, setDirOwner(dir, gid, mode))
}

// ownEntries changes the owner of everything below the open directory f, without
// following a link. It goes on after an error and returns the first ones.
func ownEntries(f *os.File, uid, gid int) error {
	var errs []error
	fail := func(name string, err error) {
		if err != nil && len(errs) < 5 {
			errs = append(errs, fmt.Errorf("%s: %w", filepath.Join(f.Name(), name), err))
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	entries, err := f.ReadDir(-1)
	fail("", err)
	for _, e := range entries {
		var st unix.Stat_t
		if err := unix.Fstatat(int(f.Fd()), e.Name(), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			fail(e.Name(), err)
			continue
		}
		if st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink > 1 && st.Uid == 0 {
			continue // it can be a file of the server under a second name
		}
		if err := unix.Fchownat(int(f.Fd()), e.Name(), uid, gid, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			fail(e.Name(), err)
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		fd, err := unix.Openat(int(f.Fd()), e.Name(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			fail(e.Name(), err)
			continue
		}
		sub := os.NewFile(uintptr(fd), filepath.Join(f.Name(), e.Name()))
		if err := ownEntries(sub, uid, gid); err != nil && len(errs) < 5 {
			errs = append(errs, err)
		}
		sub.Close()
	}
	return errors.Join(errs...)
}

// ownRestoredDir is ownDir for a folder an archive brought back.
func ownRestoredDir(dir string) error {
	base := ownBase.Load()
	if base == nil {
		return errors.New("the folders of the hunts are not prepared")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	return ownDir(*base, abs, true)
}

// The account the image gives the executor. A host that runs the engine without
// the image does not have it, and there /etc/passwd and /tmp are not the engine's.
const imageAccount = "artex-exec"

var (
	accountMu sync.Mutex
	ownBase   atomic.Pointer[string] // the data directory, set by prepareRunOwners
)

func inOwnImage(uid uint32) bool {
	raw, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return false
	}
	return strings.Contains("\n"+string(raw), fmt.Sprintf("\n%s:x:%d:", imageAccount, uid))
}

// addAccount gives uid a line in /etc/passwd: ssh and others refuse to run for a
// user without one.
func addAccount(uid uint32, home string) error {
	if !inOwnImage(DefaultExecUID) {
		return nil
	}
	accountMu.Lock()
	defer accountMu.Unlock()
	raw, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return err
	}
	line := fmt.Sprintf("hunt-%s:x:%d:%d::%s:/bin/bash", filepath.Base(home), uid, uid, home)
	if slices.Contains(strings.Split(string(raw), "\n"), line) {
		return nil
	}
	f, err := os.OpenFile("/etc/passwd", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(line + "\n")
	return errors.Join(err, f.Close())
}

// sharedTemp are the places of the image any user can write to and by habit runs
// or reads files from. /dev/shm stays open: browsers need it.
var sharedTemp = []string{"/tmp", "/var/tmp", "/run/lock"}

// closeSharedTemp takes them from the agents, who have a temp directory at home:
// a hunt could leave a script there under a name another hunt is likely to use.
func closeSharedTemp(p ExecPrivilege, execHome string) error {
	if !inOwnImage(p.UID) {
		return nil
	}
	tmp := filepath.Join(execHome, homeTmpDir)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	if err := os.Lchown(tmp, int(p.UID), int(p.GID)); err != nil {
		return err
	}
	for _, dir := range sharedTemp {
		if err := os.Chmod(dir, 0o755); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
