//go:build linux

package landlock

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ABI returns the Landlock ABI version the running kernel supports, or 0 when
// Landlock is unavailable (kernel older than 5.13, CONFIG_SECURITY_LANDLOCK
// disabled, or a container runtime that blocks the syscalls).
func ABI() int {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0
	}
	return int(abi)
}

// rights holds the kernel access bits for the running ABI. ABI 2 added REFER
// (rename/link across directories) and ABI 3 added TRUNCATE; passing a bit an
// older kernel does not know makes landlock_create_ruleset fail with EINVAL, so
// the sets are built per ABI.
type rights struct {
	read     uint64
	fileMeta uint64 // file-level write rights
	dirMeta  uint64 // directory-level write rights
	execute  uint64
	handled  uint64
}

func rightsFor(abi int) rights {
	r := rights{
		read:     unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR,
		fileMeta: unix.LANDLOCK_ACCESS_FS_WRITE_FILE,
		dirMeta: unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
			unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
			unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
			unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
			unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
			unix.LANDLOCK_ACCESS_FS_MAKE_REG |
			unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
			unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
			unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
			unix.LANDLOCK_ACCESS_FS_MAKE_SYM,
		execute: unix.LANDLOCK_ACCESS_FS_EXECUTE,
	}
	if abi >= 2 {
		r.dirMeta |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		// TRUNCATE governs truncate(2), ftruncate(2) and open(O_TRUNC), which is
		// how every shell redirect and every "open for writing" that replaces an
		// existing file works. It is a file-level right, but a directory rule
		// also governs the files beneath it, so a writable directory rule has to
		// grant it: otherwise a plain overwrite inside /workspace fails on
		// Linux 6.2+ while the same write creates a new file fine.
		r.fileMeta |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
		r.dirMeta |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	r.handled = r.read | r.dirMeta | r.fileMeta | r.execute
	return r
}

// ruleRights translates one rule into the access bits the kernel accepts for
// that inode type. Directories accept the MAKE_*/REMOVE_* and READ_DIR bits;
// other inodes accept only the file-level bits.
func ruleRights(access Access, isDir, isRegular bool, r rights) uint64 {
	var allowed uint64
	if access&Read != 0 {
		allowed |= unix.LANDLOCK_ACCESS_FS_READ_FILE
		if isDir {
			allowed |= unix.LANDLOCK_ACCESS_FS_READ_DIR
		}
	}
	if access&Write != 0 {
		if isDir {
			allowed |= r.dirMeta
		} else {
			allowed |= unix.LANDLOCK_ACCESS_FS_WRITE_FILE
			if isRegular {
				allowed |= r.fileMeta & unix.LANDLOCK_ACCESS_FS_TRUNCATE
			}
		}
	}
	if access&Execute != 0 {
		allowed |= unix.LANDLOCK_ACCESS_FS_EXECUTE
	}
	return allowed & r.handled
}

// Restrict applies p to the calling OS thread and to every child it starts
// afterwards. Rights not granted by a rule are denied and the restriction can
// never be widened, not by a later Restrict call and not by a descendant.
//
// The policy is attached to the calling thread, not to the whole process: call
// runtime.LockOSThread before Restrict when the process has other goroutines,
// and exec on the same thread. artex-exec-wrap does exactly that.
func Restrict(p Policy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	abi := ABI()
	if abi < 1 {
		return ErrUnsupported
	}
	return restrict(abi, p)
}

func restrict(abi int, p Policy) error {
	r := rightsFor(abi)
	handled := r.handled
	ruleset, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&handled)), unsafe.Sizeof(handled), 0)
	if errno != 0 {
		return fmt.Errorf("landlock: create ruleset: %w", errno)
	}
	defer unix.Close(int(ruleset))

	for _, rule := range p.Rules {
		const flags = unix.O_PATH | unix.O_CLOEXEC
		var fd int
		var err error
		if rule.directoryOnly {
			// Resolve every component without symlinks in one lookup. Keep
			// this descriptor for both fstat and LANDLOCK_ADD_RULE.
			fd, err = unix.Openat2(unix.AT_FDCWD, rule.Path, &unix.OpenHow{
				Flags: flags, Resolve: unix.RESOLVE_NO_SYMLINKS,
			})
		} else {
			// Image paths such as /bin may be symlinks.
			fd, err = unix.Open(rule.Path, flags, 0)
		}
		if err == unix.ENOENT || (!rule.directoryOnly && err == unix.ENOTDIR) {
			// No inode means no rights. Never substitute a parent or retry
			// the lookup. A file or symlink in a grant still fails closed.
			if rule.directoryOnly {
				fmt.Fprintf(os.Stderr, "landlock: skipping absent directory grant %q\n", rule.Path)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("landlock: open %s: %w", rule.Path, err)
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		if err != nil {
			unix.Close(fd)
			return fmt.Errorf("landlock: stat %s: %w", rule.Path, err)
		}
		isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
		if rule.directoryOnly && !isDir {
			unix.Close(fd)
			return fmt.Errorf("landlock: directory grant %s: %w", rule.Path, unix.ENOTDIR)
		}
		isRegular := st.Mode&unix.S_IFMT == unix.S_IFREG
		allowed := ruleRights(rule.Access, isDir, isRegular, r)
		if allowed != 0 {
			attr := unix.LandlockPathBeneathAttr{Allowed_access: allowed, Parent_fd: int32(fd)}
			_, _, errno = unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, ruleset, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
			if errno != 0 {
				unix.Close(fd)
				return fmt.Errorf("landlock: add rule for %s: %w", rule.Path, errno)
			}
		}
		unix.Close(fd)
	}

	// landlock_restrict_self is refused unless the process opted in to never
	// gaining privileges through setuid/setgid or file capabilities. The worker
	// already runs with no-new-privileges, but the syscall flag is mandatory.
	err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("landlock: no_new_privs: %w", err)
	}
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0, 0)
	if errno != 0 {
		return fmt.Errorf("landlock: restrict self: %w", errno)
	}
	return nil
}
