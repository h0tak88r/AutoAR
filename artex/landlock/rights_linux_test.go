//go:build linux

package landlock

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestRightsForABI pins the per-ABI access masks. A bit the running kernel does
// not know makes landlock_create_ruleset fail with EINVAL, so the split between
// ABI 1, 2 and 3 has to stay exact.
func TestRightsForABI(t *testing.T) {
	abi1 := rightsFor(1)
	if abi1.handled&unix.LANDLOCK_ACCESS_FS_REFER != 0 {
		t.Error("ABI 1 has no REFER right")
	}
	if abi1.handled&unix.LANDLOCK_ACCESS_FS_TRUNCATE != 0 {
		t.Error("ABI 1 has no TRUNCATE right")
	}
	for _, bit := range []uint64{
		unix.LANDLOCK_ACCESS_FS_EXECUTE,
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE,
		unix.LANDLOCK_ACCESS_FS_READ_FILE,
		unix.LANDLOCK_ACCESS_FS_READ_DIR,
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR,
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE,
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR,
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR,
		unix.LANDLOCK_ACCESS_FS_MAKE_REG,
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK,
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO,
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK,
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM,
	} {
		if abi1.handled&bit == 0 {
			t.Errorf("ABI 1 handled mask is missing %#x", bit)
		}
	}

	abi2 := rightsFor(2)
	if abi2.handled&unix.LANDLOCK_ACCESS_FS_REFER == 0 {
		t.Error("ABI 2 must handle REFER")
	}
	if abi2.handled&unix.LANDLOCK_ACCESS_FS_TRUNCATE != 0 {
		t.Error("ABI 2 has no TRUNCATE right")
	}

	abi3 := rightsFor(3)
	if abi3.handled&unix.LANDLOCK_ACCESS_FS_TRUNCATE == 0 {
		t.Error("ABI 3 must handle TRUNCATE")
	}
	if abi3.fileMeta&unix.LANDLOCK_ACCESS_FS_TRUNCATE == 0 {
		t.Error("ABI 3 file rules must grant TRUNCATE with write access")
	}
	// A directory rule also governs the files beneath it, so without TRUNCATE
	// there a plain overwrite in a writable directory fails on Linux 6.2+.
	if abi3.dirMeta&unix.LANDLOCK_ACCESS_FS_TRUNCATE == 0 {
		t.Error("ABI 3 directory rules must grant TRUNCATE with write access")
	}
	for _, r := range []struct {
		name string
		r    rights
	}{{"ABI 1", abi1}, {"ABI 2", abi2}} {
		if r.r.fileMeta&unix.LANDLOCK_ACCESS_FS_TRUNCATE != 0 {
			t.Errorf("%s file rules must not use TRUNCATE", r.name)
		}
		if r.r.dirMeta&unix.LANDLOCK_ACCESS_FS_TRUNCATE != 0 {
			t.Errorf("%s directory rules must not use TRUNCATE", r.name)
		}
	}
}

func TestRuleRights(t *testing.T) {
	abi3 := rightsFor(3)

	dir := ruleRights(Read|Write|Execute, true, false, abi3)
	for _, want := range []uint64{
		unix.LANDLOCK_ACCESS_FS_READ_FILE,
		unix.LANDLOCK_ACCESS_FS_READ_DIR,
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE,
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR,
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE,
		unix.LANDLOCK_ACCESS_FS_MAKE_REG,
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR,
		unix.LANDLOCK_ACCESS_FS_REFER,
		unix.LANDLOCK_ACCESS_FS_TRUNCATE,
		unix.LANDLOCK_ACCESS_FS_EXECUTE,
	} {
		if dir&want == 0 {
			t.Errorf("directory rule is missing %#x", want)
		}
	}

	regular := ruleRights(Read|Write|Execute, false, true, abi3)
	if regular&unix.LANDLOCK_ACCESS_FS_READ_DIR != 0 {
		t.Error("a file rule must not grant READ_DIR")
	}
	if regular&unix.LANDLOCK_ACCESS_FS_MAKE_REG != 0 {
		t.Error("a file rule must not grant MAKE_REG")
	}
	if regular&unix.LANDLOCK_ACCESS_FS_TRUNCATE == 0 {
		t.Error("a regular file rule with write access must grant TRUNCATE on ABI 3")
	}

	device := ruleRights(Write, false, false, abi3)
	if device&unix.LANDLOCK_ACCESS_FS_TRUNCATE != 0 {
		t.Error("a device rule must not grant TRUNCATE")
	}
	if device&unix.LANDLOCK_ACCESS_FS_WRITE_FILE == 0 {
		t.Error("a device rule with write access must grant WRITE_FILE")
	}

	if got := ruleRights(0, true, false, abi3); got != 0 {
		t.Errorf("a rule without access granted %#x", got)
	}
}
