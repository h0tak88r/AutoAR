package api

import (
	"math"
	"runtime/debug"
	"testing"

	"github.com/shirou/gopsutil/v3/mem"
)

func TestSoftMemoryLimit(t *testing.T) {
	const gb = int64(1) << 30
	for _, tc := range []struct {
		name                string
		machine, cgv2, cgv1 int64
		want                int64
	}{
		{"machine only, no cgroup files", 16 * gb, 0, 0, 8 * gb},
		{"cgroup v2 without a cap", 16 * gb, math.MaxInt64, 0, 8 * gb},
		{"cgroup v1 without a cap", 16 * gb, 0, math.MaxInt64 &^ 4095, 8 * gb},
		{"container cap below the machine", 16 * gb, 6 * gb, 0, 3 * gb},
		{"container cap above the machine", 16 * gb, 64 * gb, 0, 8 * gb},
		{"machine unknown", 0, 6 * gb, 0, 3 * gb},
		{"nothing known", 0, math.MaxInt64, 0, 0},
	} {
		if got := softMemoryLimit(tc.machine, tc.cgv2, tc.cgv1); got != tc.want {
			t.Errorf("%s: limit = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestLimitMemory(t *testing.T) {
	before := debug.SetMemoryLimit(math.MaxInt64)
	t.Cleanup(func() { debug.SetMemoryLimit(before) })

	t.Setenv("GOMEMLIMIT", "off")
	LimitMemory()
	if got := debug.SetMemoryLimit(-1); got != math.MaxInt64 {
		t.Fatalf("limit = %d with GOMEMLIMIT=off, want none: the operator's setting wins", got)
	}

	v, err := mem.VirtualMemory()
	if err != nil {
		t.Skip("this machine's memory is unknown")
	}
	t.Setenv("GOMEMLIMIT", "")
	if one, four := memoryLimit(0), memoryLimit(4); four <= 0 || 4*four <= one || 4*four > 2*one {
		t.Errorf("one scan may use %d, each of four %d: together more than one, and less than there is", one, four)
	}
	LimitMemory()
	if got := debug.SetMemoryLimit(-1); got <= 0 || uint64(got) > v.Total/2 {
		t.Fatalf("limit = %d, want at most half of the machine's %d bytes", got, v.Total)
	}
}
