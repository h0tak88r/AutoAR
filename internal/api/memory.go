package api

import (
	"log"
	"math"
	"net/http"
	"os"
	"runtime/debug"
	"runtime/pprof"

	"github.com/gin-gonic/gin"
	"github.com/shirou/gopsutil/v3/mem"
)

// softMemoryLimit is half of the smallest known total: the machine's memory or
// the container's cap. The rest is for the database, the hunt container and the
// tools that scans start. 0 = nothing known, set no limit.
func softMemoryLimit(totals ...int64) int64 {
	smallest := int64(0)
	for _, t := range totals {
		// cgroup v1 spells "no cap" as a number near 2^63.
		if t > 0 && t < 1<<62 && (smallest == 0 || t < smallest) {
			smallest = t
		}
	}
	return smallest / 2
}

// LimitMemory gives this process a soft memory limit. Without one Go lets the
// heap grow to about twice what is in use before it cleans up, so 6 GB in use
// can take 12 GB of a 16 GB server. The limit makes Go clean up earlier. It
// never fails an allocation, and cannot help when the memory really is in use.
// GOMEMLIMIT, when set, wins.
func LimitMemory() {
	if limit := memoryLimit(1); limit > 0 {
		debug.SetMemoryLimit(limit)
		log.Printf("[INFO] Memory: soft limit %.1f GB (set GOMEMLIMIT to change it)", float64(limit)/(1<<30))
	}
}

// memoryLimit is the soft limit of one of so many processes of this size. 0 = set none.
func memoryLimit(processes int) int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	var machine int64
	if v, err := mem.VirtualMemory(); err == nil && v.Total < math.MaxInt64 {
		machine = int64(v.Total)
	}
	v2, _ := readInt64FromFile("/sys/fs/cgroup/memory.max")
	v1, _ := readInt64FromFile("/sys/fs/cgroup/memory/memory.limit_in_bytes")
	half := softMemoryLimit(machine, v2, v1)
	if processes > 1 { // on a scan node nothing else needs much
		return half * 8 / 5 / int64(processes)
	}
	return half
}

// GET /api/system/heap — what this process's memory is held by, as a pprof heap
// profile. It has code locations and sizes, never contents. Read it with:
//
//	go tool pprof -sample_index=inuse_space -top heap.pb.gz
func apiHeapProfile(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Type", "application/octet-stream")
	c.Header("Content-Disposition", `attachment; filename="heap.pb.gz"`)
	c.Status(http.StatusOK)
	if err := pprof.Lookup("heap").WriteTo(c.Writer, 0); err != nil {
		log.Printf("[WARN] heap profile: %v", err)
	}
}
