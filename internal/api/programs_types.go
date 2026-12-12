package api

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// storeProgramPolicies keeps the policy text a listing returned (H1 ships it
// on every page) so the detail drawer and the policy filter read it locally.
func storeProgramPolicies(platform string, programs []ProgramSummary) {
	list := make([]db.ProgramPolicy, 0, len(programs))
	for _, p := range programs {
		if strings.TrimSpace(p.Policy) != "" {
			list = append(list, db.ProgramPolicy{Platform: platform, Handle: p.Handle, Policy: p.Policy})
		}
	}
	if len(list) == 0 {
		return
	}
	if _, err := db.SaveProgramPolicies(list); err != nil {
		utils.GetLogger().Infof("[WARN] storing %s program policies: %v", platform, err)
	}
}

// programTypeIndex maps a program to its inventory type counts. The inventory
// is refreshed by the catalog sync, so a one-minute cache is plenty.
type programTypeIndex struct {
	byHandle map[string]map[string]int // "platform|handle"
	byName   map[string]map[string]int // "platform|program name"
}

var (
	typeIndexMu   sync.Mutex
	typeIndex     *programTypeIndex
	typeIndexAt   time.Time
	typeIndexLoad = db.ListProgramTypeCounts
)

const typeIndexTTL = time.Minute

func loadProgramTypeIndex() *programTypeIndex {
	typeIndexMu.Lock()
	defer typeIndexMu.Unlock()
	if typeIndex != nil && time.Since(typeIndexAt) < typeIndexTTL {
		return typeIndex
	}
	rows, err := typeIndexLoad()
	if err != nil {
		utils.GetLogger().Infof("[WARN] program asset type counts: %v", err)
		if typeIndex != nil {
			return typeIndex
		}
		return &programTypeIndex{byHandle: map[string]map[string]int{}, byName: map[string]map[string]int{}}
	}
	idx := &programTypeIndex{byHandle: map[string]map[string]int{}, byName: map[string]map[string]int{}}
	for _, r := range rows {
		platform := strings.ToLower(r.Platform)
		idx.byHandle[platform+"|"+strings.ToLower(r.Handle)] = r.Counts
		if name := strings.ToLower(strings.TrimSpace(r.ProgramName)); name != "" {
			idx.byName[platform+"|"+name] = r.Counts
		}
	}
	typeIndex, typeIndexAt = idx, time.Now()
	return idx
}

// inventoryPlatform maps a programs-list row to the platform name the
// inventory uses. HackAdvisor rows for BI.ZONE programs are stored under
// "bizone" with a slug handle, so those match by program name instead.
func inventoryPlatform(p ProgramSummary) (platform string, byName bool) {
	if p.Platform == "ha" && strings.EqualFold(strings.ReplaceAll(p.ExternalPlatform, ".", ""), "bizone") {
		return "bizone", true
	}
	return strings.ToLower(p.Platform), false
}

func attachProgramTypeCounts(programs []ProgramSummary) {
	if len(programs) == 0 {
		return
	}
	idx := loadProgramTypeIndex()
	for i := range programs {
		platform, byName := inventoryPlatform(programs[i])
		var counts map[string]int
		if !byName {
			counts = idx.byHandle[platform+"|"+strings.ToLower(programs[i].Handle)]
		}
		if counts == nil {
			counts = idx.byName[platform+"|"+strings.ToLower(strings.TrimSpace(programs[i].Name))]
		}
		if len(counts) > 0 {
			programs[i].TypeCounts = counts
		}
	}
}

// GET /api/scope/program-policy-search?q=
// Returns the "platform|handle" keys whose stored policy mentions every term.
func apiProgramPolicySearch(c *gin.Context) {
	q := strings.TrimSpace(c.Query("q"))
	if len([]rune(q)) < 2 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "q must be at least 2 characters"})
		return
	}
	if len(q) > 200 {
		q = q[:200]
	}
	keys, err := db.SearchProgramPolicies(q)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "policy search failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"q": q, "keys": keys, "count": len(keys)})
}
