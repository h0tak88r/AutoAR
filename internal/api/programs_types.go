package api

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/tidwall/gjson"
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

// programTypeIndex maps a program to its inventory type counts and bounty
// terms, plus the stored platform metrics. The inventory is refreshed by the
// catalog sync and metrics by the background collector, so a one-minute cache
// is plenty.
type programTypeIndex struct {
	byHandle map[string]*db.ProgramTypeCounts // "platform|handle"
	byName   map[string]*db.ProgramTypeCounts // "platform|program name"
	metrics  map[string]db.ProgramMetrics     // "platform|handle"
}

var (
	typeIndexMu      sync.Mutex
	typeIndex        *programTypeIndex
	typeIndexAt      time.Time
	typeIndexLoad    = db.ListProgramTypeCounts
	metricsIndexLoad = db.ListProgramMetrics
)

const typeIndexTTL = time.Minute

func emptyTypeIndex() *programTypeIndex {
	return &programTypeIndex{byHandle: map[string]*db.ProgramTypeCounts{}, byName: map[string]*db.ProgramTypeCounts{}, metrics: map[string]db.ProgramMetrics{}}
}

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
		return emptyTypeIndex()
	}
	idx := emptyTypeIndex()
	for i := range rows {
		r := &rows[i]
		platform := strings.ToLower(r.Platform)
		idx.byHandle[platform+"|"+strings.ToLower(r.Handle)] = r
		if name := strings.ToLower(strings.TrimSpace(r.ProgramName)); name != "" {
			idx.byName[platform+"|"+name] = r
		}
	}
	if m, err := metricsIndexLoad(); err == nil {
		idx.metrics = m
	} else {
		utils.GetLogger().Infof("[WARN] program metrics: %v", err)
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

// listMetrics is what the list payload carries; the long rule lists stay in
// the program-detail response.
func listMetrics(m db.ProgramMetrics) *db.ProgramMetrics {
	m.Qualifying, m.NonQualifying, m.AccountAccess = nil, nil, ""
	return &m
}

func attachProgramTypeCounts(programs []ProgramSummary) {
	if len(programs) == 0 {
		return
	}
	idx := loadProgramTypeIndex()
	for i := range programs {
		platform, byName := inventoryPlatform(programs[i])
		var row *db.ProgramTypeCounts
		if !byName {
			row = idx.byHandle[platform+"|"+strings.ToLower(programs[i].Handle)]
		}
		if row == nil {
			row = idx.byName[platform+"|"+strings.ToLower(strings.TrimSpace(programs[i].Name))]
		}
		if row != nil && len(row.Counts) > 0 {
			programs[i].TypeCounts = row.Counts
			if row.TermsKnown {
				programs[i].PaidCounts = row.Paid
				if len(row.MaxSeverity) > 0 {
					programs[i].TypeMaxSeverity = row.MaxSeverity
				}
				if len(row.MaxBounty) > 0 {
					programs[i].TypeMaxBounty = row.MaxBounty
				}
			}
		}
		if m, ok := idx.metrics[strings.ToLower(programs[i].Platform)+"|"+strings.ToLower(programs[i].Handle)]; ok {
			programs[i].Metrics = listMetrics(m)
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

func saveProgramAssetTerms(platform, handle string, terms []db.ProgramAssetTerm) {
	if len(terms) == 0 {
		return
	}
	if err := db.ReplaceProgramAssetTerms(platform, handle, terms); err != nil {
		utils.GetLogger().Infof("[WARN] storing %s asset terms for %s: %v", platform, handle, err)
	}
}

// parseMoney reads "$1,500", "€300", "$150 - $5,000" (first amount) as a number.
func parseMoney(s string) float64 {
	s = strings.TrimSpace(s)
	start := strings.IndexAny(s, "0123456789")
	if start < 0 {
		return 0
	}
	end := start
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || s[end] == ',' || s[end] == '.') {
		end++
	}
	v, err := strconv.ParseFloat(strings.ReplaceAll(s[start:end], ",", ""), 64)
	if err != nil {
		return 0
	}
	return v
}

// saveBCRewardSummary stores the payout range Bugcrowd's engagement listing
// shows ("$150 - $5,000"); nothing else per program comes from the listing.
func saveBCRewardSummary(handle string, rs gjson.Result) {
	if !rs.Exists() || handle == "" {
		return
	}
	min, max := parseMoney(rs.Get("minReward").Str), parseMoney(rs.Get("maxReward").Str)
	if min == 0 && max == 0 {
		return
	}
	cur := "USD"
	if strings.Contains(rs.Get("maxReward").Str+rs.Get("minReward").Str, "€") {
		cur = "EUR"
	}
	if err := db.SaveProgramMetrics(db.ProgramMetrics{Platform: "bc", Handle: handle, Source: "bc-listing",
		Currency: cur, BountyMin: min, BountyMax: max}); err != nil {
		utils.GetLogger().Infof("[WARN] storing Bugcrowd reward range for %s: %v", handle, err)
	}
}
