package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
)

// taskArchiveAggregate is the compact, non-sensitive statistics section of a
// cold archive manifest. Fields are additive so older archive formats remain
// readable when new dashboard dimensions are introduced.
type taskArchiveAggregate struct {
	TokenProfiles     []profileUsageBucket `json:"token_profiles"`
	TokenDaily        []ProfileDayUsage    `json:"token_daily"`
	JudgeDaily        []archiveJudgeDay    `json:"judge_daily"`
	Skills            map[string]int       `json:"skills"`
	SkillStats        []SkillStat          `json:"skill_stats"`
	MissingSkillStats []SkillStat          `json:"missing_skill_stats"`
	Tools             map[string]int       `json:"tools"`
	Findings          map[string]int       `json:"findings"`
	FindingStats      FindingStats         `json:"finding_stats"`
}

// archiveJudgeDay retains the per-day judge rollup and the cache counts needed
// for lifetime totals. Summaries written before this field existed still load.
type archiveJudgeDay struct {
	JudgeDayUsage
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

// readArchiveDashboard gives all parts of an aggregate one MVCC snapshot.
// Archive and restore move records between live tables and summaries in one
// commit, so neither query should see a newer database state than the other.
func readArchiveDashboard[T any](d *DB, read func(*sql.Tx) (T, error)) (T, error) {
	var zero T
	tx, err := d.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	result, err := read(tx)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	return result, nil
}

func archivedTaskAggregates(tx *sql.Tx) ([]taskArchiveAggregate, error) {
	rawItems, err := archivedAggregateStats(tx)
	if err != nil {
		return nil, err
	}
	out := make([]taskArchiveAggregate, 0, len(rawItems))
	for _, raw := range rawItems {
		var item taskArchiveAggregate
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, err
		}
		normalizeArchivedFindingStats(&item)
		out = append(out, item)
	}
	return out, nil
}

// normalizeArchivedFindingStats handles severity aliases in aggregates written
// by older ARTEX versions. The severity map carries the full per-bucket counts,
// so an archived "moderate" bucket can restore the missing Medium dashboard
// count without changing the finding total.
func normalizeArchivedFindingStats(item *taskArchiveAggregate) {
	if item == nil {
		return
	}
	for severity, count := range item.Findings {
		canonical := NormalizeSeverity(severity)
		if canonical == severity || count <= 0 {
			continue
		}
		switch canonical {
		case SeverityCritical:
			item.FindingStats.Critical += count
		case SeverityHigh:
			item.FindingStats.High += count
		case SeverityMedium:
			item.FindingStats.Medium += count
		case SeverityLow:
			item.FindingStats.Low += count
		}
	}
}

func mergeAgentKeys(current, incoming []string) []string {
	seen := make(map[string]bool, len(current)+len(incoming))
	out := make([]string, 0, len(current)+len(incoming))
	for _, group := range [][]string{current, incoming} {
		for _, key := range group {
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func mergeArchivedSkillStats(live []SkillStat, archived []taskArchiveAggregate, missing bool) []SkillStat {
	byName := make(map[string]SkillStat, len(live))
	for _, current := range live {
		byName[current.Skill] = current
	}
	for _, aggregate := range archived {
		coldStats := aggregate.SkillStats
		if missing {
			coldStats = aggregate.MissingSkillStats
		} else if len(coldStats) == 0 {
			// Format v1 initially retained only the call-count map. Preserve those
			// summaries even though agent and timestamp dimensions are unavailable.
			for skill, calls := range aggregate.Skills {
				coldStats = append(coldStats, SkillStat{Skill: skill, Calls: calls, Tasks: 1})
			}
		}
		for _, cold := range coldStats {
			current := byName[cold.Skill]
			current.Skill = cold.Skill
			current.Calls += cold.Calls
			current.Tasks += cold.Tasks
			current.Agents = mergeAgentKeys(current.Agents, cold.Agents)
			if cold.LastUsed != nil && (current.LastUsed == nil || cold.LastUsed.After(*current.LastUsed)) {
				current.LastUsed = cold.LastUsed
			}
			byName[cold.Skill] = current
		}
	}
	out := make([]SkillStat, 0, len(byName))
	for _, current := range byName {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Calls != out[j].Calls {
			return out[i].Calls > out[j].Calls
		}
		return out[i].Skill < out[j].Skill
	})
	return out
}
