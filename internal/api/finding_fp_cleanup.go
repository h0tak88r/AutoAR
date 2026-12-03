package api

import (
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Findings the operator explicitly marks a false positive are auto-removed once
// the mark is older than this many days. The window is a setting so it can be
// changed or disabled without a redeploy: fp_auto_remove_days = 0 turns it off.
const (
	fpCleanupSetting     = "fp_auto_remove_days"
	fpCleanupDefaultDays = 1
)

// StartFalsePositiveCleanup deletes stale operator-marked false positives,
// shortly after boot and then hourly. Only findings whose AI-verdict override is
// "false positive" and that have no filed report are removed; the verdict stays
// cached, so a re-scan re-labels (and re-cleans) rather than resurfacing them.
func StartFalsePositiveCleanup() {
	utils.SafeGo("findings:fp-cleanup", func() {
		time.Sleep(3 * time.Minute)
		for {
			runFalsePositiveCleanup()
			time.Sleep(time.Hour)
		}
	})
}

func runFalsePositiveCleanup() {
	days := db.GetSettingInt(fpCleanupSetting, fpCleanupDefaultDays)
	if days <= 0 {
		return // disabled
	}
	cutoff := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour).Unix()
	ids, err := db.DeleteStaleFalsePositives(cutoff)
	if err != nil {
		logger.GetLogger().Infof("[fp-cleanup] delete failed: %v", err)
		return
	}
	if len(ids) > 0 {
		logger.GetLogger().Infof("[fp-cleanup] removed %d finding(s) marked false positive >%dd ago: %v", len(ids), days, ids)
	}
}
