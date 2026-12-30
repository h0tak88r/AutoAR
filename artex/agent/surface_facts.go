package agent

import (
	"log/slog"

	"github.com/Autumn-27/artex/db"
)

// olderSurfaceFactsRead is more than the exports of one task that say something new.
const olderSurfaceFactsRead = 50

// olderSurfaceFacts returns the summaries of directory, cloud and cluster exports behind a
// newest-first window of facts. Their leads come from the newest summary, and the oldest one
// that has a way says what was known when an intent closed it.
func (t *ToolSet) olderSurfaceFacts(window []*db.Node) []*db.Node {
	if len(window) == 0 {
		return nil
	}
	older, err := t.ts.FactsBySummaryBefore("^(ad|cloud) surface ingested:", window[len(window)-1].ID, olderSurfaceFactsRead)
	if err != nil {
		slog.Warn("[overview] older summaries of exports not read", "err", err)
	}
	return older
}
