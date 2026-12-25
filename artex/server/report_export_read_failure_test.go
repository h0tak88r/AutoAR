package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

var errReportReadUnavailable = errors.New("report read unavailable")

// reportStatsFailure fails one of the report's non-graph reads and forwards
// the other to the real asset store.
type reportStatsFailure struct {
	*pgdb.AssetStore
	counts, coverage, residual bool
}

func (f reportStatsFailure) CountsByType() (map[string]int, error) {
	if f.counts {
		return nil, errReportReadUnavailable
	}
	return f.AssetStore.CountsByType()
}

func (f reportStatsFailure) CountsByTypeForTask(id int64) (map[string]int, error) {
	if f.counts {
		return nil, errReportReadUnavailable
	}
	return f.AssetStore.CountsByTypeForTask(id)
}

func (f reportStatsFailure) CoverageLedger(id int64) (*pgdb.CoverageLedger, error) {
	if f.coverage {
		return nil, errReportReadUnavailable
	}
	return f.AssetStore.CoverageLedger(id)
}

func (f reportStatsFailure) CoverageResidual(id int64) (*pgdb.CoverageResidual, error) {
	if f.residual {
		return nil, errReportReadUnavailable
	}
	return f.AssetStore.CoverageResidual(id)
}

// A failed read must not become a statement about the scan. The report is
// generated on demand and can be retried, so it fails loudly instead of
// rendering a deliverable that claims the task has no assets or no coverage.
func TestReportFailsLoudlyWhenAStatisticsReadFails(t *testing.T) {
	for _, read := range []string{"counts", "coverage", "residual", "chat"} {
		t.Run(read, func(t *testing.T) {
			m, err := NewManager(t.TempDir(), "")
			if err != nil {
				pgdb.SkipPGUnavailable(t, err)
			}
			defer m.Close()
			task, err := m.CreateTask("report reads", "goal", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				id, _ := strconv.ParseInt(task.ID, 10, 64)
				_ = m.pg.DeleteTask(id)
			}()
			ctx, cancel := context.WithCancel(context.Background())
			s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
			defer stopTestServer(t, s, cancel)
			s.reportStats = reportStatsFailure{
				AssetStore: m.Assets(),
				counts:     read == "counts" || read == "chat",
				coverage:   read == "coverage",
				residual:   read == "residual",
			}
			token, err := signJWT(s.jwtKey)
			if err != nil {
				t.Fatal(err)
			}
			if read == "chat" {
				// The rule-mode situation summary reads the same counts. A failed
				// read must not tell the operator the deployment has no assets.
				text := s.fallbackChat(task, "status")
				if strings.Contains(text, "assets 0") || !strings.Contains(text, "unavailable") {
					t.Fatalf("situation summary on a failed read: %q", text)
				}
				return
			}
			req := httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("report status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}
