package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/db"
	_ "modernc.org/sqlite"
)

// The two log queries use portable SQL. Exercise the actual queries and HTTP
// encoding with a private in-memory store, including gaps in persisted IDs.
func logHistoryDB(t *testing.T) *db.DB {
	t.Helper()
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetMaxOpenConns(1)
	_, err = raw.Exec(`
CREATE TABLE server_logs (
    id INTEGER PRIMARY KEY, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    level TEXT, tag TEXT, text TEXT
);
WITH RECURSIVE ids(id) AS (
    SELECT 3 UNION ALL SELECT id + 2 FROM ids WHERE id < 1003
)
INSERT INTO server_logs(id, level, tag, text)
SELECT id, 'info', 'test', 'history' FROM ids;`)
	if err != nil {
		t.Fatal(err)
	}
	return &db.DB{DB: raw}
}

func TestLogsHistoryPaging(t *testing.T) {
	s := &Server{m: &Manager{pg: logHistoryDB(t)}}
	for _, tc := range []struct {
		query string
		count int
		first int64
		more  bool
	}{
		{"before=invalid&limit=2", 2, 1001, true},
		{"before=-1&limit=2", 2, 1001, true},
		{"limit=0", 200, 605, true},
		{"limit=-1", 200, 605, true},
		{"limit=501", 500, 5, true},
		{"limit=2&before=8", 2, 5, true},
		{"limit=2&before=7", 2, 3, false},
		{"limit=2&before=5", 1, 3, false},
		{"limit=2&before=3", 0, 0, false},
	} {
		t.Run(tc.query, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s.getLogsHistory(rec, httptest.NewRequest("GET", "/api/logs/history?"+tc.query, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			var page struct {
				Items   []LogLine `json:"items"`
				HasMore bool      `json:"has_more"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
			if page.Items == nil || len(page.Items) != tc.count || page.HasMore != tc.more {
				t.Fatalf("count=%d more=%t, want %d and %t", len(page.Items), page.HasMore, tc.count, tc.more)
			}
			for i, line := range page.Items {
				if want := tc.first + int64(2*i); line.DBID != want {
					t.Fatalf("item %d: db_id=%d, want %d", i, line.DBID, want)
				}
			}
		})
	}
}

func TestLogsHistoryBlockedQuery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pg := logHistoryDB(t)
		// Hold the only connection so each query waits in database/sql.
		conn, err := pg.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		s := &Server{m: &Manager{pg: pg}}
		read := func(ctx context.Context, query string, wait time.Duration) *httptest.ResponseRecorder {
			t.Helper()
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/logs/history"+query, nil)
			rec := httptest.NewRecorder()
			start := time.Now()
			waits := pg.Stats().WaitCount
			s.getLogsHistory(rec, req)
			if pg.Stats().WaitCount != waits+1 || time.Since(start) != wait {
				t.Fatalf("got %d waits in %v, want one wait for %v", pg.Stats().WaitCount-waits, time.Since(start), wait)
			}
			return rec
		}

		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		if rec := read(ctx, "?before=7", time.Second); rec.Body.Len() != 0 {
			t.Fatalf("wrote response after cancellation: %s", rec.Body.String())
		}

		short, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		checkLogHistoryError(t, read(short, "", time.Second), http.StatusGatewayTimeout, "log history query timed out")
		checkLogHistoryError(t, read(t.Context(), "?before=7", 5*time.Second), http.StatusGatewayTimeout, "log history query timed out")
	})
}

func TestLogsHistoryDatabaseError(t *testing.T) {
	pg := logHistoryDB(t)
	if err := pg.Close(); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}}
	rec := httptest.NewRecorder()
	s.getLogsHistory(rec, httptest.NewRequest(http.MethodGet, "/api/logs/history", nil))
	checkLogHistoryError(t, rec, http.StatusInternalServerError, "log history unavailable")
}

func checkLogHistoryError(t *testing.T, rec *httptest.ResponseRecorder, status int, message string) {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rec.Code != status || len(body) != 1 || body["error"] != message {
		t.Fatalf("got %d %v, want %d with error %q", rec.Code, body, status, message)
	}
}

func TestLogSinkRestoreShortHistory(t *testing.T) {
	pg := logHistoryDB(t)
	if _, err := pg.Exec(`DELETE FROM server_logs WHERE id > 5`); err != nil {
		t.Fatal(err)
	}
	s := &logSinkT{cap: 3, out: io.Discard}
	s.SetDB(t.Context(), pg)
	lines, cursor := s.recent(0, 0)
	if len(lines) != 2 || lines[0].DBID != 3 || lines[1].DBID != 5 || lines[0].Seq+1 != cursor || lines[1].Seq != cursor {
		t.Fatalf("unexpected restored history: cursor=%d lines=%+v", cursor, lines)
	}
}

func TestLogSinkRestorePreservesStartupCursor(t *testing.T) {
	pg := logHistoryDB(t)
	s := &logSinkT{cap: 3, out: io.Discard}
	s.add(LogLine{Text: "startup"})
	_, startupCursor := s.recent(0, 0)
	s.SetDB(t.Context(), pg)
	lines, cursor := s.recent(0, 0)
	if len(lines) != 3 || lines[0].DBID != 1001 || lines[1].DBID != 1003 || lines[2].Text != "startup" {
		t.Fatalf("unexpected restored history: %+v", lines)
	}
	if lines[0].Seq >= lines[1].Seq || lines[1].Seq >= lines[2].Seq || lines[2].Seq != cursor || cursor != startupCursor {
		t.Fatalf("non-monotonic history or unstable cursor: startup=%d cursor=%d lines=%+v", startupCursor, cursor, lines)
	}
	if replay, _ := s.recent(startupCursor, 0); len(replay) != 0 {
		t.Fatalf("older history replayed after startup: %+v", replay)
	}
}

func TestLogSinkRestoreAfterWrap(t *testing.T) {
	s := &logSinkT{cap: 3, out: io.Discard}
	for _, text := range []string{"evicted", "first", "second", "third"} {
		s.add(LogLine{Text: text})
	}
	_, startupCursor := s.recent(0, 0)
	s.SetDB(t.Context(), logHistoryDB(t))
	lines, cursor := s.recent(0, 0)
	if len(lines) != 3 || lines[0].Text != "first" || lines[1].Text != "second" || lines[2].Text != "third" || cursor != startupCursor {
		t.Fatalf("restore displaced newer startup logs: cursor=%d lines=%+v", cursor, lines)
	}
}
