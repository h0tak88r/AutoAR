package server

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
)

func TestStreamLogsCatchesUpAfterBurst(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		history   int
		burst     int
		followup  int
		revoke    bool
		emptyWake bool
		skipped   int
		want      int
	}{
		{name: "slow reader", burst: 300, want: 300},
		{name: "during capped replay", history: 1100, burst: 300, skipped: 100, want: 1300},
		{name: "during catch-up", burst: 300, followup: 400, want: 700},
		{name: "beyond initial replay limit", burst: 1200, want: 1200},
		{name: "ring wrapped", burst: 3100, skipped: 100, want: 3000},
		{name: "logout during catch-up", burst: 300, revoke: true, want: 1},
		{name: "logout on empty wake", history: 1, revoke: true, emptyWake: true, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				sink := &logSinkT{cap: 3000}
				add := func(n int) {
					for range n {
						sink.add(LogLine{Text: "entry"})
					}
				}
				add(tc.history)
				s := &Server{ctx: t.Context(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
				tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				flushes := 0
				w := &flushNotify{ResponseWriter: rec, notify: func() {
					flushes++
					switch flushes {
					case 1:
						// Hold the initial flush until the entire burst has arrived.
						add(tc.burst)
					case 2:
						add(tc.followup)
						if tc.revoke && logoutStatus(s, tok) != http.StatusNoContent {
							t.Error("logout failed")
						}
						if tc.emptyWake {
							// Simulate a notification already covered by the initial snapshot.
							for ch := range sink.subs {
								ch <- struct{}{}
							}
						}
					}
				}}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				req := requestWithToken("GET", "/api/logs/stream", tok).WithContext(ctx)
				h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					s.streamLogsFrom(w, r, sink)
				}))
				go h.ServeHTTP(w, req)
				synctest.Wait()
				if tc.revoke && len(sink.subs) != 0 {
					t.Error("stream still subscribed after logout")
				}
				cancel()
				synctest.Wait()

				first := int64(logRestoreLimit + tc.skipped + 1)
				frames := strings.Split(strings.TrimSpace(rec.Body.String()), "\n\n")
				if len(frames) != tc.want {
					t.Fatalf("got %d frames, want %d", len(frames), tc.want)
				}
				for i, frame := range frames {
					var line LogLine
					if err := json.Unmarshal([]byte(strings.TrimPrefix(frame, "data: ")), &line); err != nil {
						t.Fatal(err)
					}
					if line.Seq != first+int64(i) || line.Text != "entry" {
						t.Fatalf("frame %d = %+v, want sequence %d", i, line, first+int64(i))
					}
				}
			})
		})
	}
}

func TestLogSinkLiveBatchAfterWrap(t *testing.T) {
	t.Parallel()
	s := &logSinkT{cap: 5}
	for range 9 {
		s.add(LogLine{})
	}
	// The first batch straddles the end of the backing slice.
	lines, cursor := s.readWindow(0, 0, 2)
	if len(lines) != 2 || cap(lines) != 2 || lines[0].Seq != s.seq-4 || lines[1].Seq != s.seq-3 || cursor != s.seq {
		t.Fatalf("first batch = %+v, cap=%d, cursor=%d", lines, cap(lines), cursor)
	}
}

func TestLogSinkUnsubscribeDuringAddDoesNotPanic(t *testing.T) {
	t.Parallel()
	s := &logSinkT{cap: 8, out: io.Discard}
	var wg sync.WaitGroup
	for range 32 {
		_, unsub := s.subscribe()
		wg.Go(func() {
			unsub()
		})
		s.add(LogLine{Text: "line"})
	}
	wg.Wait()
	s.add(LogLine{Text: "after"})
}

func TestLogSinkRecentWindow(t *testing.T) {
	t.Parallel()
	s := &logSinkT{cap: 3}
	if lines, cursor := s.recent(0, 1); lines != nil || cursor != 0 {
		t.Fatalf("empty sink = (%v, %d)", lines, cursor)
	}
	for range 5 {
		s.add(LogLine{Text: "original"})
	}
	last := s.seq
	for _, tc := range []struct {
		since int64
		limit int
		want  int
	}{
		{math.MinInt64, 0, 3},
		{0, -1, 3},
		{0, 1, 1},
		{last - 3, 10, 3},
		{last - 2, 1, 1},
		{last - 2, 3, 2},
		{last, 3, 0},
		{math.MaxInt64, 3, 0},
	} {
		lines, cursor := s.recent(tc.since, tc.limit)
		if len(lines) != tc.want || cursor != last {
			t.Fatalf("recent(%d, %d) = (%v, %d), want %d lines and cursor %d", tc.since, tc.limit, lines, cursor, tc.want, last)
		}
		for i, line := range lines {
			if line.Seq != last-int64(tc.want-1-i) || line.Text != "original" {
				t.Fatalf("recent(%d, %d)[%d] = %+v", tc.since, tc.limit, i, line)
			}
			lines[i].Text = "caller mutation"
		}
	}
}

func TestLogSinkConcurrentDBQueueFollowsSequence(t *testing.T) {
	t.Parallel()
	const producers, entries = 16, 128
	s := &logSinkT{cap: 32, dbCh: make(chan LogLine, producers*entries)}
	var writers sync.WaitGroup
	for range producers {
		writers.Go(func() {
			for range entries {
				s.add(LogLine{})
			}
		})
	}
	writers.Wait()
	if len(s.dbCh) != producers*entries {
		t.Fatalf("unexpected queue size %d", len(s.dbCh))
	}
	for i := range producers * entries {
		line := <-s.dbCh
		if want := int64(logRestoreLimit + i + 1); line.Seq != want {
			t.Fatalf("queue entry %d has sequence %d, want %d", i, line.Seq, want)
		}
	}
}

func TestLogSinkStampDBIDAfterEviction(t *testing.T) {
	t.Parallel()
	s := &logSinkT{cap: 3, dbCh: make(chan LogLine, 1)}
	s.stampDBID(0, 5)
	for range 4 {
		s.add(LogLine{})
	}
	// A full DB queue does not stop the ring from advancing.
	evicted := <-s.dbCh
	s.stampDBID(evicted.Seq, 7)
	s.stampDBID(s.seq+1, 8)
	s.stampDBID(s.seq-1, 9)
	s.stampDBID(s.seq, 10)
	lines, _ := s.recent(0, 0)
	if len(lines) != 3 || lines[0].DBID != 0 || lines[1].DBID != 9 || lines[2].DBID != 10 {
		t.Fatalf("unexpected IDs after delayed writes: %+v", lines)
	}
}

func TestLogSinkWrappedWindows(t *testing.T) {
	t.Parallel()
	for _, capacity := range []int{0, 1, 7} {
		s := &logSinkT{cap: capacity}
		for i := 1; i <= 30; i++ {
			s.add(LogLine{})
			last := int64(logRestoreLimit + i)
			s.stampDBID(last, last+900)
			s.stampDBID(last-int64(capacity), -1) // retired slot, possibly reused
			for _, limit := range []int{0, 1, 3, 10} {
				for _, lag := range []int{0, 1, 4, 9} {
					lines, cursor := s.recent(last-int64(lag), limit)
					want := min(i, capacity, lag)
					if limit > 0 {
						want = min(want, limit)
					}
					if len(lines) != want || cursor != last {
						t.Fatalf("capacity=%d i=%d lag=%d limit=%d: got count=%d cursor=%d, want %d and %d", capacity, i, lag, limit, len(lines), cursor, want, last)
					}
					for j, line := range lines {
						seq := last - int64(want-1-j)
						if line.Seq != seq || line.DBID != seq+900 {
							t.Fatalf("capacity=%d i=%d lag=%d limit=%d: got %+v, want sequence %d with its own DBID", capacity, i, lag, limit, line, seq)
						}
					}
				}
			}
		}
	}
}

func TestLogSinkConcurrentSnapshots(t *testing.T) {
	t.Parallel()
	const n = 2048
	s := &logSinkT{cap: 17, dbCh: make(chan LogLine, n)}
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 1; i <= n; i++ {
			s.add(LogLine{Text: "original"})
		}
		close(s.dbCh)
	})
	wg.Go(func() {
		for l := range s.dbCh {
			s.stampDBID(l.Seq, l.Seq+1)
		}
	})
	for range 3 {
		wg.Go(func() {
			for range n {
				lines, cursor := s.recent(0, 0)
				for i, l := range lines {
					want := cursor - int64(len(lines)-1-i)
					if l.Seq != want || (l.DBID != 0 && l.DBID != want+1) || l.Text != "original" {
						t.Errorf("inconsistent snapshot at cursor %d: %+v", cursor, l)
						return
					}
					lines[i].Text = "reader copy"
				}
			}
		})
	}
	wg.Wait()
	lines, cursor := s.recent(0, 0)
	if len(lines) != s.cap || cursor != logRestoreLimit+n {
		t.Fatalf("final count=%d cursor=%d", len(lines), cursor)
	}
	for _, line := range lines {
		if line.DBID != line.Seq+1 || line.Text != "original" {
			t.Fatalf("inconsistent final line: %+v", line)
		}
	}
}

func BenchmarkLogSinkAddFull(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{Text: "log entry"})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.add(LogLine{Text: "log entry"})
	}
}

func BenchmarkLogSinkStampDBID(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.stampDBID(s.seq, 10)
	}
}

func BenchmarkLogSinkRecentOne(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{Text: "log entry"})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.recent(0, 1)
	}
}
