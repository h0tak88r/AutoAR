package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// A destination that accepts the connection and never answers must delay only its
// own channel, and must not get a second round while the first one is running.
func TestNotifyStuckChannelDoesNotDelayOthers(t *testing.T) {
	f := newNotifyFixture(t)
	ctx, cancel := context.WithCancel(t.Context())

	var stuckHits atomic.Int32
	release := make(chan struct{})
	stuck := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		stuckHits.Add(1)
		<-release
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() {
		unblock()
		cancel()
		f.n.rounds.Wait()
		stuck.Close()
	})
	healthy := newFakeWebhook(t)

	stuckID := f.createChannel(t, map[string]any{
		"name": "stuck", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": stuck.URL},
	})
	healthyID := f.createChannel(t, map[string]any{
		"name": "healthy", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": healthy.URL},
	})

	// Only the two channels of this test: a global step could send to real ones,
	// see notify_api_test.go.
	step := func() {
		t.Helper()
		if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
			t.Fatal(err)
		}
		channels := []*db.NotificationChannel{f.channel(t, stuckID), f.channel(t, healthyID)}
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.n.startChannels(ctx, channels, "")
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the round waits for the stuck channel")
		}
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	idle := func(id int64) func() bool {
		return func() bool {
			f.n.mu.Lock()
			defer f.n.mu.Unlock()
			return !f.n.running[id]
		}
	}
	states := func(id int64) map[string]int {
		t.Helper()
		rows, err := f.pg.Query(`SELECT state, attempts FROM notification_deliveries WHERE channel_id=$1`, id)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]int{}
		for rows.Next() {
			var state string
			var attempts int
			if err := rows.Scan(&state, &attempts); err != nil {
				t.Fatal(err)
			}
			if attempts > 1 {
				t.Errorf("channel %d: a delivery used %d attempts, want at most 1", id, attempts)
			}
			out[state]++
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}

	f.record(t, "first", "high")
	step()
	waitFor("the stuck channel to be called", func() bool { return stuckHits.Load() == 1 })
	waitFor("the healthy channel", func() bool { return healthy.count() == 1 && idle(healthyID)() })

	// The next round delivers to the healthy channel and leaves the stuck one alone.
	f.record(t, "second", "high")
	step()
	waitFor("the healthy channel again", func() bool { return healthy.count() == 2 && idle(healthyID)() })
	if got := states(healthyID); got[db.NotifyStateSent] != 2 {
		t.Errorf("healthy channel: %v, want 2 sent", got)
	}
	if got := states(stuckID); got[db.NotifyStateSending] != 1 || got[db.NotifyStatePending] != 1 {
		t.Errorf("stuck channel: %v, want 1 sending and 1 pending", got)
	}

	// Once the destination answers, the waiting message goes out as usual.
	unblock()
	waitFor("the first round of the stuck channel", idle(stuckID))
	step()
	waitFor("the second message on the stuck channel", func() bool { return stuckHits.Load() == 2 && idle(stuckID)() })
	if got := states(stuckID); got[db.NotifyStateSent] != 2 {
		t.Errorf("stuck channel after it answered: %v, want 2 sent", got)
	}
}

// Run returns only after the rounds it started, so nothing sends or writes to the
// database after it.
func TestNotifyRunWaitsForRunningRounds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := &Notifier{pg: &db.DB{}, running: map[int64]bool{}}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		release := make(chan struct{})
		n.rounds.Go(func() { <-release })
		returned := false
		go func() {
			n.Run(ctx)
			returned = true
		}()
		synctest.Wait()
		if returned {
			t.Error("Run returned while a round was running")
		}
		close(release)
		synctest.Wait()
		if !returned {
			t.Error("Run did not return after the round finished")
		}
	})
}

// With notifications off a step does nothing at all: the event stays pending. It
// returns before it lists the channels, so this global step sends nothing.
func TestNotifyStepRespectsMasterSwitch(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	id := f.createChannel(t, map[string]any{
		"name": "off", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": hook.URL},
	})
	f.record(t, "while off", "high")
	if err := f.pg.SetBool(settingNotifyEnabled, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.SetBool(settingNotifyEnabled, true) })

	f.n.step(t.Context())
	f.n.rounds.Wait()

	var pending, deliveries int
	if err := f.pg.QueryRow(`SELECT count(*) FROM notification_events WHERE id > $1 AND NOT fanned_out`, f.cleanupMark).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.QueryRow(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1`, id).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if pending != 1 || deliveries != 0 || hook.count() != 0 {
		t.Errorf("pending events=%d deliveries=%d messages=%d, want 1, 0, 0", pending, deliveries, hook.count())
	}
}
