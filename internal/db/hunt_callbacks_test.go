package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// Everything a callback address stores is written by strangers, so every part of
// it has a limit, on both databases.
func TestHuntCallbackLimits(t *testing.T) {
	huntEngineTestDBs(t, func(t *testing.T) {
		c, err := huntCallbackDB()
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{`DELETE FROM hunt_callbacks`, `DELETE FROM hunt_callback_hits`} {
			if err := c.exec(q); err != nil {
				t.Fatal(err)
			}
		}
		now := time.Unix(1_800_000_000, 0)
		create := func(owner string, at time.Time) HuntCallback {
			t.Helper()
			cb, err := CreateHuntCallback(owner, "note", []string{"198.51.100.1"}, at)
			if err != nil {
				t.Fatal(err)
			}
			cb, ok, err := GetHuntCallback(cb.ID)
			if err != nil || !ok {
				t.Fatalf("get: %v %v", ok, err)
			}
			return cb
		}
		hit := func(cb HuntCallback, kind, source string) {
			t.Helper()
			if err := AddHuntCallbackHit(cb, HuntCallbackHit{At: now.Unix(), Kind: kind, Source: source}); err != nil {
				t.Fatal(err)
			}
		}
		read := func(id, owner string) HuntCallback {
			t.Helper()
			cb, ok, err := ReadHuntCallback(id, owner)
			if err != nil || !ok {
				t.Fatalf("read: %v %v", ok, err)
			}
			return cb
		}

		a := create("task:1@5", now)
		if len(a.ID) != HuntCallbackIDLen || a.ExpiresAt-a.CreatedAt != 90*24*3600 {
			t.Fatalf("created %+v", a)
		}
		for range 200 {
			hit(a, HuntHitRequest, "203.0.113.9")
		}
		hit(a, HuntHitPage, "203.0.113.9")
		for range 30 {
			hit(a, HuntHitRequest, "198.51.100.1") // the engine's own address
		}
		if got := read(a.ID, "task:1@5"); len(got.Hits) != 2*huntHitsPerSource+1 || !got.More {
			t.Fatalf("one source: %d hits kept, more=%v", len(got.Hits), got.More)
		}
		for i := range 200 {
			hit(a, HuntHitRequest, fmt.Sprintf("203.0.113.%d", i))
		}
		got, outside := read(a.ID, "task:1@5"), 0
		for _, h := range got.Hits {
			if !h.Own {
				outside++
			} else if h.Source != "198.51.100.1" {
				t.Fatalf("marked as the hunt's own: %+v", h)
			}
		}
		if outside != huntHitsPerCallback+1 { // and the page the script ran on
			t.Fatalf("many sources: %d hits kept", outside)
		}

		// Another hunt, and a hunt that got the same number in a new database.
		for _, owner := range []string{"task:2@5", "task:1@6", "chat:conv-1@5", ""} {
			if _, ok, err := ReadHuntCallback(a.ID, owner); ok || err != nil {
				t.Errorf("%q read the address of another hunt (%v)", owner, err)
			}
		}

		for range huntCallbacksPerOwner {
			create("task:3@5", now)
		}
		if _, err := CreateHuntCallback("task:3@5", "", nil, now); !errors.Is(err, ErrHuntCallbacksFull) {
			t.Fatalf("one hunt took more than its share: %v", err)
		}

		// Hits stay readable after the address has closed, then all of it goes.
		create("task:4@5", now.Add(HuntCallbackLife+time.Hour))
		read(a.ID, "task:1@5")
		create("task:4@5", now.Add(HuntCallbackLife+huntCallbackKeep+time.Hour))
		if _, ok, _ := GetHuntCallback(a.ID); ok {
			t.Fatal("an old address is kept for ever")
		}
		left := 0
		if err := c.query(`SELECT COUNT(*) FROM hunt_callback_hits`, func(r rowScanner) error { return r.Scan(&left) }); err != nil || left != 0 {
			t.Fatalf("%d hits of deleted addresses are left (%v)", left, err)
		}
	})
}
