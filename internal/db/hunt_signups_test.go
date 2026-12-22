package db

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// Five addresses for one hunt, however many workers ask at once, and each hunt sees only
// its own, on both databases.
func TestHuntSignups(t *testing.T) {
	huntEngineTestDBs(t, func(t *testing.T) {
		now := time.Unix(1_800_000_000, 0)
		allow := func() string {
			t.Helper()
			id, err := AllowHuntSignups("h1", "acme", "ann")
			if err != nil || len(id) < 20 {
				t.Fatalf("allow: %q %v", id, err)
			}
			return id
		}
		a, b := allow(), allow()
		if a == b {
			t.Fatal("two hunts share a permission")
		}
		address := func(id string, i int) string { return fmt.Sprintf("tester+%s%d@example.com", id[:8], i) }

		var wg sync.WaitGroup
		var mu sync.Mutex
		left := map[int]int{}
		refused := 0
		for i := range 20 {
			wg.Go(func() {
				n, err := AddHuntSignup(a, address(a, i), "app.example.com", now)
				mu.Lock()
				defer mu.Unlock()
				if errors.Is(err, ErrHuntSignupsUsed) {
					refused++
				} else if err != nil {
					t.Error(err)
				} else {
					left[n]++
				}
			})
		}
		wg.Wait()
		if refused != 15 || len(left) != HuntSignupsMax || left[0] != 1 || left[4] != 1 {
			t.Fatalf("%d refused, left %v", refused, left)
		}
		c, err := huntSignupDB()
		if err != nil {
			t.Fatal(err)
		}
		// The database holds the limit too, for a second AutoAR on it.
		if err := c.exec(`INSERT INTO hunt_signup_addresses (signups, slot, address, host, created_at) VALUES (?,6,'x','x',0)`, a); err == nil {
			t.Error("a sixth address was stored")
		}

		if n, err := AddHuntSignup(b, address(b, 0), "app.example.com", now); err != nil || n != 4 {
			t.Fatalf("another hunt: %d left, %v", n, err)
		}
		if s, ok, err := GetHuntSignup(b, address(b, 0)); err != nil || !ok || s.Address != address(b, 0) || s.Host != "app.example.com" || !s.At.Equal(now) {
			t.Errorf("read: %+v %v %v", s, ok, err)
		}
		for _, id := range []string{a, "", "nobody"} {
			if _, ok, err := GetHuntSignup(id, address(b, 0)); ok || err != nil {
				t.Errorf("%q reads the address of another hunt (%v)", id, err)
			}
		}

		// It is the permission of one hunt, whoever else shows it. A hunt can ask before
		// its number is noted.
		d := allow()
		for _, id := range []string{a, d} {
			if id == a {
				if err := SetHuntSignupsTask(a, 12); err != nil {
					t.Fatal(err)
				}
			}
			if s, ok, err := GetHuntSignups(id, 12); err != nil || !ok || s != (HuntSignups{ID: id, Platform: "h1", Handle: "acme", TaskID: 12}) {
				t.Errorf("permission: %+v %v %v", s, ok, err)
			}
			for _, task := range []int64{13, 0, -1} {
				if s, ok, err := GetHuntSignups(id, task); ok || err != nil {
					t.Errorf("hunt %d has the permission of another: %+v %v", task, s, err)
				}
			}
		}
		// Only a hunt that was never created loses it.
		for _, id := range []string{a, b} {
			if err := DropHuntSignups(id); err != nil {
				t.Fatal(err)
			}
		}
		if s, ok, _ := GetHuntSignups(a, 12); !ok || s.TaskID != 12 {
			t.Errorf("the permission of hunt 12: %+v %v", s, ok)
		}
		if _, ok, _ := GetHuntSignups(b, 12); ok {
			t.Error("the permission of a hunt that was not created is still there")
		}
		if _, ok, err := GetHuntSignups("", 12); ok || err != nil {
			t.Errorf("no permission at all: %v %v", ok, err)
		}
	})
}
