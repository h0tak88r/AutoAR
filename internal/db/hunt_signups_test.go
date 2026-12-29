package db

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Five addresses for one hunt, however many workers ask at once, and each hunt sees only
// its own.
func TestHuntSignups(t *testing.T) {
	testDB(t)
	now := time.Unix(1_800_000_000, 0)
	allow := func() string {
		t.Helper()
		id, err := AllowHuntSignups("h1", "acme", "", "ann")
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
				left[n.Left()]++
			}
		})
	}
	wg.Wait()
	if refused != 15 || len(left) != HuntSignupsFirst || left[0] != 1 || left[4] != 1 {
		t.Fatalf("%d refused, left %v", refused, left)
	}
	c, err := huntSignupDB()
	if err != nil {
		t.Fatal(err)
	}
	// The database holds the most that a hunt can get, for a second AutoAR on it.
	if err := c.exec(`INSERT INTO hunt_signup_addresses (signups, slot, address, host, created_at) VALUES (?,21,'x','x',0)`, a); err == nil {
		t.Error("an address over the most was stored")
	}

	if n, err := AddHuntSignup(b, address(b, 0), "app.example.com", now); err != nil || n != (HuntSignupCount{1, 5}) {
		t.Fatalf("another hunt: %+v, %v", n, err)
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
		if s, ok, err := GetHuntSignups(id, 12); err != nil || !ok || time.Since(s.At) > time.Minute || s != (HuntSignups{ID: id, Platform: "h1", Handle: "acme", TaskID: 12, At: s.At}) {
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
}

// The admin allows more for one hunt: 5 each time, 20 in all, and nothing for another hunt.
func TestMoreHuntSignups(t *testing.T) {
	testDB(t)
	now := time.Unix(1_800_000_000, 0)
	hunt := func(task int64) string {
		t.Helper()
		id, err := AllowHuntSignups("h1", "acme", "", "ann")
		if err == nil {
			err = SetHuntSignupsTask(id, task)
		}
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := hunt(12), hunt(13)
	given := 0
	give := func(want HuntSignupCount, wantErr error) {
		t.Helper()
		given++
		if n, err := AddHuntSignup(a, fmt.Sprintf("tester+%d@example.com", given), "app.example.com", now); n != want || !errors.Is(err, wantErr) {
			t.Fatalf("address %d: %+v %v, want %+v %v", given, n, err, want, wantErr)
		}
	}
	for i := range 5 {
		give(HuntSignupCount{i + 1, 5}, nil)
	}
	give(HuntSignupCount{5, 5}, ErrHuntSignupsUsed)

	// more asks as many times at once, and returns the new limits and how many were refused.
	more := func(times int) (limits map[int]int, refused int) {
		t.Helper()
		var wg sync.WaitGroup
		var mu sync.Mutex
		limits = map[int]int{}
		for range times {
			wg.Go(func() {
				n, err := AllowMoreHuntSignups(a)
				mu.Lock()
				defer mu.Unlock()
				if errors.Is(err, ErrHuntSignupsMax) {
					refused++
				} else if err != nil {
					t.Error(err)
				} else {
					limits[n.Limit]++
				}
			})
		}
		wg.Wait()
		return limits, refused
	}
	if got, refused := more(1); refused != 0 || !maps.Equal(got, map[int]int{10: 1}) {
		t.Fatalf("5 more: %v, %d refused", got, refused)
	}
	give(HuntSignupCount{6, 10}, nil) // the sixth
	if got, err := HuntSignupAddresses(a); err != nil || len(got) != 6 || got[5] != "tester+7@example.com" {
		t.Errorf("addresses: %v %v", got, err)
	}
	// Of two at once each counts, as long as there is room.
	if got, refused := more(2); refused != 0 || !maps.Equal(got, map[int]int{15: 1, 20: 1}) {
		t.Errorf("two at once: %v, %d refused", got, refused)
	}
	c, err := huntSignupDB()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.exec(`UPDATE hunt_signups SET max_addresses = 15 WHERE id = ?`, a); err != nil {
		t.Fatal(err)
	}
	if got, refused := more(4); refused != 3 || !maps.Equal(got, map[int]int{20: 1}) {
		t.Errorf("four at once for the last 5: %v, %d refused", got, refused)
	}
	if n, err := CountHuntSignups(a); err != nil || n != (HuntSignupCount{6, 20}) {
		t.Errorf("counted: %+v %v", n, err)
	}
	for i := range 14 {
		give(HuntSignupCount{7 + i, 20}, nil)
	}
	give(HuntSignupCount{20, 20}, ErrHuntSignupsUsed)
	if n, err := CountHuntSignups(b); err != nil || n != (HuntSignupCount{0, 5}) {
		t.Errorf("another hunt: %+v %v", n, err)
	}
	if _, err := AllowMoreHuntSignups("nobody"); !errors.Is(err, ErrHuntSignupsMax) {
		t.Errorf("more for nobody: %v", err)
	}

	// By the number of the hunt. A new database of the engine starts the numbers again.
	if s, ok, err := HuntSignupsOf(12); err != nil || !ok || s.ID != a || s.TaskID != 12 {
		t.Errorf("of hunt 12: %+v %v %v", s, ok, err)
	}
	if err := c.exec(`UPDATE hunt_signups SET created_at = created_at - 100`); err != nil {
		t.Fatal(err)
	}
	again := hunt(12)
	if s, ok, err := HuntSignupsOf(12); err != nil || !ok || s.ID != again {
		t.Errorf("of the new hunt 12: %+v %v %v", s, ok, err)
	}
	for _, task := range []int64{0, -1, 99} {
		if s, ok, err := HuntSignupsOf(task); ok || err != nil {
			t.Errorf("of hunt %d: %+v %v", task, s, err)
		}
	}
}

// The tables as v7.14 made them, and what it does with them.
const oldHuntSignups = `CREATE TABLE IF NOT EXISTS hunt_signups (
		id TEXT PRIMARY KEY,
		platform TEXT NOT NULL,
		handle TEXT NOT NULL,
		task_id BIGINT NOT NULL DEFAULT 0,
		allowed_by TEXT NOT NULL,
		created_at BIGINT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS hunt_signup_addresses (
		signups TEXT NOT NULL,
		slot INTEGER NOT NULL CHECK (slot BETWEEN 1 AND 5),
		address TEXT NOT NULL UNIQUE,
		host TEXT NOT NULL,
		created_at BIGINT NOT NULL,
		PRIMARY KEY (signups, slot)
	)`

// A database from before a hunt could get more keeps its addresses, is changed once, and the
// version before still works on it.
func TestHuntSignupsInAnOldDatabase(t *testing.T) {
	d := testDB(t)
	c := pgTriage{d}
	do := func(q string) {
		t.Helper()
		if _, err := d.pool.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	const oldHunt = `INSERT INTO hunt_signups (id, platform, handle, task_id, allowed_by, created_at) VALUES `
	const oldAddress = `INSERT INTO hunt_signup_addresses (signups, slot, address, host, created_at) VALUES `
	do(oldHuntSignups)
	do(oldHunt + `('grant-a', 'h1', 'acme', 12, 'ann', 100)`)
	want := []string{}
	for i := 1; i <= 5; i++ {
		do(oldAddress + fmt.Sprintf(`('grant-a', %d, 'tester+%d@example.com', 'app.example.com', 100)`, i, i))
		want = append(want, fmt.Sprintf("tester+%d@example.com", i))
	}
	if err := c.exec(oldAddress + `('grant-a', 6, 'x', 'x', 0)`); err == nil {
		t.Fatal("the old table takes a sixth address: this tests nothing")
	}
	rules := func() (out []string) {
		t.Helper()
		if err := c.query(`SELECT oid::text || ' ' || conname::text || ' ' || pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'hunt_signup_addresses'::regclass AND contype = 'c'`, func(r rowScanner) error {
			var s string
			err := r.Scan(&s)
			out = append(out, s)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Several processes start at once on the old database.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for _, q := range huntSignupSchema {
				if err := c.exec(q); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	first := rules()
	if len(first) != 1 || !strings.Contains(first[0], "slot <= 20") {
		t.Fatalf("the rule of the table: %v", first)
	}
	for range 2 { // and later alone, twice
		huntSignupReady.on = nil
		if got, err := HuntSignupAddresses("grant-a"); err != nil || !slices.Equal(got, want) {
			t.Fatalf("addresses: %v %v", got, err)
		}
		if n, err := CountHuntSignups("grant-a"); err != nil || n != (HuntSignupCount{5, 5}) {
			t.Fatalf("counted: %+v %v", n, err)
		}
		if got := rules(); !slices.Equal(got, first) {
			t.Errorf("the table was changed again: %v, before %v", got, first)
		}
	}
	if s, ok, err := HuntSignupsOf(12); err != nil || !ok || s.ID != "grant-a" || s.At.Unix() != 100 {
		t.Errorf("the permission: %+v %v %v", s, ok, err)
	}
	if _, err := AllowMoreHuntSignups("grant-a"); err != nil {
		t.Fatal(err)
	}
	if n, err := AddHuntSignup("grant-a", "tester+6@example.com", "app.example.com", time.Unix(200, 0)); err != nil || n != (HuntSignupCount{6, 10}) {
		t.Errorf("the sixth: %+v %v", n, err)
	}

	// Back to the version before: it starts, and gives a new hunt its addresses.
	do(oldHuntSignups)
	do(oldHunt + `('grant-b', 'h1', 'acme', 13, 'ann', 300)`)
	do(oldAddress + `('grant-b', 1, 'tester+b@example.com', 'app.example.com', 300)`)
	if n, err := CountHuntSignups("grant-b"); err != nil || n != (HuntSignupCount{1, 5}) {
		t.Errorf("a hunt of the version before: %+v %v", n, err)
	}
}
