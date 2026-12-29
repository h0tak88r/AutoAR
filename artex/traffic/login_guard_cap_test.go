package traffic

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// capGuard is a guard whose task 42 holds one predefined account, so every
// distinct site the tests log in to needs an entry of its own.
func capGuard() *loginGuard {
	base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	return &loginGuard{
		stored: func(int64) ([]TaskLogin, error) {
			return []TaskLogin{{Username: "ops", Password: "pw", Predefined: true}}, nil
		},
		now:   func() time.Time { return base },
		tasks: map[string]*loginTask{},
	}
}

func capAttempt(site string) *loginAttempt {
	return &loginAttempt{taskID: "42", name: "ops", site: site, host: site, secret: sha256.Sum256([]byte("guess"))}
}

func capSite(i int) string { return fmt.Sprintf("s%d.example", i) }

func capAccountCount(g *loginGuard) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if t := g.tasks["42"]; t != nil {
		return len(t.accounts)
	}
	return 0
}

// A task that fails a login on more sites than the guard tracks must not grow
// past loginMaxAccounts: the bound is what keeps the map bounded, and every
// entry it would take to make room carries a refusal the guard still acts on.
func TestLoginGuardAccountMapHoldsItsBound(t *testing.T) {
	g := capGuard()
	if g.task("42") == nil {
		t.Fatal("the task with a predefined account was not loaded")
	}
	for i := 0; i < loginMaxAccounts+44; i++ {
		g.observe(capAttempt(capSite(i)), http.StatusUnauthorized)
	}
	if got := capAccountCount(g); got > loginMaxAccounts {
		t.Fatalf("the guard tracks %d accounts, over its own bound of %d", got, loginMaxAccounts)
	}
}

// At the bound, with nothing reclaimable, a login for a new site is refused
// with a reason, the map stays at the bound and the refusals already recorded
// stay as they were.
func TestLoginGuardRefusesANewAccountAtTheCap(t *testing.T) {
	g := capGuard()
	if g.task("42") == nil {
		t.Fatal("the task with a predefined account was not loaded")
	}
	for i := 0; i < loginMaxAccounts; i++ {
		g.observe(capAttempt(capSite(i)), http.StatusUnauthorized)
	}
	before := map[string]int{}
	g.mu.Lock()
	for key, acc := range g.tasks["42"].accounts {
		before[key] = acc.failures
	}
	g.mu.Unlock()

	why := g.admit(context.Background(), capAttempt("new.example"))
	if why == "" {
		t.Fatal("the guard sent a login for an account it has no room to track")
	}
	if !strings.Contains(why, fmt.Sprintf("maximum of %d predefined accounts", loginMaxAccounts)) {
		t.Fatalf("refusal does not say the task is at its account bound: %q", why)
	}
	if !strings.Contains(why, "must not get locked") {
		t.Fatalf("refusal dropped the reason the guard exists: %q", why)
	}
	if got := capAccountCount(g); got != loginMaxAccounts {
		t.Fatalf("the map holds %d accounts after a refusal, want %d", got, loginMaxAccounts)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for key, want := range before {
		if got := g.tasks["42"].accounts[key].failures; got != want {
			t.Fatalf("refusing a new account changed the refusals of %q: %d, want %d", key, got, want)
		}
	}
}

// An account that accepted a password and has nothing outstanding remembers
// nothing the guard acts on, so it is still the entry a new site takes.
func TestLoginGuardReclaimsAnIdleAccountAtTheCap(t *testing.T) {
	g := capGuard()
	if g.task("42") == nil {
		t.Fatal("the task with a predefined account was not loaded")
	}
	for i := 0; i < loginMaxAccounts; i++ {
		g.observe(capAttempt(capSite(i)), http.StatusOK)
	}
	if why := g.admit(context.Background(), capAttempt("new.example")); why != "" {
		t.Fatalf("a clean account was not reclaimed for a new site: %q", why)
	}
	if got := capAccountCount(g); got > loginMaxAccounts {
		t.Fatalf("the map holds %d accounts after reclaiming, over its bound of %d", got, loginMaxAccounts)
	}
	g.mu.Lock()
	_, tracked := g.tasks["42"].accounts["new.example\x00ops"]
	g.mu.Unlock()
	if !tracked {
		t.Fatal("the new site's account was not created after a clean account was reclaimed")
	}
}

// A login nobody answered is under way only until loginPendingMax, the window
// judge() already gives it. A task pinned by an abandoned login would keep the
// guard from dropping it, and the task map would grow past loginMaxTasks.
func TestLoginGuardTaskMapHoldsItsBound(t *testing.T) {
	base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	var at time.Time
	g := &loginGuard{
		stored: func(int64) ([]TaskLogin, error) {
			return []TaskLogin{{Username: "ops", Password: "pw", Predefined: true}}, nil
		},
		now:   func() time.Time { return at },
		tasks: map[string]*loginTask{},
	}
	at = base
	for i := 1; i <= loginMaxTasks; i++ {
		task := strconv.Itoa(i)
		if g.task(task) == nil {
			t.Fatalf("task %s was not loaded", task)
		}
		// One login sent and never answered pins the task in hasPending.
		a := capAttempt("held.example")
		a.taskID = task
		if why := g.admit(context.Background(), a); why != "" {
			t.Fatalf("task %s: %q", task, why)
		}
	}
	// Well past loginPendingMax: nothing is under way any more.
	at = base.Add(2 * loginPendingMax)
	if g.task(strconv.Itoa(loginMaxTasks+1)) == nil {
		t.Fatal("the task past the bound was not loaded")
	}
	g.mu.Lock()
	n := len(g.tasks)
	g.mu.Unlock()
	if n > loginMaxTasks {
		t.Fatalf("the guard tracks %d tasks, over its own bound of %d", n, loginMaxTasks)
	}
}

// With every tracked task holding a login the guard cannot forget, a login for a
// new task is held rather than admitted unguarded, and the task map stays at its
// bound.
func TestLoginGuardHoldsALoginWhenNoTaskCanBeEvicted(t *testing.T) {
	base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	g := &loginGuard{
		stored: func(int64) ([]TaskLogin, error) {
			return []TaskLogin{{Username: "ops", Password: "pw", Predefined: true}}, nil
		},
		now:   func() time.Time { return base },
		tasks: map[string]*loginTask{},
	}
	for i := 1; i <= loginMaxTasks; i++ {
		task := strconv.Itoa(i)
		if g.task(task) == nil {
			t.Fatalf("task %s was not loaded", task)
		}
		a := capAttempt("held.example")
		a.taskID = task
		if why := g.admit(context.Background(), a); why != "" {
			t.Fatalf("task %s: %q", task, why)
		}
	}
	// Fresh pending logins: nothing can be evicted, so a new task is refused
	// instead of being tracked past the bound.
	if _, _, full := g.taskRoom(strconv.Itoa(loginMaxTasks + 1)); !full {
		t.Fatal("the guard took on a task it has no room to track")
	}
	// The login that asked for it is held, not sent unguarded.
	why := g.admit(context.Background(), &loginAttempt{taskID: strconv.Itoa(loginMaxTasks + 1), full: true})
	if why == "" {
		t.Fatal("a login for a task the guard cannot track was sent")
	}
	if !strings.Contains(why, fmt.Sprintf("maximum of %d tasks", loginMaxTasks)) {
		t.Fatalf("refusal does not name the task bound: %q", why)
	}
	g.mu.Lock()
	n := len(g.tasks)
	g.mu.Unlock()
	if n != loginMaxTasks {
		t.Fatalf("the guard tracks %d tasks, want %d", n, loginMaxTasks)
	}
}

// At the task bound with nothing evictable, a task the guard cannot track still
// sends traffic that is not a login. Only a request naming one of its
// predefined accounts is held back.
func TestLoginGuardFullTaskTableLetsOrdinaryTrafficThrough(t *testing.T) {
	base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	stored := []TaskLogin{{Username: "Alice", Password: "Right-1", Predefined: true}}
	g := &loginGuard{
		stored: func(int64) ([]TaskLogin, error) { return stored, nil },
		now:    func() time.Time { return base },
		tasks:  map[string]*loginTask{},
	}
	// Every tracked task has a fresh pending login, so nothing is evictable.
	for i := 1; i <= loginMaxTasks; i++ {
		id := strconv.Itoa(i)
		g.tasks[id] = &loginTask{
			read: base, used: base,
			names: map[string][]loginSecret{},
			accounts: map[string]*loginAccount{
				"held.example\x00alice": {pending: map[*loginAttempt]time.Time{{taskID: id}: base}, answered: make(chan struct{})},
			},
		}
	}
	// A search carries two fields and names no predefined account.
	u, err := url.Parse("https://held.example/search?q=x&page=1")
	if err != nil {
		t.Fatal(err)
	}
	if a := g.attempt("9999", u, http.Header{}, nil); a != nil {
		t.Fatalf("ordinary traffic from a task the guard cannot track was treated as a login")
	}
	// A login for the task's predefined account is held, not sent unguarded.
	u, err = url.Parse("https://held.example/login")
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("Content-Type", formType)
	a := g.attempt("9999", u, h, []byte("user=alice&password=x"))
	if a == nil || !a.full {
		t.Fatalf("a predefined login for a task the guard cannot track was not held: %+v", a)
	}
}

// A task whose account carries a counted failure from the last loginPause must
// not be evicted to make room: reloading it starts the account from zero, so an
// agent cycling task ids could try a predefined password without limit. Once the
// failure is older than the pause the task may go.
func TestLoginGuardKeepsTasksThatHoldAFailure(t *testing.T) {
	for _, failures := range []int{1, loginMaxFailures} {
		t.Run(fmt.Sprintf("failures=%d", failures), func(t *testing.T) {
			base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
			g := &loginGuard{
				stored: func(int64) ([]TaskLogin, error) { return nil, nil },
				now:    func() time.Time { return base },
				tasks:  map[string]*loginTask{},
			}
			held := "1"
			g.tasks[held] = &loginTask{
				read: base, used: base,
				names: map[string][]loginSecret{},
				accounts: map[string]*loginAccount{
					"held.example\x00alice": {failures: failures, last: base, pending: map[*loginAttempt]time.Time{}, answered: make(chan struct{})},
				},
			}
			// Every other task is newer than the held one, so it is the oldest
			// and would be the one evicted without the check.
			for i := 2; len(g.tasks) < loginMaxTasks; i++ {
				id := strconv.Itoa(i)
				g.tasks[id] = &loginTask{
					read: base.Add(time.Duration(i) * time.Second), used: base.Add(time.Duration(i) * time.Second),
					names: map[string][]loginSecret{}, accounts: map[string]*loginAccount{},
				}
			}
			g.dropOldestTask()
			g.mu.Lock()
			_, kept := g.tasks[held]
			afterFirst := len(g.tasks)
			g.mu.Unlock()
			if !kept {
				t.Fatalf("a task holding %d counted failure(s) was evicted", failures)
			}
			if afterFirst != loginMaxTasks-1 {
				t.Fatalf("evicted %d tasks, want 1", loginMaxTasks-afterFirst)
			}

			// Past the pause the failure is no longer counted, so it may go.
			g.now = func() time.Time { return base.Add(loginPause + time.Second) }
			for i := 0; len(g.tasks) < loginMaxTasks; i++ {
				at := base.Add(loginPause + time.Duration(i)*time.Second)
				g.tasks[strconv.Itoa(10000+i)] = &loginTask{
					read: at, used: at, names: map[string][]loginSecret{}, accounts: map[string]*loginAccount{},
				}
			}
			g.dropOldestTask()
			g.mu.Lock()
			_, still := g.tasks[held]
			g.mu.Unlock()
			if still {
				t.Fatal("a task whose failure is older than the pause was still protected")
			}
		})
	}
}

// Expired reservations must not hold the account cache. An abandoned login stops
// counting against the guard once loginPendingMax passes, and hasPending() stops
// counting it too, so at the bound it must not keep its account in the map while
// the task reports no live reservation at all.
func TestLoginGuardReclaimsAccountsHoldingOnlyExpiredReservations(t *testing.T) {
	base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	clock := base
	g := capGuard()
	g.now = func() time.Time { return clock }
	if g.task("42") == nil {
		t.Fatal("the task with a predefined account was not loaded")
	}
	for i := 0; i < loginMaxAccounts; i++ {
		if why := g.admit(context.Background(), capAttempt(capSite(i))); why != "" {
			t.Fatalf("login %d was refused before the bound was reached: %q", i, why)
		}
	}
	// While the reservations are live they hold their slots: the bound is real.
	if why := g.admit(context.Background(), capAttempt("held.example")); why == "" {
		t.Fatal("a new site was admitted while every reservation was still live")
	}
	clock = base.Add(2 * loginPendingMax)
	if why := g.admit(context.Background(), capAttempt("expired.example")); why != "" {
		t.Fatalf("an account holding only an expired reservation blocked admission: %q", why)
	}
	if got := capAccountCount(g); got > loginMaxAccounts {
		t.Fatalf("the map holds %d accounts, over its bound of %d", got, loginMaxAccounts)
	}
	g.mu.Lock()
	_, tracked := g.tasks["42"].accounts["expired.example\x00ops"]
	g.mu.Unlock()
	if !tracked {
		t.Fatal("the new site's account was not created after the expired reservations were purged")
	}
}
