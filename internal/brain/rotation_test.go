package brain

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// keyServer answers each key with its status and records the keys in call order.
func keyServer(t *testing.T, keys string, answer map[string]int) (Provider, *sync.Map, func() string) {
	t.Helper()
	var mu sync.Mutex
	var asked []string
	var now sync.Map
	for k, status := range answer {
		now.Store(k, status)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		asked = append(asked, key)
		mu.Unlock()
		if status, _ := now.Load(key); status != 200 {
			w.WriteHeader(status.(int))
			_, _ = fmt.Fprintf(w, `{"error":{"message":"refused for %s"}}`, key)
			return
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"pong"}}]}`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("COMMANDCODE_API_KEY", keys)
	forget := func() {
		rotation.Lock()
		defer rotation.Unlock()
		clear(rotation.inUse)
		clear(rotation.rests)
	}
	forget()
	t.Cleanup(forget)
	p, _ := ProviderByID("commandcode")
	return p.WithEndpoint(srv.URL), &now, func() string {
		mu.Lock()
		defer mu.Unlock()
		s := strings.Join(asked, ",")
		asked = nil
		return s
	}
}

func ask(p Provider) error {
	_, err := p.Chat(context.Background(), "", []Message{{Role: "user", Content: "x"}}, Options{})
	return err
}

func TestSplitKeys(t *testing.T) {
	if got := SplitKeys(" a, b;c\n\"d\" a ,,"); !slices.Equal(got, []string{"a", "b", "c", "d"}) {
		t.Fatalf("keys = %q", got)
	}
	t.Setenv(ClaudeCodeTokenEnv, "one,token")
	if got := claudeCodeProvider.Keys(); len(got) != 1 {
		t.Fatalf("the CLI's token was split: %q", got)
	}
}

func TestNextKeyTakesOverAtOnce(t *testing.T) {
	for _, status := range []int{401, 402, 403, 429} {
		p, _, asked := keyServer(t, "k1,k2,k3", map[string]int{"k1": status, "k2": status, "k3": 200})
		start := time.Now()
		if err := ask(p); err != nil {
			t.Fatalf("%d: %v", status, err)
		}
		if took := time.Since(start); took > time.Second {
			t.Errorf("%d: the change took %s", status, took)
		}
		if err := ask(p); err != nil || asked() != "k1,k2,k3,k3" {
			t.Fatalf("%d: the key that works is not kept (%v)", status, err)
		}
	}
}

func TestKeyInUseStaysAfterTheOthersRest(t *testing.T) {
	p, now, asked := keyServer(t, "k1,k2", map[string]int{"k1": 402, "k2": 200})
	_ = ask(p)
	now.Store("k1", 200)
	rotation.Lock()
	clear(rotation.rests) // the rest of k1 is over
	rotation.Unlock()
	_ = ask(p)
	now.Store("k2", 429)
	if err := ask(p); err != nil || asked() != "k1,k2,k2,k2,k1" {
		t.Fatalf("want k2 until it is refused, then k1 again (%v)", err)
	}
}

func TestAllKeysRefused(t *testing.T) {
	p, now, asked := keyServer(t, "k1,k2", map[string]int{"k1": 401, "k2": 401})
	err := ask(p)
	if err == nil || strings.Contains(err.Error(), "k1") || asked() != "k1,k2" {
		t.Fatalf("each key is asked once: %v", err)
	}
	for _, k := range p.Keys() {
		if r, ok := p.Resting(k); !ok || r.Kind != BadKey {
			t.Errorf("%s: %+v, %v", k, r, ok)
		}
	}
	// The one that is free first is still asked, and works again.
	now.Store("k1", 200)
	if err := ask(p); err != nil || asked() != "k1" {
		t.Fatalf("a call with resting keys: %v", err)
	}
	if _, ok := p.Resting("k1"); ok {
		t.Error("a key that answered still rests")
	}
}

func TestOtherFailuresAreNoReasonToChangeTheKey(t *testing.T) {
	for _, status := range []int{400, 404} {
		p, _, asked := keyServer(t, "k1,k2", map[string]int{"k1": status, "k2": 200})
		if err := ask(p); err == nil || asked() != "k1" {
			t.Errorf("%d: %v", status, err)
		}
	}
}

func TestOneKeyIsNeverSetAside(t *testing.T) {
	p, _, asked := keyServer(t, "k1", map[string]int{"k1": 401})
	_, _ = ask(p), ask(p)
	if _, ok := p.Resting("k1"); ok || asked() != "k1,k1" {
		t.Fatal("a single key works as it always did")
	}
}

func TestWakeKeysEndsTheRestsOfOneProvider(t *testing.T) {
	p, now, asked := keyServer(t, "k1,k2", map[string]int{"k1": 402, "k2": 200})
	t.Setenv("OPENCODE_GO_API_KEY", "k1,k2")
	other, _ := ProviderByID("opencode-go")
	other.Refused("k1", Rest{Kind: NoCredit, Until: time.Now().Add(time.Hour)})
	_ = ask(p)
	if _, ok := p.Resting("k1"); !ok || asked() != "k1,k2" {
		t.Fatal("k1 is not set aside")
	}
	p.WakeKeys()
	if _, ok := p.Resting("k1"); ok {
		t.Error("k1 still rests")
	}
	if _, ok := other.Resting("k1"); !ok {
		t.Error("the key of another provider was woken")
	}
	now.Store("k1", 200)
	now.Store("k2", 402)
	if err := ask(p); err != nil || asked() != "k2,k1" {
		t.Fatalf("k1 is not asked again: %v", err)
	}
}

// Test of one key asks no other, and what it finds counts for the calls after it.
func TestWithKeyAsksOnlyThatKey(t *testing.T) {
	p, now, asked := keyServer(t, "k1,k2", map[string]int{"k1": 402, "k2": 200})
	if _, err := p.WithKey("k1").Test(context.Background()); err == nil || asked() != "k1" {
		t.Fatalf("another key answered for k1: %v", err)
	}
	if err := ask(p); err != nil || asked() != "k2" {
		t.Fatalf("k1 is known to be empty: %v", err)
	}
	now.Store("k1", 200)
	if _, err := p.WithKey("k1").Test(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.Resting("k1"); ok {
		t.Fatal("k1 has credit again")
	}
}

func TestScrubHidesEveryKey(t *testing.T) {
	t.Setenv("COMMANDCODE_API_KEY", "first-one,second-one")
	p, _ := ProviderByID("commandcode")
	if s := p.WithKey("third-one").Scrub("first-one second-one third-one"); strings.Contains(s, "-one") {
		t.Fatal(s)
	}
}

// Many calls at a time: a late refusal of the old key does not take the new one away.
func TestKeysUnderLoad(t *testing.T) {
	p, _, _ := keyServer(t, "k1,k2", map[string]int{"k1": 429, "k2": 200})
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := ask(p); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if p.Key() != "k2" {
		t.Fatalf("in use: %s", p.Key())
	}
}
