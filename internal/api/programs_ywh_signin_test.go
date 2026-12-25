package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// ywhFake is YesWeHack's sign-in.
type ywhFake struct {
	mu            sync.Mutex
	logins, codes int
	refuse        func(n int) bool // whether it refuses the n-th code
	password      string
}

func fakeYWH(t *testing.T, f *ywhFake) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var in map[string]string
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			t.Error("the request is not JSON")
		}
		switch r.URL.Path {
		case "/login":
			f.logins++
			if in["password"] != f.password {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"totp_token":"step-2"}`))
		case "/account/totp":
			f.codes++
			if in["token"] != "step-2" || len(in["code"]) != 6 || f.refuse != nil && f.refuse(f.codes) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"token":"jwt"}`))
		}
	}))
	base, next := ywhAuthBase, ywhNextCode
	ywhAuthBase, ywhNextCode = srv.URL, func() {}
	ywhSignIns.Clear()
	t.Cleanup(func() {
		srv.Close()
		ywhAuthBase, ywhNextCode = base, next
		ywhSignIns.Clear()
	})
}

const ywhTestSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

// ywhLater makes the account's last sign-in older than a code.
func ywhLater(email string) {
	s, _ := ywhSignIns.Load(email)
	s.(*ywhSignIn).at = time.Now().Add(-ywhCodeLife)
}

func TestYWHSignInUsesACodeOnce(t *testing.T) {
	f := &ywhFake{password: `p"a\s§`}
	fakeYWH(t, f)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if jwt, err := ywhReauth("a@example.com", f.password, ywhTestSeed); jwt != "jwt" || err != nil {
				t.Errorf("sign in: %q, %v", jwt, err)
			}
		})
	}
	wg.Wait()
	if f.logins != 1 || f.codes != 1 {
		t.Fatalf("%d sign-ins with %d codes at the same moment, want one", f.logins, f.codes)
	}
	ywhLater("a@example.com")
	if _, err := ywhReauth("A@example.com ", f.password, ywhTestSeed); err != nil || f.logins != 2 {
		t.Fatalf("later: %v after %d sign-ins, want a second one", err, f.logins)
	}
}

func TestYWHSignInRefusedCode(t *testing.T) {
	f := &ywhFake{password: "pw", refuse: func(n int) bool { return n == 2 || n > 3 }}
	fakeYWH(t, f)
	sign := func(password string) error {
		_, err := ywhReauth("a@example.com", password, ywhTestSeed)
		return err
	}
	if err := sign("pw"); err != nil {
		t.Fatal(err)
	}
	ywhLater("a@example.com")
	if err := sign("pw"); err != nil || f.codes != 3 {
		t.Fatalf("a code that was used elsewhere: %v after %d codes, want the next one to work", err, f.codes)
	}
	ywhLater("a@example.com")
	if err := sign("pw"); err == nil || !strings.Contains(err.Error(), "2FA secret") || f.codes != 5 {
		t.Fatalf("refused twice: %v after %d codes", err, f.codes)
	}
	if err := sign("pw"); err == nil || f.codes != 5 {
		t.Fatalf("asked again at once: %v after %d codes, want the same answer", err, f.codes)
	}
	// New data are tried at once, and a secret that never worked only one time.
	if err := sign("typo"); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("a wrong password: %v", err)
	}
	if err := sign("pw"); err == nil || f.codes != 6 {
		t.Fatalf("a secret that has not worked yet: %v after %d codes, want one more", err, f.codes)
	}
}
