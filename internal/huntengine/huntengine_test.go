package huntengine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func setEnv(t *testing.T, url, secret string) {
	t.Helper()
	t.Setenv(URLEnv, url)
	t.Setenv(SecretEnv, secret)
	t.Setenv(CallbackEnv, "")
}

func TestLoad(t *testing.T) {
	setEnv(t, "", testSecret)
	if _, err := Load(); !errors.Is(err, ErrOff) {
		t.Fatalf("empty URL: got %v, want ErrOff", err)
	}
	for _, c := range []struct{ url, secret string }{
		{"http://hunt:8787", "short"}, {"ftp://hunt", testSecret}, {"hunt:8787", testSecret}, {"http://u:p@hunt", testSecret},
	} {
		setEnv(t, c.url, c.secret)
		if _, err := Load(); err == nil || errors.Is(err, ErrOff) {
			t.Errorf("Load(%q, %d chars) = %v, want a configuration error", c.url, len(c.secret), err)
		}
	}
	setEnv(t, "http://hunt:8787/", testSecret)
	cfg, err := Load()
	if err != nil || cfg.BaseURL.String() != "http://hunt:8787" || cfg.Callback != defaultCallback {
		t.Fatalf("Load = %+v, %v", cfg, err)
	}
}

func TestEngineToken(t *testing.T) {
	setEnv(t, "http://hunt:8787", testSecret)
	cfg, _ := Load()
	tok := cfg.EngineToken()
	if !IsEngineToken(tok) || IsEngineToken(tok+"0") || IsEngineToken("") || IsEngineToken(testSecret) {
		t.Fatal("IsEngineToken accepts only the derived token")
	}
	setEnv(t, "", testSecret)
	if IsEngineToken(tok) {
		t.Fatal("the token must be refused while the engine is off")
	}
}

// What is in the database opens only with the secret of the environment, only where it
// was put, and only unchanged.
func TestSeal(t *testing.T) {
	setEnv(t, "http://hunt:8787", testSecret)
	cfg, _ := Load()
	sealed, err := cfg.Seal("a", "the refresh token")
	if err != nil || strings.Contains(sealed, "refresh") || !strings.HasPrefix(sealed, sealHead) {
		t.Fatalf("Seal = %q, %v", sealed, err)
	}
	if text, err := cfg.Open("a", sealed); err != nil || text != "the refresh token" {
		t.Fatalf("Open = %q, %v", text, err)
	}
	if again, _ := cfg.Seal("a", "the refresh token"); again == sealed {
		t.Error("two seals of the same text are equal")
	}
	for name, c := range map[string]struct{ at, sealed string }{
		"another place": {"b", sealed}, "a changed byte": {"a", sealed[:len(sealed)-6] + "AAAA" + sealed[len(sealed)-2:]},
		"clear text": {"a", "the refresh token"}, "nothing": {"a", ""}, "too short": {"a", sealHead + "QUJD"},
	} {
		if text, err := cfg.Open(c.at, c.sealed); !errors.Is(err, ErrSealed) || text != "" {
			t.Errorf("%s: Open = %q, %v", name, text, err)
		}
	}
	setEnv(t, "http://hunt:8787", testSecret+"0")
	other, _ := Load()
	if _, err := other.Open("a", sealed); !errors.Is(err, ErrSealed) {
		t.Errorf("another secret opens it: %v", err)
	}
}

// The engine verifies the same bytes (artex/server/autoar_identity_test.go): a
// change here breaks sign-in unless both sides change together.
func TestSignVector(t *testing.T) {
	setEnv(t, "http://hunt:8787", testSecret)
	cfg, _ := Load()
	req := httptest.NewRequest(http.MethodPost, "http://hunt:8787/api/tasks/7/control?x=1", nil)
	req.Header.Set("Authorization", "Bearer browser")
	req.Header.Set("Cookie", "a=b")
	req.Header.Set("X-AutoAR-Role", "admin")
	req.Header.Set("X-AutoAR-Extra", "1")
	cfg.Sign(req, "alice", RoleMember, time.Unix(1766361600, 0))
	if req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" || req.Header.Get("X-AutoAR-Extra") != "" {
		t.Fatal("the browser's own credentials and identity headers must be removed")
	}
	if got := req.Header.Values(HeaderRole); len(got) != 1 || got[0] != RoleMember {
		t.Fatalf("role = %v", got)
	}
	want := signature([]byte(testSecret), "POST", "/api/tasks/7/control", "alice", "member", "1766361600")
	if got := req.Header.Get(HeaderSig); got != want {
		t.Fatalf("signature = %s, want %s", got, want)
	}
	t.Logf("vector: %s", want)
}

func TestCleanUser(t *testing.T) {
	if got := cleanUser("a\nb\tc é"); got != "a_b_c___" {
		t.Fatalf("cleanUser = %q", got)
	}
	if cleanUser("  ") != "autoar" {
		t.Fatal("an empty name needs a default")
	}
}

func TestClientJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderRole) != RoleService || r.Header.Get(HeaderSig) == "" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/api/bad" {
			w.WriteHeader(409)
			_, _ = w.Write([]byte(`{"error":"already running"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":7}`))
	}))
	defer srv.Close()
	setEnv(t, srv.URL, testSecret)
	cl, err := NewClient()
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ ID int }
	if err := cl.JSON(context.Background(), "POST", "/api/tasks", map[string]string{"a": "b"}, &out); err != nil || out.ID != 7 {
		t.Fatalf("JSON = %+v, %v", out, err)
	}
	var ae *APIError
	if err := cl.JSON(context.Background(), "GET", "/api/bad", nil, nil); !errors.As(err, &ae) || ae.Status != 409 || ae.Message != "already running" {
		t.Fatalf("error = %v", err)
	}
}

// The /hunt pages reach the engine directly; AutoAR's own calls must too, or an
// outbound proxy gets the signed headers and the engine looks down.
func TestClientIgnoresOutboundProxy(t *testing.T) {
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		w.WriteHeader(502)
	}))
	defer proxy.Close()
	at, _ := url.Parse(proxy.URL)
	def := http.DefaultTransport.(*http.Transport)
	old := def.Proxy
	def.Proxy = http.ProxyURL(at) // what HTTP_PROXY does for a host that is not local
	defer func() { def.Proxy = old }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer srv.Close()
	setEnv(t, srv.URL, testSecret)
	cl, err := NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.JSON(context.Background(), "GET", "/api/health", nil, nil); err != nil || proxied.Load() != 0 {
		t.Fatalf("err %v, %d requests went to the proxy", err, proxied.Load())
	}
}

// The engine computes the same bytes (artex/server/autoar_callbacks_test.go): a
// change here needs the same change there.
func TestCallbackVectors(t *testing.T) {
	setEnv(t, "http://hunt:8787", testSecret)
	cfg, _ := Load()
	if got := cfg.EngineToken(); got != "ahe_431008022ab65083e1c7ebedb2706b927c18b96c919823705ac72d4d16a1e97a" {
		t.Errorf("token %s", got)
	}
	const id, mark = "abcdefghijklmnopqrstuvwx", "d77259a00e748956cfba1b10f59ac5130defb2cecf63e41a24a6e0ab2d155ade"
	if !IsOwnHit(id, mark) || IsOwnHit(id, "") || IsOwnHit("bbcdefghijklmnopqrstuvwx", mark) {
		t.Error("IsOwnHit accepts only the mark of this address")
	}
	setEnv(t, "", testSecret)
	if IsOwnHit(id, mark) {
		t.Error("a mark counts while the engine is off")
	}
}
