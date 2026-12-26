package sandbox

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Tokens that nothing expanded. A Compose .env runs no command, and a Secret
// or an env file read as it is expands no variable either.
var unexpandedTokens = []string{
	"$(openssl rand -hex 32)",
	"  $(openssl rand -hex 32)\n",
	"${ARTEX_RUNNER_TOKEN_FROM_A_VAULT}",
	"hunter2-$(openssl rand -hex 32)",
	"hunter2-${SUFFIX}",
}

// Tokens that must keep working: the ones the tests and the compose renders
// use, what the documented command and the install scripts print, and a
// dollar sign that opens neither a command nor a variable.
var plainTokens = []string{
	"token",
	"testtoken",
	"super-runner-tok",
	strings.Repeat("0123456789abcdef", 4), // openssl rand -hex 32
	strings.Repeat("aB3", 8),              // install.sh: letters and digits only
	"pa$$word",
	"cost$",
	"a(b){c}",
}

// printsToken reports whether a refusal repeats the token or a part of it
// that the refusal has no reason to name.
func printsToken(msg, token string) bool {
	return strings.Contains(msg, strings.TrimSpace(token)) ||
		strings.Contains(msg, "hunter2") || strings.Contains(msg, "openssl") ||
		strings.Contains(msg, "VAULT") || strings.Contains(msg, "SUFFIX")
}

func TestCheckRunnerTokenRefusesWhatNothingExpanded(t *testing.T) {
	for _, bad := range unexpandedTokens {
		err := CheckRunnerToken(bad)
		if err == nil {
			t.Errorf("CheckRunnerToken(%q) = nil, want a refusal", bad)
			continue
		}
		if !strings.Contains(err.Error(), EnvRunnerToken) {
			t.Errorf("the refusal of %q does not name %s: %v", bad, EnvRunnerToken, err)
		}
		if printsToken(err.Error(), bad) {
			t.Errorf("the refusal of %q prints the token: %v", bad, err)
		}
	}
	for _, ok := range plainTokens {
		if err := CheckRunnerToken(ok); err != nil {
			t.Errorf("CheckRunnerToken(%q) = %v, want nil", ok, err)
		}
	}
}

// The panel refuses in every mode: the value is wrong whether or not this
// start uses it, and the runner beside it refuses it too.
func TestPanelConfigFromEnvRefusesAnUnexpandedRunnerToken(t *testing.T) {
	for _, mode := range []string{"", ModeRequired, ModeOff} {
		for _, bad := range unexpandedTokens {
			t.Setenv(EnvSandboxMode, mode)
			t.Setenv(EnvRunnerToken, bad)
			cfg, err := PanelConfigFromEnv()
			if err == nil {
				t.Errorf("mode %q: PanelConfigFromEnv() took the token %q", mode, bad)
				continue
			}
			if cfg.RunnerToken != "" {
				t.Errorf("mode %q: the refused token %q is handed back", mode, bad)
			}
			if printsToken(err.Error(), bad) {
				t.Errorf("mode %q: the refusal of %q prints the token: %v", mode, bad, err)
			}
		}
	}
	t.Setenv(EnvSandboxMode, "")
	for _, ok := range plainTokens {
		t.Setenv(EnvRunnerToken, "  "+ok+"\n")
		cfg, err := PanelConfigFromEnv()
		if err != nil || cfg.RunnerToken != ok {
			t.Errorf("PanelConfigFromEnv() with %q = %q, %v: want the token and no error", ok, cfg.RunnerToken, err)
		}
	}
}

func TestNewRunnerServerRefusesAnUnexpandedToken(t *testing.T) {
	for _, bad := range unexpandedTokens {
		rs, err := NewRunnerServer(bad, "test", newFakeBackend())
		if err == nil || rs != nil {
			t.Errorf("NewRunnerServer(%q): server %t, error %v; want no server and a refusal", bad, rs != nil, err)
			continue
		}
		if printsToken(err.Error(), bad) {
			t.Errorf("the refusal of %q prints the token: %v", bad, err)
		}
	}
	for _, ok := range plainTokens {
		if rs, err := NewRunnerServer(ok, "test", newFakeBackend()); err != nil || rs == nil {
			t.Errorf("NewRunnerServer(%q): server %t, error %v; want a server", ok, rs != nil, err)
		}
	}
}

func TestRunnerAuthCaseInsensitiveBearer(t *testing.T) {
	rs, err := NewRunnerServer("super-runner-tok", "test", newFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		header  string
		want    int
		wantErr string
	}{
		{"Bearer super-runner-tok", http.StatusOK, ""},
		{"bearer super-runner-tok", http.StatusOK, ""},
		{"BEARER super-runner-tok", http.StatusOK, ""},
		{"  BeArEr   super-runner-tok  ", http.StatusOK, ""},
		{"Bearer   ", http.StatusUnauthorized, "missing bearer token"},
		{"Bearer", http.StatusUnauthorized, "missing bearer token"},
		{"Bearer wrong", http.StatusUnauthorized, "invalid bearer token"},
		{"Bearer super-runner-tok extra", http.StatusUnauthorized, "invalid bearer token"},
		{"Basic super-runner-tok", http.StatusUnauthorized, "missing bearer token"},
		{"", http.StatusUnauthorized, "missing bearer token"},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
		if tc.header != "" {
			r.Header.Set("Authorization", tc.header)
		}
		w := httptest.NewRecorder()
		rs.Handler().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("Authorization %q: got status %d, want %d", tc.header, w.Code, tc.want)
		}
		if tc.wantErr != "" && !strings.Contains(w.Body.String(), tc.wantErr) {
			t.Errorf("Authorization %q: got body %q, want %q", tc.header, w.Body.String(), tc.wantErr)
		}
	}
}
