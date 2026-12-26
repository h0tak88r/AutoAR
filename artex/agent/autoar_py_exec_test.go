package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A session of Python names what the scope guard refused while the code ran, as Bash does: the code
// itself sees a failed connection and no more. What to do about it is in the same note.
func TestPyExecSaysWhatTheGuardRefused(t *testing.T) {
	f := newPyFixture(t, false)
	began := time.Now()
	SetNetworkGuard(&NetworkGuard{Refused: func(_ context.Context, since time.Time, call string) string {
		if since.Before(began) || !strings.Contains(call, "api.example.net") {
			return ""
		}
		return "\n[Scope guard] ask with network_access"
	}})
	t.Cleanup(func() { SetNetworkGuard(nil) })
	for code, refused := range map[string]bool{
		"host = 'api.example.net'\nraise OSError('connection reset')": true,
		"print('api.example' + '.net')":                               true, // only the output names it
		"print('api.example.com')":                                    false,
	} {
		if out := f.call(1, pyArgs{"code": code}).Flatten(); strings.HasSuffix(out, "[Scope guard] ask with network_access") != refused {
			t.Errorf("%s\nanswers %q", code, out)
		}
	}
}
