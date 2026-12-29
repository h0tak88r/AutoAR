package intercept

import (
	"encoding/json"
	"testing"
)

// A request that mutates must not be classified as read-only just because the
// method arrived in a header or in a raw request line instead of a client flag.
func TestClassifyHTTPActionSeesMethodOverrideAndRawRequestLines(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"override header with delete", `curl https://api.example.test/v1/x -H 'X-HTTP-Method-Override: DELETE'`, true},
		{"override header with patch", `curl -H "X-Method-Override: PATCH" https://api.example.test/v1/x`, true},
		{"legacy override header", `curl -H 'X-HTTP-Method: PUT' https://api.example.test/v1/x`, true},
		{"raw delete through a pipe", "printf 'DELETE /v1/users/7 HTTP/1.1\r\nHost: api.example.test\r\n\r\n' | nc api.example.test 80", true},
		{"raw post through a pipe", "printf 'POST /v1/users HTTP/1.1\r\nHost: api.example.test\r\n\r\n' | nc api.example.test 80", true},
		{"read-only override header", `curl https://api.example.test/v1/x -H 'X-HTTP-Method-Override: GET'`, false},
		{"raw get through a pipe", "printf 'GET /v1/users HTTP/1.1\r\nHost: api.example.test\r\n\r\n' | nc api.example.test 80", false},
		{"plain read", `curl https://api.example.test/v1/x`, false},
		{"prose about the header", `the X-HTTP-Method-Override header is documented in the wiki`, false},
		{"http version mention only", `grep -r 'HTTP/1.1' ./docs`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
			if mutating != tc.want {
				t.Fatalf("mutating = %v, want %v for %q", mutating, tc.want, tc.command)
			}
		})
	}
}
