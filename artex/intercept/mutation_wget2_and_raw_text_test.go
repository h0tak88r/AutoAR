package intercept

import (
	"encoding/json"
	"testing"
)

// wget2 is the current wget, and it sends a mutating request the same way: with
// --method or with a post body. It was not in the HTTP client set at all, so
// every one of those forms read as a plain download.
func TestClassifyHTTPActionKnowsWget2(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"wget2 method post", `wget2 --method POST https://api.example.test/v1/x`, true},
		{"wget2 method equals put", `wget2 --method=PUT https://api.example.test/v1/x`, true},
		{"wget2 post data", `wget2 --post-data 'a=1' https://api.example.test/v1/x`, true},
		{"wget2 post file", `wget2 --post-file=payload.json https://api.example.test/v1/x`, true},
		{"wget2 plain download", `wget2 https://api.example.test/v1/x`, false},
		{"wget2 output to stdout", `wget2 -O - https://api.example.test/v1/x`, false},
		{"wget2 in an adb shell", `adb shell "wget2 --method POST https://api.example.test/v1/x"`, true},
		{"wget2 download in an adb shell", `adb shell "wget2 https://api.example.test/v1/x"`, false},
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

// A request written into a command the walk does not read as an HTTP client is
// still a request. The text is checked directly, so openssl s_client and a
// here-string carrying a request line are seen.
func TestClassifyHTTPActionSeesRawTextInNonClientCommands(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"openssl s_client here string put", `openssl s_client -quiet -connect api.example.test:443 <<< $'PUT /v1/x HTTP/1.1\r\nHost: api.example.test\r\n\r\n'`, true},
		{"openssl s_client here string get", `openssl s_client -quiet -connect api.example.test:443 <<< $'GET /v1/x HTTP/1.1\r\nHost: api.example.test\r\n\r\n'`, false},
		{"override header on a non-client", `python3 -c 'import os; os.system("openssl s_client -connect api.example.test:443")' -H 'X-HTTP-Method-Override: DELETE'`, true},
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
