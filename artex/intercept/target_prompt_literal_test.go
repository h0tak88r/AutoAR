package intercept

import "testing"

func TestTargetLiteralPreservesWrittenValue(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		input  string
		target TargetRequest
		want   string
	}{
		{"alternate IPv4", `{"command":"curl http://2130706433/admin"}`, TargetRequest{Host: "127.0.0.1", Port: 80, Kind: TargetIP}, "http://2130706433/admin"},
		{"case and path", `{"url":"HTTPS://App.Example.TEST/Login"}`, TargetRequest{Host: "app.example.test", Port: 443, Kind: TargetDomain}, "HTTPS://App.Example.TEST/Login"},
		{"fallback", `{"value":"unrelated"}`, TargetRequest{Host: "missing.example", Port: 443, Kind: TargetDomain}, "missing.example:443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := targetLiteral([]byte(tc.input), tc.target); got != tc.want {
				t.Fatalf("targetLiteral = %q, want %q", got, tc.want)
			}
		})
	}
}
