package intercept

import "testing"

func TestOOBToolsDeclareNoTargets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		tool  string
		input string
	}{
		{"oob_probe", `{"label":"ssrf-10.0.0.1-https://example.com"}`},
		{"oob_check", `{"token":"oob-0123456789abcdef0123456789abcdef","limit":10}`},
	} {
		if got := ExtractTargets(tc.tool, []byte(tc.input)); len(got) != 0 {
			t.Fatalf("%s must be in noTargetTools, got targets: %+v", tc.tool, got)
		}
	}
}
