package utils

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStripSecretParts(t *testing.T) {
	for in, want := range map[string]string{
		`{"A":1,"SecretParts":{"key":"kk"},"Z":2}`:                                               `{"A":1,"Z":2}`,
		"{\n  \"SecretParts\": {\n    \"id\": \"kk\",\n    \"key\": \"kk\"\n  },\n  \"Z\": 2\n}": `{"Z":2}`,
		`{"secretparts":{"json":"kk {\"a\":\"}\\n\"} kk"},"Z":2}`:                                `{"Z":2}`,
		`{"SecretParts":{},"Z":2}`:                                                               `{"Z":2}`,
		`{"SecretParts":null,"Z":2}`:                                                             `{"SecretParts":null,"Z":2}`,
		`{"Z":"SecretParts kept"}`:                                                               `{"Z":"SecretParts kept"}`,
	} {
		got, _ := StripSecretParts(in)
		var a, b any
		if json.Unmarshal([]byte(got), &a) != nil || json.Unmarshal([]byte(want), &b) != nil || strings.Contains(got, "kk") {
			t.Errorf("%s\n became %s", in, got)
		}
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		if string(x) != string(y) {
			t.Errorf("%s\n became %s, want %s", in, x, y)
		}
	}
	whole := `{"A":1,"SecretParts":{"id":"kk\"1","key":"kk2"},"Z":2}`
	for n := strings.Index(whole, "kk"); n < strings.Index(whole, `"Z"`); n++ { // cut off anywhere
		if got, _ := StripSecretParts(whole[:n]); strings.Contains(got, "kk") {
			t.Errorf("%s\n became %s", whole[:n], got)
		}
	}
	if _, keys := StripSecretParts(whole); len(keys) != 2 {
		t.Errorf("keys %q", keys)
	}
}
