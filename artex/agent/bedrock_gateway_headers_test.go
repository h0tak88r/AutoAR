package agent

import "testing"

// Reserved names must stay reserved under the _ and . spellings that
// header-to-variable mapping folds back to -, and an alias of an earlier
// header is a duplicate.
func TestParseBedrockGatewayHeadersRejectsReservedAliases(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"X_Api_Key: value",
		"Content_Length: 1",
		"Proxy.Authorization: value",
		"X-Test: a\nX_Test: b",
	} {
		if _, err := ParseBedrockGatewayHeaders(raw); err == nil {
			t.Errorf("ParseBedrockGatewayHeaders(%q) succeeded, want a refusal", raw)
		}
	}
	if _, err := ParseBedrockGatewayHeaders("X-Custom: value\nX-Other: value"); err != nil {
		t.Errorf("ordinary custom headers refused: %v", err)
	}
}
