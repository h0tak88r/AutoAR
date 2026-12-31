package llmpolicy

import "testing"

func TestIsRefusalStop(t *testing.T) {
	for _, stop := range []string{"refusal", "content_filter"} {
		if !IsRefusalStop(stop) {
			t.Errorf("IsRefusalStop(%q) = false, want true", stop)
		}
	}
	for _, stop := range []string{"", "end_turn", "stop", "max_tokens", "tool_use", "content_filtered"} {
		if IsRefusalStop(stop) {
			t.Errorf("IsRefusalStop(%q) = true, want false", stop)
		}
	}
}
