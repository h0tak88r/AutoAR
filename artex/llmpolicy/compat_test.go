package llmpolicy

import (
	"errors"
	"testing"
)

func TestIsThinkingBetweenToolsErrorRequiresGenuine400(t *testing.T) {
	body := `To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}.`
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"status 400", errors.New("anthropic: status 400: invalid_request_error: " + body), true},
		{"HTTP 400", errors.New("anthropic: HTTP 400 invalid_request_error: " + body), true},
		{"no status", errors.New(body), true},
		{"status 503 with keywords", errors.New("anthropic: status 503: overloaded; " + body), false},
		{"HTTP 503 with keywords", errors.New("anthropic: HTTP 503: " + body), false},
		{"status 429 with keywords", errors.New("openai: status 429: rate limited; " + body), false},
		{"quota with keywords", errors.New("openai: status 402: insufficient_quota; " + body), false},
		{"unrelated", errors.New("dial tcp: connection reset"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsThinkingBetweenToolsError(tc.err); got != tc.want {
				t.Fatalf("IsThinkingBetweenToolsError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestThinkingCompatibilityRetriedMarker(t *testing.T) {
	base := errors.New(`anthropic: status 400: send "thinking": {"type": "between_tools"}`)
	marked := MarkThinkingCompatibilityRetried(base)
	if !IsThinkingCompatibilityRetried(marked) || !errors.Is(marked, base) {
		t.Fatalf("marker lost or not unwrappable: %v", marked)
	}
	if again := MarkThinkingCompatibilityRetried(marked); again != marked {
		t.Fatalf("already-marked error was wrapped twice")
	}
	if IsThinkingCompatibilityRetried(base) {
		t.Fatal("bare error reported as already retried")
	}
}

func TestIsThinkingBetweenToolsErrorExplicitStatusVariants(t *testing.T) {
	body := `To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}.`
	cases := []struct {
		name string
		msg  string
		want bool
	}{
		{"quoted status_code 503", `{"error":{"status_code":503,"message":"` + body + `"}}`, false},
		{"HTTP/1.1 429", `HTTP/1.1 429 Too Many Requests: ` + body, false},
		{"quoted status 503", `{"status": 503, "error": "` + body + `"}`, false},
		{"quoted status_code 400", `{"error":{"status_code":400,"message":"` + body + `"}}`, true},
		{"HTTP/1.1 400", `HTTP/1.1 400 Bad Request: ` + body, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsThinkingBetweenToolsError(errors.New(tc.msg)); got != tc.want {
				t.Fatalf("IsThinkingBetweenToolsError(%q) = %v, want %v", tc.msg, got, tc.want)
			}
		})
	}
}

func TestQuotaExhaustedMessageExplicitStatusVariants(t *testing.T) {
	cases := []struct {
		name string
		msg  string
		want bool
	}{
		{"status 402 quota", "openai: status 402: insufficient_quota", true},
		{"quoted status_code 402 quota", `{"error":{"status_code":402,"message":"insufficient_quota"}}`, true},
		{"HTTP 402 without marker", "provider: HTTP 402: denied", true},
		{"HTTP/1.1 402 without marker", "HTTP/1.1 402 Payment Required", true},
		{"quoted status_code 402 without marker", `{"status_code":402,"message":"denied"}`, true},
		{"HTTP/1.1 503 quota page", "HTTP/1.1 503: quota exceeded", false},
		{"quoted status_code 503 quota", `{"status_code":503,"message":"insufficient_quota"}`, false},
		{"HTTP/1.1 403 quota", "HTTP/1.1 403 Forbidden: quota exceeded", false},
		{"quoted status_code 401 quota", `{"status_code":401,"message":"insufficient_quota"}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsQuotaExhaustedMessage(tc.msg); got != tc.want {
				t.Fatalf("IsQuotaExhaustedMessage(%q) = %v, want %v", tc.msg, got, tc.want)
			}
		})
	}
}

func TestIsThinkingBetweenToolsErrorRequiresPositiveInstruction(t *testing.T) {
	cases := []struct {
		name string
		msg  string
		want bool
	}{
		{"positive send instruction", `anthropic: status 400: To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}.`, true},
		{"positive must-be", `400 bad request: thinking mode must be between_tools for this model`, true},
		{"positive set thinking.type to", `400 bad request: set thinking.type to between_tools for this model`, true},
		{"negative unsupported", `anthropic: status 400: thinking.type 'between_tools' is not supported`, false},
		{"negative not available", `openai: status 400: thinking type between_tools is unavailable for this model`, false},
		{"negative do not use", `anthropic: status 400: do not use thinking between_tools for this model`, false},
		{"negative use disabled instead of", `anthropic: status 400: use thinking disabled instead of between_tools`, false},
		{"unsupported using form", `Using thinking.type=between_tools is not supported`, false},
		{"two sentences positive after negative", `Do not use thinking.type=disabled. Use between_tools instead.`, true},
		{"negation between verb and target", `Use thinking.type=disabled, not between_tools`, false},
		{"rather than between_tools", `Set thinking.type to disabled rather than between_tools`, false},
		{"disabled unsupported then use between_tools", `thinking.type=disabled is unsupported, use between_tools instead`, true},
		{"does not support setting between_tools", `This model does not support setting thinking.type to between_tools`, false},
		{"negated nested try using", `Do not try using thinking.type=between_tools`, false},
		{"raw JSON escaped quotes positive", `{"error":{"type":"invalid_request_error","message":"thinking.type must be \"between_tools\""}}`, true},
		{"must not be set to between_tools", `thinking.type must not be set to between_tools`, false},
		{"cannot be set to between_tools", `thinking.type cannot be set to between_tools`, false},
		{"invalid request positive", `Invalid request: thinking.type must be between_tools`, true},
		{"between_tools_v2 not exact token", `use thinking.type=between_tools_v2`, false},
		{"status prefix invalid request positive", `anthropic: status 400: Invalid request: thinking.type must be between_tools`, true},
		{"invalid request using between_tools invalid", `Invalid request: using thinking.type=between_tools is invalid`, false},
		{"negated try to set", `Do not try to set thinking.type to between_tools`, false},
		{"must set disabled received between_tools", `thinking.type must be set to disabled, received between_tools`, false},
		{"invalid request as predicate", `Using thinking.type=between_tools is an invalid request.`, false},
		{"nested using after instead of", `Use thinking.type=disabled instead of using thinking.type=between_tools.`, false},
		{"descriptive set but must be disabled", `thinking.type is set to between_tools but must be disabled`, false},
		{"invalid value prefix then correction", `Invalid value for thinking.type: use between_tools instead.`, true},
		{"does not support JSON setting", `This model does not support setting "thinking": {"type":"between_tools"}`, false},
		{"should be set to between_tools", `thinking.type should be set to between_tools instead of disabled`, true},
		{"invalid value then JSON send", `Invalid value for thinking.type: send "thinking": {"type":"between_tools"} instead.`, true},
		{"has been set but should be disabled", `thinking.type has been set to between_tools, but should be disabled`, false},
		{"is being set but should be disabled", `thinking.type is being set to between_tools, but should be disabled`, false},
		{"currently set but should be disabled", `thinking.type is currently set to between_tools, but should be disabled.`, false},
		{"conditional when using", `When using thinking.type=between_tools, tools must be provided.`, false},
		{"have set then use disabled", `You have set thinking.type to between_tools. Use disabled instead.`, false},
		{"conditional if you set", `If you set thinking.type to between_tools, tools must be provided.`, false},
		{"set other field when between_tools", `Set max_tokens to at least 1024 when thinking.type=between_tools.`, false},
		{"provider prefixed conditional", `anthropic: status 400: If you set thinking.type to between_tools, tools must be provided.`, false},
		{"conditional then main clause instruction", `If you want to turn thinking off, set thinking.type to between_tools instead of disabled.`, true},
		{"JSON wrapped conditional", `{"error":{"type":"invalid_request_error","message":"If you set thinking.type to between_tools, tools must be provided."}}`, false},
		{"mid-sentence when conditional", `Tools must be provided when using thinking.type=between_tools.`, false},
		{"mid-sentence if conditional", `You must provide tools if you set thinking.type to between_tools.`, false},
		{"set tools before using", `Set tools before using thinking.type=between_tools.`, false},
		{"specify tools whenever", `You must specify tools whenever you use thinking.type=between_tools.`, false},
		{"if must be conditional", `If thinking.type must be between_tools, please provide tools.`, false},
		{"gerund using as subject", `Using thinking.type=between_tools requires at least one tool.`, false},
		{"since conditional", `Since you set thinking.type to between_tools, tools are required.`, false},
		{"purpose to use", `To use thinking.type=between_tools, provide at least one tool.`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsThinkingBetweenToolsError(errors.New(tc.msg)); got != tc.want {
				t.Fatalf("IsThinkingBetweenToolsError(%q) = %v, want %v", tc.msg, got, tc.want)
			}
		})
	}
}
