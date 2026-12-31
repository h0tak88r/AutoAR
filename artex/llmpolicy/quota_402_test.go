package llmpolicy

import "testing"

func TestIsQuotaExhaustedMessageHTTP402PrecedesTransientKeywords(t *testing.T) {
	cases := []struct {
		name string
		msg  string
		want bool
	}{
		{"HTTP 402 with RPM phrase", "provider: HTTP 402 Payment Required: upgrade plan to restore RPM quota", true},
		{"status 402 with rate limit phrase", `{"status_code":402,"message":"rate limit reached because credit balance is zero"}`, true},
		{"status 402 with quota metric phrase", "status 402: quota_metric exceeded; billing required", true},
		{"HTTP 429 with RPM phrase stays transient", "HTTP 429: quota exceeded for quota metric RPM", false},
		{"HTTP 403 with 402 text stays auth error", "HTTP 403 Forbidden: status 402 mentioned in body", false},
		{"HTTP 429 citing HTTP 402 stays transient", "HTTP 429: rate limit exceeded; see HTTP 402 billing docs", false},
		{"HTTP 429 citing HTTP 402 without rate phrase stays false", "HTTP 429: too slow, unrelated HTTP 402 doc link", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsQuotaExhaustedMessage(tc.msg); got != tc.want {
				t.Fatalf("IsQuotaExhaustedMessage(%q) = %v, want %v", tc.msg, got, tc.want)
			}
		})
	}
}

func TestIsQuotaExhaustedResponseUsesActualStatusCode(t *testing.T) {
	cases := []struct {
		name   string
		status int
		msg    string
		want   bool
	}{
		{"429 mentioning status 402 at start stays transient", 429, "status 402 docs explain billing upgrades", false},
		{"429 mentioning HTTP 402 in prose stays transient", 429, "rate limit exceeded; see HTTP 402 billing docs", false},
		{"429 with real insufficient_quota rotates", 429, `{"error":{"code":"insufficient_quota"}}`, true},
		{"429 with insufficient_quota and rate_limit_error type rotates", 429, `{"error":{"code":"insufficient_quota","type":"rate_limit_error"}}`, true},
		{"429 with credit balance and rate_limit_error type rotates", 429, `{"error":{"type":"rate_limit_error","message":"credit balance is too low"}}`, true},
		{"429 with RPM quota metric stays transient", 429, `{"error":{"type":"rate_limit_error","message":"quota exceeded for quota metric GenerateRequestsPerMinute"}}`, false},
		{"402 with transient RPM phrase still rotates", 402, "rate limit reached for plan RPM", true},
		{"403 with insufficient_quota stays auth error", 403, "insufficient_quota", false},
		{"503 with insufficient_quota stays server error", 503, "insufficient_quota", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsQuotaExhaustedResponse(tc.status, tc.msg); got != tc.want {
				t.Fatalf("IsQuotaExhaustedResponse(%d, %q) = %v, want %v", tc.status, tc.msg, got, tc.want)
			}
		})
	}
}

func TestIsQuotaExhaustedResponseSlashSeparatedRateUnits(t *testing.T) {
	cases := []struct {
		name   string
		status int
		msg    string
		want   bool
	}{
		{"429 requests/minute stays transient", 429, "quota exceeded: limit 60 requests/minute", false},
		{"429 request/second stays transient", 429, "quota exceeded: 5 request/second", false},
		{"429 tokens/minute stays transient", 429, "quota exceeded: 100000 tokens/minute", false},
		{"429 tokens/second stays transient", 429, "RESOURCE_EXHAUSTED: 40000 tokens/second", false},
		{"429 spaced requests / minute stays transient", 429, "quota exceeded: 60 requests / minute", false},
		{"429 spaced tokens per minute stays transient", 429, "quota exceeded: 100000 tokens per minute", false},
		{"429 plain quota exceeded without rate unit rotates", 429, "quota exceeded", true},
		{"429 insufficient_quota with requests/minute still rotates", 429, `{"error":{"code":"insufficient_quota","message":"0 requests/minute allowed"}}`, true},
		{"402 with requests/minute still rotates", 402, "quota exceeded: 0 requests/minute", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsQuotaExhaustedResponse(tc.status, tc.msg); got != tc.want {
				t.Fatalf("IsQuotaExhaustedResponse(%d, %q) = %v, want %v", tc.status, tc.msg, got, tc.want)
			}
		})
	}
}
