package llmpolicy

import (
	"regexp"
	"strings"
)

// IsQuotaExhaustedMessage deliberately recognizes only explicit balance,
// billing, credit, or quota-exhaustion signals. Generic 429/rate-limit text,
// authentication failures, network errors, and server failures are excluded.
func IsQuotaExhaustedMessage(message string) bool {
	return IsQuotaExhaustedResponse(0, message)
}

// IsQuotaExhaustedResponse classifies an HTTP response using the actual HTTP
// status code when available (statusCode > 0), so a genuine 429 response whose
// body mentions "HTTP 402" or "status 402" stays a rate limit instead of being
// rewritten into a hard payment-required failure.
func IsQuotaExhaustedResponse(statusCode int, message string) bool {
	message = strings.ToLower(message)
	if statusCode > 0 {
		if statusCode == 401 || statusCode == 403 || statusCode >= 500 {
			return false
		}
		if statusCode == 402 {
			return true
		}
	} else {
		// Authentication/authorization and provider-side 5xx failures never rotate,
		// even when a gateway happens to echo a quota-looking phrase in the body.
		// Parse the same explicit status forms as the compatibility check (status
		// 503, "status_code":503, HTTP/1.1 503, ...).
		status402 := false
		for i, m := range explicitHTTPStatus.FindAllStringSubmatch(message, -1) {
			if len(m) < 2 {
				continue
			}
			if m[1] == "401" || m[1] == "403" || strings.HasPrefix(m[1], "5") {
				return false
			}
			// Only let the first explicit status assert 402, matching HTTPStatus,
			// so a 429 body citing "HTTP 402" stays classified as a rate limit.
			if i == 0 && m[1] == "402" {
				status402 = true
			}
		}
		// Explicit HTTP 402 is a billing/payment rejection even when the message
		// also mentions a plan's RPM/TPM or rate-limit quota.
		if status402 {
			return true
		}
	}
	// Explicit billing, credit, and account-quota exhaustion markers take
	// priority over generic rate-limit wording (for example, a 429 body that
	// carries both "code":"insufficient_quota" and "type":"rate_limit_error").
	explicitBillingMarkers := []string{
		"insufficient_quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required",
		"insufficient funds", "out of credit", "credit used up", "in arrears",
	}
	for _, marker := range explicitBillingMarkers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	// Provider APIs frequently describe an ordinary rate limit as "quota
	// exceeded", especially Google-style responses containing a quota metric.
	// These limits recover with time and must stay on the current provider.
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"quota_exceeded", "quota exceeded", "quota exhausted", "quota has been exhausted",
		"exceeded your current quota",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	// gRPC RESOURCE_EXHAUSTED is overloaded for both account quota and ordinary
	// request-rate limiting. Preserve it as an explicit exhaustion signal only
	// when the same error does not identify a transient rate limit.
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)(?:\s+per\s+|\s*/\s*)(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)
