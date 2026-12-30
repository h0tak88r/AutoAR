package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
)

// Enumerated, content-free Dreamer failure categories used by diagnostics.
// Never include raw provider or validation errors in logs; map to these values.
const (
	dreamerCategoryProviderTimeout   = "provider_timeout"
	dreamerCategoryProviderRateLimit = "provider_rate_limit"
	dreamerCategoryProviderRejected  = "provider_rejected"
	dreamerCategoryProviderTransport = "provider_transport"
	dreamerCategoryProviderError     = "provider_error"
	dreamerCategoryDeadline          = "deadline"
	dreamerCategoryCanceled          = "canceled"
	dreamerCategoryOutputTruncated   = "output_truncated"
	dreamerCategoryUnexpectedStop    = "unexpected_stop"
	dreamerCategoryToolCall          = "tool_call"
	dreamerCategoryInvalidJSON       = "invalid_json"
	dreamerCategoryInvalidSchema     = "invalid_schema"
	dreamerCategoryInvalidEncoding   = "invalid_encoding"
	dreamerCategorySizeLimit         = "size_limit"
	dreamerCategoryQuoteMismatch     = "quote_mismatch"
	dreamerCategoryCitationInvalid   = "citation_invalid"
	dreamerCategoryAdviceLimit       = "advice_limit"
	dreamerCategoryRelationInvalid   = "relation_invalid"
	dreamerCategoryInvalidSource     = "invalid_source"
	dreamerCategoryProviderMissing   = "provider_missing"
	dreamerCategoryInternal          = "internal_error"
)

// DreamerAttemptDiagnostic describes one completion attempt without retaining
// any prompt, answer, provider error text, source ID, or citation content.
type DreamerAttemptDiagnostic struct {
	Attempt      int
	Category     string
	StopReason   string
	InputTokens  int
	OutputTokens int
	AnswerBytes  int
	HasThinking  bool
}

// DreamerDiagnostics is the bounded, content-free diagnostic record of one
// Dreamer.ReflectWithDiagnostics call.
type DreamerDiagnostics struct {
	Attempts        []DreamerAttemptDiagnostic
	FailureCategory string
	ActivitySources int
	FactSources     int
	SnapshotBytes   int
	MaxTokens       int
}

type dreamerFailureError struct {
	category string
	err      error
}

func (e *dreamerFailureError) Error() string { return e.err.Error() }
func (e *dreamerFailureError) Unwrap() error { return e.err }

type dreamerValidationError struct {
	category string
	message  string
}

func (e *dreamerValidationError) Error() string { return e.message }

func dreamerValidation(category, format string, args ...any) error {
	return &dreamerValidationError{category: category, message: fmt.Sprintf(format, args...)}
}

func dreamerContextCategory(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return dreamerCategoryDeadline
	case errors.Is(err, context.Canceled):
		return dreamerCategoryCanceled
	default:
		return dreamerCategoryCanceled
	}
}

func dreamerProviderErrorCategory(err error) string {
	if err == nil {
		return ""
	}
	// Prefer explicit HTTP statuses over prose: a 400 response body may mention
	// a timeout or unsupported field without being a timeout/transport error.
	switch status := llmpolicy.HTTPStatus(err.Error()); {
	case status == 429:
		return dreamerCategoryProviderRateLimit
	case status == 408:
		return dreamerCategoryProviderTimeout
	case status >= 400 && status < 500:
		return dreamerCategoryProviderRejected
	case status >= 500 && status < 600:
		return dreamerCategoryProviderTransport
	}
	// Provider header/idle timeouts unwrap to context.DeadlineExceeded; check
	// their sentinels and Timeout() before generic caller-context matching.
	if errors.Is(err, ErrLLMResponseHeaderTimeout) || errors.Is(err, ErrLLMStreamIdleTimeout) {
		return dreamerCategoryProviderTimeout
	}
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return dreamerCategoryProviderTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return dreamerCategoryDeadline
	}
	if errors.Is(err, context.Canceled) {
		return dreamerCategoryCanceled
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "too many requests"), strings.Contains(lower, "rate limit"):
		return dreamerCategoryProviderRateLimit
	case strings.Contains(lower, "timeout"), strings.Contains(lower, "timed out"), strings.Contains(lower, "deadline exceeded"):
		return dreamerCategoryProviderTimeout
	case strings.Contains(lower, "unknown field"), strings.Contains(lower, "unsupported"):
		return dreamerCategoryProviderRejected
	case strings.Contains(lower, "connection"), strings.Contains(lower, "dial "), strings.Contains(lower, "network"), strings.Contains(lower, "reset"), strings.Contains(lower, "refused"), strings.Contains(lower, "eof"), strings.Contains(lower, "unavailable"), strings.Contains(lower, "overloaded"):
		return dreamerCategoryProviderTransport
	default:
		return dreamerCategoryProviderError
	}
}

func dreamerErrorCategory(err error) string {
	if err == nil {
		return ""
	}
	var failure *dreamerFailureError
	if errors.As(err, &failure) {
		return failure.category
	}
	var validation *dreamerValidationError
	if errors.As(err, &validation) {
		return validation.category
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return dreamerContextCategory(err)
	}
	return dreamerCategoryInternal
}

func dreamerSourceFailureCategory(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return dreamerContextCategory(err)
	}
	if strings.Contains(err.Error(), "source window exceeds") {
		return dreamerCategorySizeLimit
	}
	if strings.Contains(err.Error(), "invalid or cross-task source") ||
		strings.Contains(err.Error(), "duplicate source identity") ||
		strings.Contains(err.Error(), "invalid source timestamp") ||
		strings.Contains(err.Error(), "expected a task and at most 64 sources") {
		return dreamerCategoryInvalidSource
	}
	return dreamerCategoryInternal
}

// dreamerNormalizeStop maps provider stop/finish reasons to a small allowlist
// so diagnostics never persist arbitrary provider strings.
func dreamerNormalizeStop(stop string) string {
	switch strings.ToLower(strings.TrimSpace(stop)) {
	case "end_turn":
		return "end_turn"
	case "stop":
		return "stop"
	case "max_tokens", "length":
		return "max_tokens"
	case "tool_use", "tool_calls":
		return "tool_use"
	case "":
		return "none"
	default:
		return "other"
	}
}

func dreamerCompletionHasThinking(msg llm.Message) bool {
	for _, block := range msg.Content {
		if block.Type == llm.BlockThinking || block.Type == llm.BlockRedactedThinking || block.Thinking != "" {
			return true
		}
	}
	return false
}
