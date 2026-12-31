package llmpolicy

// IsRefusalStop reports whether a provider stop reason means the provider's
// safety system declined the request rather than the model ending its turn.
// Anthropic reports stop_reason "refusal"; OpenAI-compatible endpoints report
// finish_reason "content_filter", which Norma passes through unmapped.
func IsRefusalStop(stopReason string) bool {
	return stopReason == "refusal" || stopReason == "content_filter"
}
