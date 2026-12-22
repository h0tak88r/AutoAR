package server

import (
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpolicy"
)

// Pointers preserve omitted versus explicit settings, including legacy clients
// that clear a custom header by sending the empty string.
type affinityInput struct {
	Header, HeaderMode, RecoveryMode, CacheKeyMode *string
}

func resolveAffinityInput(in affinityInput, stored *db.LLMProfile) (string, llmpolicy.Options, error) {
	var key string
	var opts llmpolicy.Options
	if stored != nil {
		key, opts = stored.SessionHeaderKey, stored.Options
	}
	if in.Header != nil {
		key = strings.TrimSpace(*in.Header)
		if in.HeaderMode == nil {
			opts.SessionHeaderMode = llmpolicy.Custom
			if key == "" {
				opts.SessionHeaderMode = llmpolicy.Off
			}
		}
	}
	if in.HeaderMode != nil {
		opts.SessionHeaderMode = *in.HeaderMode
	}
	if in.RecoveryMode != nil {
		opts.SessionRecoveryMode = *in.RecoveryMode
	}
	if in.CacheKeyMode != nil {
		opts.PromptCacheKeyMode = *in.CacheKeyMode
	}
	opts, err := opts.Normalize(key)
	return key, opts, err
}
