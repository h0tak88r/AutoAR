package server

import (
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func sameLLMCredentialRoute(cfg agent.Config, provider, baseURL, proxy string) bool {
	return sameLLMRoute(cfg.Provider(), cfg.BaseURL, cfg.Proxy, provider, baseURL, proxy)
}

func sameLLMRoute(providerA, baseURLA, proxyA, providerB, baseURLB, proxyB string) bool {
	return sameLLMEndpoint(providerA, baseURLA, providerB, baseURLB) &&
		strings.TrimSpace(proxyA) == strings.TrimSpace(proxyB)
}

// resolveExtraBody keeps omitted arguments only on their saved route. An
// explicit empty string clears them, including when the route is unchanged.
func resolveExtraBody(input *string, stored *db.LLMProfile, sameRoute bool) string {
	if input != nil {
		if value := strings.TrimSpace(*input); value != "" {
			return value
		}
		return "{}"
	}
	if stored != nil && sameRoute && strings.TrimSpace(stored.ExtraBody) != "" {
		return stored.ExtraBody
	}
	return "{}"
}
