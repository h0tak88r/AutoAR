package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/llmpolicy"
)

// previewLLMPolicy resolves draft settings without credentials, database access,
// DNS lookups, or requests to the provider. It uses the runtime policy resolver.
func (s *Server) previewLLMPolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		llmpolicy.Options
		Provider         string `json:"provider"`
		BaseURL          string `json:"base_url"`
		SessionHeaderKey string `json:"session_header_key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, "", req.BaseURL, "", "")
	cfg.SessionHeaderKey = strings.TrimSpace(req.SessionHeaderKey)
	options, err := req.Options.Normalize(cfg.SessionHeaderKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg.Options = options
	policy, err := cfg.CachePolicy()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, policy)
}
