package server

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// --- asset intercept rule CRUD ---
//
// Global asset blocklist: exact/fuzzy domain·ip·url + CIDR. This layer only
// persists rules; the actual match/enforcement logic lives elsewhere.

func (s *Server) assetInterceptListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListAssetInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.AssetInterceptRule{}
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) assetInterceptCreateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req assetInterceptRuleReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateAssetInterceptRuleReq(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.CreateAssetInterceptRule(req.Kind, req.Pattern, req.Note, req.Enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

func (s *Server) assetInterceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req assetInterceptRuleReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateAssetInterceptRuleReq(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.UpdateAssetInterceptRule(id, req.Kind, req.Pattern, req.Note, req.Enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

func (s *Server) assetInterceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	if err := pg.DeleteAssetInterceptRule(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) assetInterceptToggleRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.ToggleAssetInterceptRule(id, req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

// --- helpers ---

type assetInterceptRuleReq struct {
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

// validateAssetInterceptRuleReq normalizes and validates a block rule about to be stored. Patterns are
// trimmed and canonicalized to the spelling the enforcement layer compares
// against, so an equivalent variant cannot be stored and later fail to match a
// canonical target: domains are lower-cased, lose one trailing dot and are
// IDNA-mapped; IPs are unmapped/zone-stripped; CIDRs are masked. Malformed
// exact_ip/cidr values are rejected, and so are malformed domains (see
// db.ValidInterceptDomain and db.ValidFuzzyDomainPattern). URL patterns stay
// free text.
func validateAssetInterceptRuleReq(req *assetInterceptRuleReq) error {
	return validateBlockRule(req, db.ValidBlockDomain)
}

// validateStoredBlockRule is validateAssetInterceptRuleReq for a rule read from the
// database. A rule can be older than a check of the write path, so it takes all that the
// write path takes and also every single-label name (db.StoredBlockDomain).
func validateStoredBlockRule(req *assetInterceptRuleReq) error {
	return validateBlockRule(req, db.StoredBlockDomain)
}

// validateBlockRule also asks the egress policy: it refuses to start with a rule that it
// cannot enforce, and then the task reaches nothing.
func validateBlockRule(req *assetInterceptRuleReq, domain func(string) (string, error)) error {
	if err := normalizeInterceptRule(req, domain); err != nil {
		return err
	}
	switch req.Kind {
	case "exact_url", "fuzzy_url", "fuzzy_ip": // only the target gate enforces these
		return nil
	}
	return sandbox.CheckDenyRule(sandbox.DenyRule{Kind: req.Kind, Pattern: req.Pattern})
}

// normalizeInterceptRule checks and canonicalizes a rule; domain checks the name of an
// exact_domain or domain_suffix rule.
func normalizeInterceptRule(req *assetInterceptRuleReq, domain func(string) (string, error)) error {
	req.Pattern = strings.TrimSpace(req.Pattern)
	if req.Pattern == "" {
		return fmt.Errorf("pattern cannot be empty")
	}
	switch req.Kind {
	case "exact_domain":
		d, err := domain(req.Pattern)
		if err != nil {
			return fmt.Errorf("exact_domain is not a valid domain: %q %v", req.Pattern, err)
		}
		req.Pattern = d
	case "fuzzy_domain":
		d, err := db.ValidFuzzyDomainPattern(req.Pattern)
		if err != nil {
			return fmt.Errorf("fuzzy_domain is not a valid domain: %q %v", req.Pattern, err)
		}
		req.Pattern = d
	case "domain_suffix":
		d, err := domain(db.DomainOfSuffix(req.Pattern))
		if err != nil {
			return fmt.Errorf("domain_suffix is not a valid domain (e.g. example.com): %q %v", req.Pattern, err)
		}
		if strings.ContainsAny(d, "*/:") {
			return fmt.Errorf("domain_suffix is not a valid domain (e.g. example.com): %s", req.Pattern)
		}
		req.Pattern = d
	case "exact_ip":
		ip, ok := db.CanonicalInterceptIP(req.Pattern)
		if !ok {
			return fmt.Errorf("exact_ip is not a valid IP address: %s", req.Pattern)
		}
		req.Pattern = ip
	case "fuzzy_ip":
		// A substring of an IP literal: case-insensitive like the matcher.
		req.Pattern = strings.ToLower(req.Pattern)
	case "cidr":
		p, err := netip.ParsePrefix(req.Pattern)
		if err != nil {
			return fmt.Errorf("cidr is not a valid network (e.g. 192.168.0.0/16): %s", req.Pattern)
		}
		req.Pattern = p.Masked().String()
	case "exact_url", "fuzzy_url":
		// free-form, no format check
	default:
		return fmt.Errorf("invalid kind: %s", req.Kind)
	}
	return nil
}
