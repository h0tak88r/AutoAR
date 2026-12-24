package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// findingFingerprintMatch is a deterministic duplicate hit against an already
// registered finding (#473), complementing the advisory LLM triage pass.
type findingFingerprintMatch struct {
	FindingID   int64
	NodeID      int64
	Fingerprint string
}

var (
	fpURLRe        = regexp.MustCompile(`(?i)\bhttps?://(?:\[[0-9a-f:.]+(?:%25(?:[a-z0-9._~-]|%[0-9a-f]{2})+)?\][^\s"'<>\]\)]*|[^\s"'<>\]\)]+)`)
	fpMethodPathRe = regexp.MustCompile(`(?i)\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"'<>\]\)]*)`)
	fpBarePathRe   = regexp.MustCompile(`(?:^|[\s(\["'])(/[a-zA-Z0-9._~/%{}:-]+(?:\?[a-zA-Z0-9._~=&%-]+)?)`)
	fpParamRe      = regexp.MustCompile(`(?i)\b(?:param(?:eter)?|field|query\s+param(?:eter)?)\s*(?:=|:|\s+)\s*["'\x60]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})["'\x60]?`)
	fpNonAlnumRe   = regexp.MustCompile(`[^a-z0-9]+`)
)

// FindingFingerprint returns a deterministic SHA-256 fingerprint for a finding
// from three required axes (#473):
//  1. normalized vulnerability class / CWE,
//  2. canonical asset IDs (sorted/deduplicated) or URL host,
//  3. normalized affected endpoint path and/or parameter name.
//
// If any of the three axes cannot be extracted unambiguously, it returns "" so
// callers fall through to LLM triage / normal registration without false
// collisions.
//
// A configuration weakness that a server shows on every page is one finding per
// host, whatever page it was seen on (finding_systemic.go).
func FindingFingerprint(in db.RecordFindingInput) string {
	vulnClass := normalizeFingerprintToken(in.VulnClass)
	if vulnClass == "" {
		return ""
	}
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	if key := systemicFindingKey(in, corpus); key != "" {
		h := sha256.Sum256([]byte(key))
		return "fp:" + hex.EncodeToString(h[:16])
	}
	assetKey, assetHost := canonicalFindingAssetKey(in.AssetIDs, corpus)
	if assetKey == "" {
		return ""
	}
	endpointKey := canonicalFindingEndpointKey(corpus, assetHost)
	if endpointKey == "" {
		return ""
	}
	h := sha256.Sum256([]byte(vulnClass + "\x00" + assetKey + "\x00" + endpointKey))
	return "fp:" + hex.EncodeToString(h[:16])
}

func normalizeFingerprintToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	s = fpNonAlnumRe.ReplaceAllString(s, "_")
	return strings.Trim(s, "_")
}

// canonicalFindingAssetKey returns the asset axis and, when the axis comes
// from the corpus instead of declared asset IDs, the host it was taken from.
// The endpoint axis is then read only from URLs of that same host, so a path
// lifted from another host's URL in the same finding cannot pair one asset
// with another asset's endpoint.
func canonicalFindingAssetKey(assetIDs []int64, corpus string) (key string, host string) {
	if len(assetIDs) > 0 {
		seen := make(map[int64]struct{}, len(assetIDs))
		ids := make([]int64, 0, len(assetIDs))
		for _, id := range assetIDs {
			if id > 0 {
				if _, ok := seen[id]; !ok {
					seen[id] = struct{}{}
					ids = append(ids, id)
				}
			}
		}
		if len(ids) > 0 {
			slices.Sort(ids)
			parts := make([]string, len(ids))
			for i, id := range ids {
				parts[i] = strconv.FormatInt(id, 10)
			}
			return "ids:" + strings.Join(parts, ","), ""
		}
	}
	for _, raw := range fpURLRe.FindAllString(corpus, 4) {
		raw = strings.TrimRight(raw, ".,;:!?)")
		u, err := url.Parse(raw)
		if err != nil || strings.TrimSpace(u.Host) == "" {
			continue
		}
		host = canonicalURLHost(u)
		if host == "" {
			return "", ""
		}
		return "host:" + host, host
	}
	return "", ""
}

// canonicalURLHost returns the lower-case host of u without a trailing dot or
// the default port of its scheme. An IPv6 host keeps its brackets and a dot that
// ends its zone.
func canonicalURLHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	ipv6 := strings.Contains(host, ":")
	if !ipv6 {
		host = strings.TrimSuffix(host, ".")
	}
	if host == "" {
		return ""
	}
	scheme, port := strings.ToLower(u.Scheme), u.Port()
	if n, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(n)
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	if ipv6 {
		return "[" + host + "]"
	}
	return host
}

// canonicalFindingEndpointKey returns the endpoint axis. host, when not empty,
// is the host the asset axis was taken from: only URLs of that host may supply
// the path, because a path from another host's URL describes another asset.
// Method and bare-path matches carry no host and stay eligible.
//
// A text that names several paths has no unambiguous endpoint and returns "".
// A proof of concept often starts with a login request, so taking the first
// path would make every finding behind that login look like the same one.
func canonicalFindingEndpointKey(corpus string, host string) string {
	paths := map[string]bool{}
	var paramNames, rootParams []string
	// Only the first request supplies the parameters: joining those of several
	// requests would make them look like one request that has them all.
	add := func(path string, params []string) {
		if path == "" {
			return
		}
		if len(paths) == 0 {
			paramNames = params
		}
		paths[path] = true
	}

	// URLs and "METHOD /path" lines name requests, so they come first.
	for _, raw := range fpURLRe.FindAllString(corpus, -1) {
		raw = strings.TrimRight(raw, ".,;:!?)")
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if host != "" && canonicalURLHost(u) != host {
			continue
		}
		add(normalizeEndpointPath(u.EscapedPath()), sortedQueryParamNames(u.RawQuery))
	}
	root := false
	for _, m := range fpMethodPathRe.FindAllStringSubmatch(corpus, -1) {
		path, params := splitPathAndQuery(m[1])
		if path == "" && !root {
			root, rootParams = true, params
		}
		add(path, params)
	}
	if len(paths) == 0 {
		for _, m := range fpBarePathRe.FindAllStringSubmatch(corpus, -1) {
			candidate := strings.TrimRight(m[1], ".,;:!?)")
			// Require at least one route character after '/'.
			if len(candidate) <= 1 || strings.HasPrefix(candidate, "//") {
				continue
			}
			add(splitPathAndQuery(candidate))
		}
	}
	// A root request such as "GET /?id=1" counts as one more path.
	if len(paths) > 1 || (root && len(paths) > 0) {
		return ""
	}
	if len(paths) == 0 {
		// "GET /?id=1" has no path; its parameters identify the endpoint.
		paramNames = rootParams
	}
	var pathSig string
	for path := range paths {
		pathSig = path
	}
	for _, m := range fpParamRe.FindAllStringSubmatch(corpus, 4) {
		if len(m) == 2 {
			if name := strings.ToLower(strings.TrimSpace(m[1])); name != "" {
				paramNames = append(paramNames, name)
			}
		}
	}
	paramNames = dedupSortedStrings(paramNames)
	if pathSig == "" && host != "" {
		// The asset axis came from a corpus host, and no path of that host was
		// found. A parameter name alone cannot scope the endpoint: the ones left
		// come from URLs of other hosts, which this finding is not about, so two
		// different foreign paths would fingerprint alike.
		return ""
	}
	if pathSig == "" && len(paramNames) == 0 {
		return ""
	}
	if len(paramNames) == 0 {
		return "path:" + pathSig
	}
	return "path:" + pathSig + "|params:" + strings.Join(paramNames, ",")
}

func splitPathAndQuery(raw string) (string, []string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)")
	pathPart, queryPart, _ := strings.Cut(raw, "?")
	// The same escaped form as the path of a URL, so both name one endpoint.
	if u, err := url.ParseRequestURI(pathPart); err == nil {
		pathPart = u.EscapedPath()
	}
	return normalizeEndpointPath(pathPart), sortedQueryParamNames(queryPart)
}

func normalizeEndpointPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return ""
	}
	p = strings.ToLower(p)
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return ""
	}
	return p
}

func sortedQueryParamNames(rawQuery string) []string {
	if strings.TrimSpace(rawQuery) == "" {
		return nil
	}
	var names []string
	for pair := range strings.SplitSeq(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, _, _ := strings.Cut(pair, "=")
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			names = append(names, k)
		}
	}
	return dedupSortedStrings(names)
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func isDismissedFindingStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "false_positive", "ignored", "duplicate":
		return true
	default:
		return false
	}
}

// fingerprintDuplicate checks already registered active findings in this task,
// its directly related tasks, and tasks sharing the same assets for an exact
// deterministic fingerprint match (#473).
func (t *ToolSet) fingerprintDuplicate(in db.RecordFindingInput) (findingFingerprintMatch, bool) {
	if t.ts == nil {
		return findingFingerprintMatch{}, false
	}
	candFP := FindingFingerprint(in)
	if candFP == "" {
		return findingFingerprintMatch{}, false
	}
	nodes, err := t.ts.ListByKindWithSources(db.KindFinding, 500)
	if err != nil {
		slog.Warn("[dedup] fingerprint lookup skipped: failed to list findings", "err", err)
		return findingFingerprintMatch{}, false
	}
	if len(in.AssetIDs) > 0 {
		if cross, err := t.ts.FindingsSharingAssets(in.AssetIDs, t.taskID, 100); err == nil {
			seen := make(map[int64]bool, len(nodes))
			for _, n := range nodes {
				if n != nil {
					seen[n.ID] = true
				}
			}
			for _, n := range cross {
				if n != nil && !seen[n.ID] {
					nodes = append(nodes, n)
				}
			}
		}
	}
	if len(nodes) == 0 {
		return findingFingerprintMatch{}, false
	}
	if err := t.ts.PopulateFindingTrafficIDs(nodes); err != nil {
		slog.Warn("[dedup] fingerprint lookup skipped: populate finding ids failed", "err", err)
		return findingFingerprintMatch{}, false
	}
	findingIDs := make([]int64, 0, len(nodes))
	for _, n := range nodes {
		if n != nil && n.FindingID > 0 {
			findingIDs = append(findingIDs, n.FindingID)
		}
	}
	if len(findingIDs) == 0 {
		return findingFingerprintMatch{}, false
	}
	meta, err := t.ts.FindingDedupMetadata(findingIDs)
	if err != nil {
		slog.Warn("[dedup] fingerprint lookup skipped: load finding metadata failed", "err", err)
		return findingFingerprintMatch{}, false
	}
	// Check newest first for deterministic match selection.
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID > nodes[j].ID })
	for _, n := range nodes {
		if n == nil || n.FindingID <= 0 {
			continue
		}
		m := meta[n.FindingID]
		if isDismissedFindingStatus(m.Status) {
			continue
		}
		var payload struct {
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Summary   string `json:"summary"`
			Status    string `json:"status"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
		}
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		if isDismissedFindingStatus(payload.Status) {
			continue
		}
		existingFP := FindingFingerprint(db.RecordFindingInput{
			VulnClass: payload.VulnClass,
			Name:      payload.Name,
			Summary:   payload.Summary,
			Evidence:  payload.Evidence.PoC,
			AssetIDs:  m.AssetIDs,
		})
		if existingFP != "" && existingFP == candFP {
			slog.Info("[dedup] deterministic fingerprint matched existing finding",
				"finding_id", n.FindingID, "node_id", n.ID, "fingerprint", candFP)
			return findingFingerprintMatch{
				FindingID:   n.FindingID,
				NodeID:      n.ID,
				Fingerprint: candFP,
			}, true
		}
	}
	return findingFingerprintMatch{}, false
}
