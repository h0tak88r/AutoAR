package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/android"
	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	androidIngestMaxFileBytes   = 16 << 20
	androidIngestMaxHosts       = 500
	androidIngestMaxHostSources = 20
	androidIngestMaxSourceLen   = 200
	androidIngestMaxEndpoints   = 200
	androidStaticEndpointMethod = "UNKNOWN"
	androidExternalActor        = "app:external"
)

func androidValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}

// androidComponentSurface renders the stable surface label of one component:
// android:<package>/<relative component name>.
func androidComponentSurface(pkg, component string) string {
	name := strings.TrimSpace(component)
	rel := name
	if strings.HasPrefix(name, pkg+".") {
		rel = "." + strings.TrimPrefix(name, pkg+".")
	}
	if rel == "" {
		rel = name
	}
	return "android:" + pkg + "/" + rel
}

func androidIntentFilterHasData(f android.IntentFilter) bool {
	for _, d := range f.Data {
		if d.Scheme != "" || d.Host != "" || d.Port != "" || d.Path != "" || d.PathPrefix != "" || d.PathPattern != "" || d.MIMEType != "" {
			return true
		}
	}
	return false
}

// androidEndpointURL normalizes one embedded http(s) URL into a backend
// endpoint asset label: scheme, host, port and path only. Userinfo, query and
// fragment are dropped so credentials and one-off query values never become
// asset labels or leak into the graph, and the static method is left UNKNOWN
// because a string in an APK does not establish the HTTP verb.
func androidEndpointURL(raw string) (endpoint, host string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	host = scanHost(u.Hostname())
	if host == "" {
		return "", "", false
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	hostport := host
	if port != "" {
		hostport = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		hostport = "[" + host + "]"
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + hostport + path, host, true
}

func androidNetworkConfigRisky(configs []android.NetworkSecurityConfig, debuggable bool) bool {
	for _, c := range configs {
		if c.BaseCleartext != nil && *c.BaseCleartext {
			return true
		}
		if c.TrustUserCerts || (debuggable && c.DebugTrustUserCerts) {
			return true
		}
		for _, d := range c.Domains {
			if d.Cleartext != nil && *d.Cleartext {
				return true
			}
		}
	}
	return false
}

// androidSurfaceCells derives deterministic frontier candidates from a parsed
// APK surface. Exported components are static-closable manifest cells; deep
// links and provider authorities require a device and stay out of the static
// phase stop. App config, native-library and hardcoded-secret cells are static
// as well. Generic app-level review cells cover logging, storage, crypto,
// WebView and DEX/native secrets even when the static extractor found no
// manifest artifact for them. App-level cells are emitted before per-component
// cells so large APKs cannot crowd them out at MaxFrontierCellsPerTask. The
// bool reports that a candidate was left out because the cap was reached.
func androidSurfaceCells(s *android.Surface, pkg string, appAssetID int64, caller string) ([]db.AndroidFrontierCell, bool) {
	if caller == "" {
		caller = androidExternalActor
	}
	var cells []db.AndroidFrontierCell
	capped := false
	add := func(c db.AndroidFrontierCell) bool {
		if len(cells) >= db.MaxFrontierCellsPerTask {
			capped = true
			return false
		}
		c.Surface = db.ClampCoverageField(db.NormalizeCoverageField(c.Surface), db.MaxCoverageSurface)
		c.Vector = db.ClampCoverageField(db.NormalizeCoverageField(strings.ToLower(strings.TrimSpace(c.Vector))), db.MaxCoverageVector)
		c.Actor = db.ClampCoverageField(db.NormalizeCoverageField(c.Actor), db.MaxCoverageActor)
		cells = append(cells, c)
		return true
	}

	debuggable := s.App.Debuggable != nil && *s.App.Debuggable
	riskyConfig := debuggable ||
		(s.App.AllowBackup != nil && *s.App.AllowBackup) ||
		(s.App.UsesCleartext != nil && *s.App.UsesCleartext) ||
		androidNetworkConfigRisky(s.NetworkSecurity, debuggable)
	if riskyConfig {
		add(db.AndroidFrontierCell{
			Surface:        "android:" + pkg,
			Vector:         "manifest",
			RiskArea:       db.AndroidRiskInsecureConfig,
			RequiresDevice: false,
			AssetID:        appAssetID,
		})
	}
	if len(s.NativeLibs) > 0 {
		add(db.AndroidFrontierCell{
			Surface:        "android:" + pkg,
			Vector:         "static:native",
			RiskArea:       db.AndroidRiskNativeCode,
			RequiresDevice: false,
			AssetID:        appAssetID,
		})
	}
	// App-level review cells for classes that the static surface extractor
	// cannot reliably close from the manifest alone. Every APK gets one so the
	// worker must record an explicit outcome before the frontier can close.
	// Logging, storage and WebView behavior need a device; crypto and the
	// aggregate DEX/native secret review can be closed statically with evidence.
	review := []db.AndroidFrontierCell{
		{Surface: "android:" + pkg, Vector: "runtime:logging", RiskArea: db.AndroidRiskInsecureLogging, RequiresDevice: true, AssetID: appAssetID},
		{Surface: "android:" + pkg, Vector: "runtime:storage", RiskArea: db.AndroidRiskInsecureStorage, RequiresDevice: true, AssetID: appAssetID},
		{Surface: "android:" + pkg, Vector: "static:crypto", RiskArea: db.AndroidRiskWeakCrypto, RequiresDevice: false, AssetID: appAssetID},
		{Surface: "android:" + pkg, Vector: "runtime:webview", RiskArea: db.AndroidRiskWebview, RequiresDevice: true, AssetID: appAssetID},
		{Surface: "android:" + pkg, Vector: "static:secrets", RiskArea: db.AndroidRiskHardcodedSecret, RequiresDevice: false, AssetID: appAssetID},
	}
	for _, c := range review {
		if !add(c) {
			break
		}
	}
	seenSecretKinds := map[string]bool{}
	for _, sec := range s.Secrets {
		kind := strings.ToLower(strings.TrimSpace(sec.Kind))
		if kind == "" {
			kind = "secret"
		}
		if seenSecretKinds[kind] {
			continue
		}
		seenSecretKinds[kind] = true
		if !add(db.AndroidFrontierCell{
			Surface:        "android:" + pkg,
			Vector:         "secret:" + kind,
			RiskArea:       db.AndroidRiskHardcodedSecret,
			RequiresDevice: false,
			AssetID:        appAssetID,
		}) {
			break
		}
	}
	for _, c := range s.Components {
		if capped {
			break
		}
		if !c.ExportedEffective {
			continue
		}
		surface := androidComponentSurface(pkg, c.Name)
		if !add(db.AndroidFrontierCell{
			Surface:        surface,
			Vector:         c.Type,
			RiskArea:       db.AndroidRiskExportedComponent,
			Actor:          caller,
			RequiresDevice: false,
			AssetID:        appAssetID,
		}) {
			break
		}
		hasData := false
		for _, f := range c.IntentFilters {
			if androidIntentFilterHasData(f) {
				hasData = true
				break
			}
		}
		if hasData {
			if !add(db.AndroidFrontierCell{
				Surface:        surface,
				Vector:         "deeplink",
				RiskArea:       db.AndroidRiskDeeplink,
				Actor:          caller,
				RequiresDevice: true,
				AssetID:        appAssetID,
			}) {
				break
			}
		}
		if strings.EqualFold(c.Type, "provider") {
			for _, authority := range c.Authorities {
				authority = strings.TrimSpace(authority)
				if authority == "" {
					continue
				}
				if !add(db.AndroidFrontierCell{
					Surface:        "content://" + authority,
					Vector:         "provider",
					RiskArea:       db.AndroidRiskProviderAccess,
					Actor:          caller,
					RequiresDevice: true,
					AssetID:        appAssetID,
				}) {
					break
				}
			}
		}
	}
	sort.SliceStable(cells, func(i, j int) bool {
		a, b := cells[i], cells[j]
		if a.Surface != b.Surface {
			return a.Surface < b.Surface
		}
		if a.Vector != b.Vector {
			return a.Vector < b.Vector
		}
		if a.RiskArea != b.RiskArea {
			return a.RiskArea < b.RiskArea
		}
		return a.Actor < b.Actor
	})
	return cells, capped
}

func androidQuotedJSON(v any) string {
	b, _ := json.Marshal(v)
	return strconv.Quote(string(b))
}

const androidSurfaceIngestSummaryPrefix = "android surface ingested:"

type androidSurfaceIngestMeta struct {
	Package              string `json:"package"`
	APKSHA256            string `json:"apk_sha256"`
	Actor                string `json:"actor"`
	AppAssetID           int64  `json:"app_asset_id"`
	FrontierSeeded       *bool  `json:"frontier_seeded,omitempty"`
	FrontierHash         string `json:"frontier_hash,omitempty"`
	ExportedComponents   int    `json:"exported_components"`
	FrontierCandidates   int    `json:"frontier_candidates"`
	EndpointsInScope     int    `json:"endpoints_in_scope,omitempty"`
	EndpointsSynced      bool   `json:"endpoints_synced,omitempty"`
	EndpointsHash        string `json:"endpoints_hash,omitempty"`
	EndpointsTruncated   bool   `json:"endpoints_truncated,omitempty"`
	EndpointsOversized   int    `json:"endpoints_oversized,omitempty"`
	HostsInScope         int    `json:"hosts_in_scope"`
	HostsThirdPartyIntel int    `json:"hosts_third_party_intel"`
	HostsOutOfScopeIntel int    `json:"hosts_out_of_scope_intel"`
}

func androidEndpointAssetsHash(items []assetInputItem) string {
	if len(items) == 0 {
		return ""
	}
	h := sha256.New()
	for _, it := range items {
		fmt.Fprintf(h, "%s\x00%s\x00%s\n", it.URL, it.Method, it.ServiceIP)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func androidTaskHasNetworkRiskClasses(profile string, classes []string) bool {
	if profile != "android_apk" {
		return len(classes) > 0
	}
	for _, ra := range classes {
		switch strings.ToLower(strings.TrimSpace(ra)) {
		case db.AndroidRiskExportedComponent, db.AndroidRiskDeeplink, db.AndroidRiskProviderAccess,
			db.AndroidRiskInsecureConfig, db.AndroidRiskHardcodedSecret, db.AndroidRiskInsecureLogging,
			db.AndroidRiskInsecureStorage, db.AndroidRiskWeakCrypto, db.AndroidRiskWebview, db.AndroidRiskNativeCode:
			continue
		case "":
			continue
		default:
			return true
		}
	}
	return false
}

func androidFrontierCellsHash(cells []db.AndroidFrontierCell) string {
	h := sha256.New()
	for _, c := range cells {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%t\n", c.Surface, c.Vector, c.RiskArea, c.Actor, c.RequiresDevice)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// androidFrontierHashForFact reports the frontier hash to persist in an ingest
// fact. A capped frontier may be missing some candidate cells, so recording the
// full candidate hash there would make a later ingest short-circuit against an
// incomplete frontier. Only an uncapped, seeded ingest records the hash.
func androidFrontierHashForFact(frontierSeeded, frontierCapped bool, hash string) string {
	if frontierSeeded && !frontierCapped {
		return hash
	}
	return ""
}

func priorAndroidIngestBetter(candidate, current androidSurfaceIngestMeta, wantedHash, wantedEndpointsHash string) bool {
	candSeeded := candidate.FrontierSeeded != nil && *candidate.FrontierSeeded
	curSeeded := current.FrontierSeeded != nil && *current.FrontierSeeded
	candMatches := candSeeded && wantedHash != "" && candidate.FrontierHash == wantedHash
	curMatches := curSeeded && wantedHash != "" && current.FrontierHash == wantedHash
	if candMatches != curMatches {
		return candMatches
	}
	if candSeeded != curSeeded {
		return candSeeded
	}
	if wantedEndpointsHash != "" {
		candEP := candidate.EndpointsSynced && candidate.EndpointsHash == wantedEndpointsHash
		curEP := current.EndpointsSynced && current.EndpointsHash == wantedEndpointsHash
		if candEP != curEP {
			return candEP
		}
	}
	if candidate.EndpointsSynced != current.EndpointsSynced {
		return candidate.EndpointsSynced
	}
	return candidate.FrontierCandidates > current.FrontierCandidates
}

func matchPriorAndroidSurfaceIngest(nodes []*db.Node, pkg, apkSHA, actor, wantedHash, wantedEndpointsHash string) (androidSurfaceIngestMeta, bool) {
	var best androidSurfaceIngestMeta
	found := false
	for _, n := range nodes {
		if n == nil || len(n.Payload) == 0 {
			continue
		}
		var p struct {
			Summary string `json:"summary"`
			Detail  string `json:"detail"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		if !strings.HasPrefix(p.Summary, androidSurfaceIngestSummaryPrefix) {
			continue
		}
		rawDetail := p.Detail
		if unquoted, err := strconv.Unquote(rawDetail); err == nil {
			rawDetail = unquoted
		}
		var meta androidSurfaceIngestMeta
		if json.Unmarshal([]byte(rawDetail), &meta) != nil {
			continue
		}
		if meta.Package != pkg || !strings.EqualFold(strings.TrimSpace(meta.APKSHA256), apkSHA) {
			continue
		}
		metaActor := strings.TrimSpace(meta.Actor)
		if metaActor == "" {
			metaActor = androidExternalActor
		}
		if metaActor != actor {
			continue
		}
		if !found || priorAndroidIngestBetter(meta, best, wantedHash, wantedEndpointsHash) {
			best = meta
			found = true
		}
	}
	return best, found
}

func shouldShortCircuitAndroidIngest(prior androidSurfaceIngestMeta, matched, coverageMode, declared bool, candidateCells int, candidateHash string, candidatesCapped bool, endpointsHash string) bool {
	if !matched {
		return false
	}
	if endpointsHash != "" && (!prior.EndpointsSynced || prior.EndpointsHash != endpointsHash) {
		// Older pre-endpoint ingest facts, runs that hit partial insert/seed
		// errors, or newly authorized backend scopes must reconcile endpoint
		// registration before short-circuiting.
		return false
	}
	if coverageMode && declared && candidateCells > 0 {
		if candidatesCapped {
			// The enumerated subset is not the whole candidate set; replaying
			// it would keep a capped frontier presented as complete.
			return false
		}
		if prior.FrontierSeeded == nil || !*prior.FrontierSeeded {
			return false
		}
		if candidateHash != "" {
			return prior.FrontierHash == candidateHash
		}
		return prior.FrontierCandidates >= candidateCells
	}
	return true
}

// collectAndroidEndpointAssets extracts normalized in-scope, non-third-party
// embedded http(s) URLs into endpoint asset items (capped at
// androidIngestMaxEndpoints). IP-literal URLs populate ServiceIP so IP/CIDR
// scope rules match the stored endpoint row for frontier seeding.
func collectAndroidEndpointAssets(urls []string, thirdPartyHosts map[string]bool, hostInScope map[string]bool, checkScope func(host string) (bool, error)) (items []assetInputItem, total int, oversized int, err error) {
	endpointHosts := map[string]string{}
	for _, raw := range urls {
		endpoint, host, ok := androidEndpointURL(raw)
		if !ok {
			continue
		}
		if thirdPartyHosts[host] || android.IsThirdPartySDKHost(host) {
			continue
		}
		inScope, seen := hostInScope[host]
		if !seen {
			inScope, err = checkScope(host)
			if err != nil {
				return nil, 0, 0, err
			}
			hostInScope[host] = inScope
		}
		if !inScope {
			continue
		}
		endpointHosts[endpoint] = host
	}
	endpointURLs := make([]string, 0, len(endpointHosts))
	for endpoint := range endpointHosts {
		endpointURLs = append(endpointURLs, endpoint)
	}
	sort.Strings(endpointURLs)
	total = len(endpointURLs)
	if len(endpointURLs) > androidIngestMaxEndpoints {
		endpointURLs = endpointURLs[:androidIngestMaxEndpoints]
	}
	items = make([]assetInputItem, 0, len(endpointURLs))
	for _, endpoint := range endpointURLs {
		if utf8.RuneCountInString(endpoint) > db.MaxCoverageSurface {
			oversized++
		}
		item := assetInputItem{
			Type:   "endpoint",
			URL:    endpoint,
			Method: androidStaticEndpointMethod,
		}
		if host := endpointHosts[endpoint]; net.ParseIP(host) != nil {
			item.ServiceIP = host
		}
		items = append(items, item)
	}
	return items, total, oversized, nil
}

func (t *ToolSet) findPriorAndroidSurfaceIngest(pkg, apkSHA, actor, wantedHash, wantedEndpointsHash string) (androidSurfaceIngestMeta, bool, error) {
	if t.ts == nil {
		return androidSurfaceIngestMeta{}, false, nil
	}
	var best androidSurfaceIngestMeta
	found := false
	for before, more := int64(0), true; more; {
		nodes, hasMore, err := t.ts.ListByKindPage(db.KindFact, before, 500)
		if err != nil {
			return androidSurfaceIngestMeta{}, false, err
		}
		if m, ok := matchPriorAndroidSurfaceIngest(nodes, pkg, apkSHA, actor, wantedHash, wantedEndpointsHash); ok {
			if !found || priorAndroidIngestBetter(m, best, wantedHash, wantedEndpointsHash) {
				best = m
				found = true
			}
		}
		if len(nodes) > 0 {
			before = nodes[len(nodes)-1].ID
		}
		more = hasMore
	}
	return best, found, nil
}

// ingestAndroidSurface reads the JSON document produced by
// artex-android-surface; it registers the app asset and declared-scope hosts,
// records SDK/out-of-scope hosts only as third_party_intel facts, and seeds
// vector/device-required frontier candidates only when the app package is a
// declared task scope root. It never adds task_scope rows or network scope.
func (t *ToolSet) ingestAndroidSurface() actool.CoreTool {
	const name = "ingest_android_surface"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Ingest the JSON output of artex-android-surface (-o android_surface.json) by path.\n" +
			"path is relative to your working directory; a path outside it, a symlink or a non-regular file is refused.\n" +
			"Registers the app asset, registers embedded hosts and in-scope embedded URLs (as endpoint assets with method UNKNOWN; userinfo, query and fragment stripped) only when they are not third_party and fall inside a declared domain/IP root through insert_assets, and records every SDK/third-party or out-of-scope host as a third_party_intel fact (never an asset and never task_scope). " +
			"Seeds frontier candidates with their entry vector and requires_device flag (exported components, deep links, provider authorities, risky app config, hardcoded-secret kinds, native libraries when present, plus app-level review cells for logging, storage, crypto, WebView and DEX/native secrets) only when the app package is a declared app scope root and the task is in coverage mode; otherwise it returns frontier_skipped and adds no blocking cell. " +
			"Use the android_apk coverage profile for the matching risk areas (exported_component, deeplink, provider_access, insecure_config, hardcoded_secret, insecure_logging, insecure_storage, weak_crypto, webview, native_code, plus the backend API risk areas route_discovery, authn_authz, idor_bola, injection, ssrf, business_logic, misconfig seeded on in-scope host and endpoint assets). " +
			"Never paste secret values into notes: the surface document only carries redacted previews/hashes. " +
			"Only needs to run once per APK on a task: re-ingesting an identical (package, apk_sha256) surface short-circuits cleanly with already_ingested=true without re-running insert_assets or duplicating facts.\n" +
			"Returns: {package, app_asset_id, already_ingested, exported_components, frontier_candidates, frontier_cells_added, ledger_entries_added, frontier_capped, frontier_skipped, app_in_declared_scope, coverage_mode, assets_written, asset_errors, hosts_in_scope, endpoints_in_scope, hosts_third_party_intel, hosts_out_of_scope_intel, intel_facts_written, intel_facts_existing, fact_errors}",
		Schema: obj(map[string]any{
			"path": str("path of the artex-android-surface JSON file, relative to your working directory"),
			"actor": map[string]any{
				"type":        "string",
				"maxLength":   db.MaxCoverageActor,
				"description": "optional caller identity for exported component/deep link/provider cells (default app:external)",
			},
		}, "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runIngestAndroidSurface(ctx, in, tc)
			})(ctx, in)
		},
	})
}

func (t *ToolSet) runIngestAndroidSurface(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if t.as == nil {
		return actool.Errorf("ingest_android_surface is not enabled: AssetStore is not initialized"), nil
	}
	if t.taskID <= 0 {
		return actool.Errorf("ingest_android_surface requires a task context"), nil
	}
	var a struct {
		Path  string `json:"path"`
		Actor string `json:"actor"`
	}
	if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Path) == "" {
		return actool.Errorf("path is required"), nil
	}
	root := ""
	if tc != nil {
		root = tc.WorkingDir
	}
	f, err := openScanOutputFor(ctx, t.workBase, root, a.Path)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, androidIngestMaxFileBytes+1))
	if err != nil {
		return actool.Errorf("read: the file could not be read"), nil
	}
	if len(raw) > androidIngestMaxFileBytes {
		return actool.Errorf(fmt.Sprintf("the surface file is over the %d byte cap", androidIngestMaxFileBytes)), nil
	}
	var surf android.Surface
	if err := json.Unmarshal(raw, &surf); err != nil {
		return actool.Errorf("the file could not be read as an artex.android_surface.v1 document"), nil
	}
	if surf.Schema != android.SchemaVersion {
		return actool.Errorf(fmt.Sprintf("unsupported surface schema %q (want %s)", surf.Schema, android.SchemaVersion)), nil
	}
	pkg, err := db.NormalizeAndroidPackage(surf.App.Package)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	actor := db.NormalizeCoverageField(strings.TrimSpace(a.Actor))
	if actor == "" {
		actor = androidExternalActor
	}
	if utf8.RuneCountInString(actor) > db.MaxCoverageActor {
		return actool.Errorf(fmt.Sprintf("actor is too long (max %d)", db.MaxCoverageActor)), nil
	}
	apkSHA := strings.ToLower(strings.TrimSpace(surf.APK.SHA256))
	if !androidValidSHA256(apkSHA) {
		apkSHA = "unknown"
	}

	exportedComponents := 0
	for _, c := range surf.Components {
		if c.ExportedEffective {
			exportedComponents++
		}
	}
	candidateCells, candidateCellsCapped := androidSurfaceCells(&surf, pkg, 0, actor)
	candidateHash := androidFrontierCellsHash(candidateCells)

	declared, err := t.as.AppInDeclaredScope(t.taskID, pkg)
	if err != nil {
		return actool.Errorf("app scope check: " + err.Error()), nil
	}
	mode, profile, configuredClasses, err := t.as.TaskCoverageConfig(t.taskID)
	if err != nil {
		return actool.Errorf("coverage config: " + err.Error()), nil
	}
	coverageMode := mode == db.TaskModeCoverage
	hasNetworkRiskClasses := coverageMode && androidTaskHasNetworkRiskClasses(profile, configuredClasses)

	thirdPartyHostMap := map[string]bool{}
	for _, h := range surf.Hosts {
		if !h.ThirdParty {
			continue
		}
		if norm := scanHost(h.Host); norm != "" {
			thirdPartyHostMap[norm] = true
		}
	}
	hostInScope := map[string]bool{}
	endpointAssets, endpointsTotal, endpointsOversized, err := collectAndroidEndpointAssets(
		surf.URLs,
		thirdPartyHostMap,
		hostInScope,
		func(host string) (bool, error) {
			return t.as.HostInDeclaredScope(t.taskID, host)
		},
	)
	if err != nil {
		return actool.Errorf("host scope check: " + err.Error()), nil
	}
	endpointsInScope := len(endpointAssets)
	endpointsHash := androidEndpointAssetsHash(endpointAssets)
	endpointsTruncated := endpointsTotal > endpointsInScope
	endpointsOmitted := endpointsTruncated || endpointsOversized > 0

	prior, matched, findErr := t.findPriorAndroidSurfaceIngest(pkg, apkSHA, actor, candidateHash, endpointsHash)
	if findErr == nil && shouldShortCircuitAndroidIngest(prior, matched, coverageMode, declared, len(candidateCells), candidateHash, candidateCellsCapped, endpointsHash) {
		out := map[string]any{
			"package":                  pkg,
			"app_asset_id":             prior.AppAssetID,
			"already_ingested":         true,
			"exported_components":      exportedComponents,
			"frontier_candidates":      len(candidateCells),
			"frontier_cells_added":     0,
			"ledger_entries_added":     0,
			"frontier_capped":          false,
			"app_in_declared_scope":    declared,
			"coverage_mode":            coverageMode,
			"assets_written":           0,
			"hosts_in_scope":           prior.HostsInScope,
			"endpoints_in_scope":       prior.EndpointsInScope,
			"hosts_third_party_intel":  prior.HostsThirdPartyIntel,
			"hosts_out_of_scope_intel": prior.HostsOutOfScopeIntel,
			"intel_facts_written":      0,
			"intel_facts_existing":     prior.HostsThirdPartyIntel + prior.HostsOutOfScopeIntel + 1,
		}
		if endpointsTruncated || prior.EndpointsTruncated {
			out["endpoints_truncated"] = true
		}
		if oversized := max(endpointsOversized, prior.EndpointsOversized); oversized > 0 {
			out["endpoints_oversized"] = oversized
		}
		if len(candidateCells) > 0 {
			switch {
			case !coverageMode:
				out["frontier_skipped"] = "task is not in coverage mode"
			case !declared:
				out["frontier_skipped"] = "app package is not in the task's declared scope; add an app scope entry for " + pkg
			}
		}
		return jsonResult(out)
	}
	// If the APK was already ingested under an older frontier schema (e.g.
	// pre-upgrade fact with fewer candidate cells or missing frontier_hash) or
	// still has unsynced static endpoints (pre-endpoint fact or partial
	// insert_assets failure), reconcile only the missing frontier/ledger rows
	// and endpoint assets while preserving all existing verdicts, app/host
	// assets, and host intel facts. Cells from an older generator that are no
	// longer candidates are left for operator waiver rather than deleted here,
	// so recorded verdicts are never discarded.
	priorFrontierSeeded := prior.FrontierSeeded != nil && *prior.FrontierSeeded
	frontierNeedsReconcile := coverageMode && declared && len(candidateCells) > 0 && priorFrontierSeeded &&
		(candidateCellsCapped || (candidateHash != "" && prior.FrontierHash != candidateHash) || (candidateHash == "" && prior.FrontierCandidates < len(candidateCells)))
	endpointsNeedSync := endpointsHash != "" && (!prior.EndpointsSynced || prior.EndpointsHash != endpointsHash)
	if findErr == nil && matched && prior.AppAssetID > 0 && (frontierNeedsReconcile || endpointsNeedSync) &&
		(!coverageMode || !declared || len(candidateCells) == 0 || priorFrontierSeeded) {
		out := map[string]any{
			"package":                  pkg,
			"app_asset_id":             prior.AppAssetID,
			"already_ingested":         false,
			"exported_components":      exportedComponents,
			"frontier_candidates":      len(candidateCells),
			"app_in_declared_scope":    declared,
			"coverage_mode":            coverageMode,
			"assets_written":           0,
			"hosts_in_scope":           prior.HostsInScope,
			"endpoints_in_scope":       endpointsInScope,
			"hosts_third_party_intel":  prior.HostsThirdPartyIntel,
			"hosts_out_of_scope_intel": prior.HostsOutOfScopeIntel,
		}
		if endpointsTruncated {
			out["endpoints_truncated"] = true
		}
		if endpointsOversized > 0 {
			out["endpoints_oversized"] = endpointsOversized
		}
		frontierAdded, ledgerAdded, frontierCapped := 0, 0, false
		frontierSeeded := priorFrontierSeeded
		if frontierNeedsReconcile {
			cells := candidateCells
			for i := range cells {
				cells[i].AssetID = prior.AppAssetID
			}
			evidence := "android_surface.json sha256=" + apkSHA
			frontierAdded, ledgerAdded, frontierCapped, err = t.as.IngestAndroidSurfaceCells(t.taskID, pkg, cells, evidence, candidateCellsCapped)
			if errors.Is(err, db.ErrAndroidAppNotInDeclaredScope) {
				frontierSeeded = false
				out["app_in_declared_scope"] = false
				out["frontier_skipped"] = "app package is not in the task's declared scope; add an app scope entry for " + pkg
			} else if err != nil {
				return actool.Errorf("ingest android frontier: " + err.Error()), nil
			} else {
				frontierSeeded = true
			}
			if frontierSeeded && candidateCellsCapped {
				frontierCapped = true
			}
		} else if len(candidateCells) > 0 {
			switch {
			case !coverageMode:
				out["frontier_skipped"] = "task is not in coverage mode"
			case !declared:
				out["frontier_skipped"] = "app package is not in the task's declared scope; add an app scope entry for " + pkg
			}
		}
		out["frontier_cells_added"] = frontierAdded
		out["ledger_entries_added"] = ledgerAdded
		out["frontier_capped"] = frontierCapped

		assetErrCount := 0
		frontierSeedErr := ""
		if endpointsNeedSync {
			rawAssets, _ := json.Marshal(map[string]any{"assets": endpointAssets})
			r, callErr := t.insertAssets().Call(ctx, rawAssets, nil)
			if callErr != nil || r.IsError {
				return r, callErr
			}
			var res struct {
				Results []json.RawMessage `json:"results"`
				Errors  []struct {
					Error string `json:"error"`
				} `json:"errors"`
				FrontierSeedError string `json:"frontier_seed_error"`
			}
			_ = json.Unmarshal([]byte(r.Flatten()), &res)
			out["assets_written"] = len(res.Results)
			assetErrCount = len(res.Errors)
			frontierSeedErr = res.FrontierSeedError
			if assetErrCount > 0 {
				var errs []string
				for _, e := range res.Errors[:min(assetErrCount, scanNotableMax)] {
					errs = append(errs, e.Error)
				}
				out["asset_errors"] = map[string]any{"count": assetErrCount, "first": errs}
			}
			if frontierSeedErr != "" {
				out["frontier_seed_error"] = frontierSeedErr
			}
		}
		if hasNetworkRiskClasses && endpointsOmitted {
			if err := t.as.MarkCoverageCandidatesOmitted(t.taskID); err != nil {
				return actool.Errorf("mark coverage candidates omitted: " + err.Error()), nil
			}
		}

		endpointsSynced := (endpointsHash == "" && prior.EndpointsSynced) || (endpointsNeedSync && assetErrCount == 0 && frontierSeedErr == "") || (endpointsHash != "" && prior.EndpointsSynced && prior.EndpointsHash == endpointsHash)
		factHash := prior.FrontierHash
		if frontierNeedsReconcile {
			factHash = androidFrontierHashForFact(frontierSeeded, frontierCapped, candidateHash)
		}
		shouldRecordReconcileFact := (frontierNeedsReconcile && factHash != "") || (endpointsNeedSync && endpointsSynced)
		if shouldRecordReconcileFact {
			reconcileDetail := map[string]any{
				"package": pkg, "apk_sha256": apkSHA, "actor": actor,
				"app_asset_id": prior.AppAssetID, "frontier_seeded": frontierSeeded,
				"exported_components": exportedComponents,
				"frontier_candidates": len(candidateCells),
				"hosts_in_scope":      prior.HostsInScope, "endpoints_in_scope": endpointsInScope,
				"endpoints_synced":         endpointsSynced,
				"hosts_third_party_intel":  prior.HostsThirdPartyIntel,
				"hosts_out_of_scope_intel": prior.HostsOutOfScopeIntel,
			}
			if endpointsSynced && endpointsHash != "" {
				reconcileDetail["endpoints_hash"] = endpointsHash
			}
			if factHash != "" {
				reconcileDetail["frontier_hash"] = factHash
			}
			if endpointsTruncated {
				reconcileDetail["endpoints_truncated"] = true
			}
			if endpointsOversized > 0 {
				reconcileDetail["endpoints_oversized"] = endpointsOversized
			}
			reconcileFact := []factItem{{
				Summary: fmt.Sprintf("%s %d exported components, %d frontier candidates, %d hosts classified",
					androidSurfaceIngestSummaryPrefix, exportedComponents, len(candidateCells),
					prior.HostsInScope+prior.HostsThirdPartyIntel+prior.HostsOutOfScopeIntel),
				Detail: androidQuotedJSON(reconcileDetail),
				Source: factSourceToolOutput,
			}}
			written, existing, factErrs, err := t.recordScanFacts(reconcileFact)
			if err != nil {
				return actool.Errorf("facts: " + err.Error()), nil
			}
			out["intel_facts_written"], out["intel_facts_existing"] = written, existing
			if len(factErrs) > 0 {
				out["fact_errors"] = factErrs
			}
		} else {
			out["intel_facts_written"] = 0
			out["intel_facts_existing"] = prior.HostsThirdPartyIntel + prior.HostsOutOfScopeIntel + 1
		}
		return jsonResult(out)
	}

	appName := strings.TrimSpace(surf.App.Label)
	if appName == "" {
		appName = pkg
	}
	if utf8.RuneCountInString(appName) > 200 {
		appName = string([]rune(appName)[:200])
	}
	appAssetID, err := t.as.UpsertApp(db.UpsertAppReq{
		Name:        appName,
		BundleID:    pkg,
		Description: "Android package " + pkg + " (APK sha256 " + apkSHA + ")",
		TaskID:      t.taskID,
	})
	if err != nil {
		return actool.Errorf("register app asset: " + err.Error()), nil
	}
	var sourceNodeID *int64
	if t.ownerNode > 0 {
		id := t.ownerNode
		sourceNodeID = &id
	}
	_ = t.as.SetTaskAssetSource(t.taskID, appAssetID, "agent",
		"registered via ingest_android_surface (APK sha256 "+apkSHA+")", sourceNodeID)
	t.writes.Assets++
	t.anchorOwner(appAssetID)
	if t.notify != nil {
		t.notify()
	}

	// Hosts: deduplicate by normalized host, classify by third_party and declared scope.
	type hostInfo struct {
		host       string
		thirdParty bool
		sources    []string
		sourceSet  map[string]bool
	}
	hostMap := map[string]*hostInfo{}
	for _, h := range surf.Hosts {
		norm := scanHost(h.Host)
		if norm == "" {
			continue
		}
		info := hostMap[norm]
		if info == nil {
			info = &hostInfo{host: norm, sourceSet: map[string]bool{}}
			hostMap[norm] = info
		}
		info.thirdParty = info.thirdParty || h.ThirdParty
		for _, raw := range h.Sources {
			if len(info.sources) >= androidIngestMaxHostSources {
				break
			}
			src := db.ClampCoverageField(db.NormalizeCoverageField(raw), androidIngestMaxSourceLen)
			if src == "" || info.sourceSet[src] {
				continue
			}
			info.sourceSet[src] = true
			info.sources = append(info.sources, src)
		}
	}
	hosts := make([]*hostInfo, 0, len(hostMap))
	for _, h := range hostMap {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].host < hosts[j].host })
	if len(hosts) > androidIngestMaxHosts {
		hosts = hosts[:androidIngestMaxHosts]
	}

	var assets []assetInputItem
	var facts []factItem
	inScopeHosts, thirdPartyHosts, outOfScopeHosts := 0, 0, 0
	for _, h := range hosts {
		detail := androidQuotedJSON(map[string]any{
			"package": pkg, "host": h.host, "third_party": h.thirdParty, "sources": h.sources,
		})
		if h.thirdParty {
			thirdPartyHosts++
			facts = append(facts, factItem{
				Summary: "android surface third-party SDK host: " + h.host + ", intel only, not in scope",
				Detail:  detail,
				Source:  factSourceThirdPartyIntel,
			})
			continue
		}
		inScope, seen := hostInScope[h.host]
		if !seen {
			inScope, err = t.as.HostInDeclaredScope(t.taskID, h.host)
			if err != nil {
				return actool.Errorf("host scope check: " + err.Error()), nil
			}
			hostInScope[h.host] = inScope
		}
		if !inScope {
			outOfScopeHosts++
			facts = append(facts, factItem{
				Summary: "android surface external host: " + h.host + ", outside declared scope, intel only",
				Detail:  detail,
				Source:  factSourceThirdPartyIntel,
			})
			continue
		}
		inScopeHosts++
		if ip := net.ParseIP(h.host); ip != nil {
			assets = append(assets, assetInputItem{Type: "ip", IP: h.host})
		} else {
			assets = append(assets, assetInputItem{Type: "subdomain", Domain: h.host})
		}
	}

	// Embedded http(s) URLs become endpoint assets on in-scope, non-third-party
	// backends. That makes the backend API part of the tested surface instead of
	// leaving the host as intel only.
	assets = append(assets, endpointAssets...)

	cells := candidateCells
	for i := range cells {
		cells[i].AssetID = appAssetID
	}

	out := map[string]any{
		"package":                  pkg,
		"app_asset_id":             appAssetID,
		"already_ingested":         false,
		"exported_components":      exportedComponents,
		"frontier_candidates":      len(cells),
		"app_in_declared_scope":    declared,
		"coverage_mode":            coverageMode,
		"hosts_in_scope":           inScopeHosts,
		"endpoints_in_scope":       endpointsInScope,
		"hosts_third_party_intel":  thirdPartyHosts,
		"hosts_out_of_scope_intel": outOfScopeHosts,
	}
	if endpointsTruncated {
		out["endpoints_truncated"] = true
	}
	if endpointsOversized > 0 {
		out["endpoints_oversized"] = endpointsOversized
	}
	frontierAdded, ledgerAdded, frontierCapped, frontierSeeded := 0, 0, false, false
	switch {
	case len(cells) == 0:
		// nothing to seed (no exported surface or risky config observed)
	case !coverageMode:
		out["frontier_skipped"] = "task is not in coverage mode"
	case !declared:
		out["frontier_skipped"] = "app package is not in the task's declared scope; add an app scope entry for " + pkg
	default:
		evidence := "android_surface.json sha256=" + apkSHA
		frontierAdded, ledgerAdded, frontierCapped, err = t.as.IngestAndroidSurfaceCells(t.taskID, pkg, cells, evidence, candidateCellsCapped)
		if errors.Is(err, db.ErrAndroidAppNotInDeclaredScope) {
			declared = false
			out["app_in_declared_scope"] = false
			out["frontier_skipped"] = "app package is not in the task's declared scope; add an app scope entry for " + pkg
		} else if err != nil {
			return actool.Errorf("ingest android frontier: " + err.Error()), nil
		} else {
			frontierSeeded = true
		}
	}
	if frontierSeeded && candidateCellsCapped {
		frontierCapped = true
	}
	out["frontier_cells_added"] = frontierAdded
	out["ledger_entries_added"] = ledgerAdded
	out["frontier_capped"] = frontierCapped

	assetErrCount := 0
	frontierSeedErr := ""
	if len(assets) > 0 {
		rawAssets, _ := json.Marshal(map[string]any{"assets": assets})
		r, err := t.insertAssets().Call(ctx, rawAssets, nil)
		if err != nil || r.IsError {
			return r, err
		}
		var res struct {
			Results []json.RawMessage `json:"results"`
			Errors  []struct {
				Error string `json:"error"`
			} `json:"errors"`
			FrontierSeedError string `json:"frontier_seed_error"`
		}
		_ = json.Unmarshal([]byte(r.Flatten()), &res)
		out["assets_written"] = len(res.Results)
		assetErrCount = len(res.Errors)
		frontierSeedErr = res.FrontierSeedError
		if assetErrCount > 0 {
			var errs []string
			for _, e := range res.Errors[:min(assetErrCount, scanNotableMax)] {
				errs = append(errs, e.Error)
			}
			out["asset_errors"] = map[string]any{"count": assetErrCount, "first": errs}
		}
		if frontierSeedErr != "" {
			out["frontier_seed_error"] = frontierSeedErr
		}
	}
	if hasNetworkRiskClasses && endpointsOmitted {
		if err := t.as.MarkCoverageCandidatesOmitted(t.taskID); err != nil {
			return actool.Errorf("mark coverage candidates omitted: " + err.Error()), nil
		}
	}
	endpointsSynced := assetErrCount == 0 && frontierSeedErr == ""
	factDetail := map[string]any{
		"package": pkg, "apk_sha256": apkSHA, "actor": actor,
		"app_asset_id": appAssetID, "frontier_seeded": frontierSeeded,
		"exported_components": exportedComponents,
		"frontier_candidates": len(cells),
		"hosts_in_scope":      inScopeHosts, "endpoints_in_scope": endpointsInScope,
		"endpoints_synced":         endpointsSynced,
		"hosts_third_party_intel":  thirdPartyHosts,
		"hosts_out_of_scope_intel": outOfScopeHosts,
	}
	if endpointsSynced && endpointsHash != "" {
		factDetail["endpoints_hash"] = endpointsHash
	}
	if endpointsTruncated {
		factDetail["endpoints_truncated"] = true
	}
	if endpointsOversized > 0 {
		factDetail["endpoints_oversized"] = endpointsOversized
	}
	if factHash := androidFrontierHashForFact(frontierSeeded, frontierCapped, candidateHash); factHash != "" {
		factDetail["frontier_hash"] = factHash
	}
	facts = append(facts, factItem{
		Summary: fmt.Sprintf("%s %d exported components, %d frontier candidates, %d hosts classified",
			androidSurfaceIngestSummaryPrefix, exportedComponents, len(cells), len(hosts)),
		Detail: androidQuotedJSON(factDetail),
		Source: factSourceToolOutput,
	})
	written, existing, factErrs, err := t.recordScanFacts(facts)
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}
	out["intel_facts_written"], out["intel_facts_existing"] = written, existing
	if len(factErrs) > 0 {
		out["fact_errors"] = factErrs
	}
	return jsonResult(out)
}
