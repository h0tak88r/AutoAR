package api

// MCP run_scan types. Besides the three sweep launchers (discover, ports,
// nuclei), every per-target module rides the dashboard's own /scan/* handler,
// invoked in-process as the "mcp" actor, so an MCP launch gets exactly the
// validation (badTarget, required fields) and tracking a dashboard launch gets.
//
// Only safe options pass through. Deliberately NOT exposed: ffuf wordlist (a
// server file path), zerodays dos_test / wp2shell SQLi confirm / mongodb_host
// (DoS, intrusive, arbitrary host), firebase aggressive (write tests), custom
// resolvers and headers.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
)

// mcpScanActor is the initiator recorded for scans an admin MCP token
// launches; mcpMemberScanActor for a member token's (shown as who started
// the scan).
const (
	mcpScanActor       = "mcp"
	mcpMemberScanActor = "mcp-member"
)

type mcpScanType struct {
	handler gin.HandlerFunc
	field   string         // ScanRequest key the target goes in; "url|domain" picks by scheme
	fixed   map[string]any // constant request fields (dns_type, …)
	opts    []string       // run_scan args passed through: skip_ffuf, mode, cves, region
	takes   string         // what the target is (default "domain")
	help    string         // what the scan does, for the tool description
}

// mcpSweepTypes are launched by their own launchers (see mcpLaunchScan).
var mcpSweepTypes = map[string]string{
	"discover": "root domain: subdomains, live hosts, tech",
	"ports":    "root domain (blank + corpus=true: every live host of every program)",
	"nuclei":   "needs template: runs it on hosts=<product,…> fingerprint matches (minutes) or on every live host; for ONE host or domain with the built-in templates use nuclei_target",
}

var mcpScanTypes = map[string]mcpScanType{
	"domain_run":      {handler: scanDomainRun, field: "domain", opts: []string{"skip_ffuf"}, help: "full domain workflow"},
	"subdomain_run":   {handler: scanSubdomainRun, field: "subdomain", opts: []string{"skip_ffuf"}, takes: "host", help: "full workflow on one host"},
	"recon":           {handler: scanRecon, field: "domain", help: "asset discovery"},
	"subdomains":      {handler: scanSubdomains, field: "domain", help: "subdomain enumeration"},
	"livehosts":       {handler: scanLivehosts, field: "domain", help: "live host probe"},
	"cnames":          {handler: scanCnames, field: "domain", help: "CNAME records"},
	"tech":            {handler: scanTech, field: "domain", help: "tech detection"},
	"urls":            {handler: scanURLs, field: "domain", help: "URL collection"},
	"clientside":      {handler: scanJS, field: "domain", takes: "root domain (every subdomain) or one host (that app only)", help: "client-side scan — JS secrets + DOM XSS / postMessage / open-redirect / prototype-pollution sink candidates; read them with clientside_results"},
	"js":              {handler: scanJS, field: "domain", takes: "domain or host", help: "old name of clientside"},
	"js_endpoints":    {handler: scanJSEndpoints, field: "domain", help: "endpoints from JS"},
	"gf":              {handler: scanGF, field: "domain", help: "GF pattern candidates"},
	"reflection":      {handler: scanReflection, field: "domain", help: "reflected parameters"},
	"backup":          {handler: scanBackup, field: "domain", help: "backup file discovery"},
	"misconfig":       {handler: scanMisconfig, field: "domain", help: "cloud/SaaS misconfig"},
	"zerodays":        {handler: scanZerodays, field: "domain", opts: []string{"cves"}, help: "zero-day checks; cves may add folded verifiers CVE-2026-82531 (smarty), CVE-2026-102489 (zammad), CVE-2026-109618/109619 (php2shell) — blank domain allowed when only verifiers are selected (corpus-wide)"},
	"asr":             {handler: scanASR, field: "domain", opts: []string{"mode"}, help: "attack-surface recon, mode 1-5"},
	"dns_takeover":    {handler: scanDNSTakeover, field: "domain", help: "subdomain takeover"},
	"dns_dangling_ip": {handler: scanDNS, field: "domain", fixed: map[string]any{"dns_type": "dangling-ip"}, help: "dangling A records"},
	"dns_cf1016":      {handler: scanDNSCF1016, field: "domain", help: "Cloudflare 1016 dangling DNS"},
	"firebase":        {handler: scanFirebase, field: "domain", help: "Firebase exposure, read-only"},
	"mcp_discovery":   {handler: scanMCPDiscovery, field: "domain", help: "exposed MCP servers"},
	"csp_gadget":      {handler: scanCSPGadget, field: "domain", opts: []string{"corpus"}, takes: "root domain, host or URL (blank + corpus=true: every live host of every program)", help: "read-only sweep for the Mermaid + jquery-ujs + CSP-JSONP stored-XSS chain: CSP script-src parsing, JSONP gadget hosts the CSP allows (each probed once with a benign callback), Mermaid / jquery-ujs / script-gadget framework detection; hosts ranked top/high/medium/low with evidence and a hunt_hint — candidates for manual testing with your test_accounts, not findings; read them with scan_results"},
	"swagger":         {handler: scanSwagger, field: "url", opts: []string{"urls", "changes", "webhook"}, takes: "address of a Swagger/OpenAPI document (JSON or YAML) or of the page that shows it; several in urls", help: "reads the document, builds a fitting request for every endpoint and sends it WITHOUT a login; endpoints that answer with data are hits (told on Discord or to webhook), those with a severity from low up become findings. Only GET/HEAD/OPTIONS unless changes=true. Every endpoint tested, with its status: scan_results what=file file=swagger-endpoints.json"},
	"s3":              {handler: scanS3, field: "domain", opts: []string{"region"}, help: "S3 bucket enum + scan"},
	"s3_bucket":       {handler: scanS3, field: "bucket", opts: []string{"region"}, takes: "bucket name or S3 URL", help: "one bucket"},
	"github":          {handler: scanGitHub, field: "repo", takes: "owner/repo", help: "secrets in one repo"},
	"github_org":      {handler: scanGitHubOrg, field: "domain", takes: "GitHub org", help: "secrets across an org"},
	"docker":          {handler: scanDocker, field: "domain", opts: []string{"namespaces", "no_verify"}, takes: "root domain or namespace", help: "Docker exposure: the company's public container images on Docker Hub, GHCR and Quay (namespace guesses + search, rated by link to the domain), risky build steps (COPY id_rsa, ENV *_TOKEN=…), TruffleHog over layers, and open registries / Docker Engine API / Harbor / Portainer on its hosts; namespaces=[...] adds namespaces you know are theirs (acme = Docker Hub, ghcr.io/acme, quay.io/acme)"},
	"ffuf":            {handler: scanFFuf, field: "target", opts: []string{"threads", "recursion", "bypass_403"}, takes: "URL", help: "content fuzzing"},
	"nuclei_target":   {handler: scanNuclei, field: "url|domain", opts: []string{"mode"}, takes: "domain or URL", help: "nuclei on one target, mode full|cves|panels|default-logins|vulnerabilities"},
}

func (t mcpScanType) target() string {
	if t.takes == "" {
		return "domain"
	}
	return t.takes
}

// mcpScanTypeNames lists every run_scan type, sweeps first.
func mcpScanTypeNames() []string {
	names := []string{"discover", "ports", "nuclei"}
	rest := make([]string, 0, len(mcpScanTypes))
	for k := range mcpScanTypes {
		rest = append(rest, k)
	}
	sort.Strings(rest)
	return append(names, rest...)
}

// mcpScanTypeHelp renders "type (target)" lines for the tool description.
func mcpScanTypeHelp() string {
	var b strings.Builder
	for _, n := range mcpScanTypeNames() {
		help := mcpSweepTypes[n]
		if t, ok := mcpScanTypes[n]; ok {
			help = t.target() + ": " + t.help
		}
		fmt.Fprintf(&b, "%s (%s); ", n, help)
	}
	return strings.TrimSuffix(b.String(), "; ")
}

// normalizeMCPScanType accepts the dashboard's route spellings too
// (dns-takeover, js-endpoints, mcp-discovery, …).
func normalizeMCPScanType(typ string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(typ)), "-", "_")
}

// mcpNamespaces reads run_scan's namespaces arg: an array or a comma list.
func mcpNamespaces(v any) ([]string, error) {
	var raw []string
	switch x := v.(type) {
	case string:
		raw = strings.Split(x, ",")
	case []any:
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("namespaces must be strings")
			}
			raw = append(raw, s)
		}
	default:
		return nil, fmt.Errorf("namespaces must be an array of namespaces (acme, ghcr.io/acme, quay.io/acme)")
	}
	return parseDockerNamespaces(strings.Join(raw, ","))
}

var (
	mcpRegionRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	mcpCVERe    = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,7}$`)
)

// mcpScanBody builds the /scan/* request body from run_scan arguments.
func mcpScanBody(t mcpScanType, target string, args map[string]any) (map[string]any, error) {
	body := map[string]any{}
	for k, v := range t.fixed {
		body[k] = v
	}
	field := t.field
	if field == "url|domain" {
		field = "domain"
		if l := strings.ToLower(target); strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
			field = "url"
		}
	}
	body[field] = target
	for _, k := range t.opts {
		v, ok := args[k]
		if !ok || v == nil {
			continue
		}
		switch k {
		case "corpus":
			b, ok := v.(bool)
			if !ok {
				return nil, fmt.Errorf("corpus must be true or false")
			}
			if b {
				if strings.TrimSpace(target) != "" {
					return nil, fmt.Errorf("give a target or corpus=true, not both")
				}
				body["all"] = true
			}
		case "skip_ffuf", "no_verify", "recursion", "bypass_403", "changes":
			b, ok := v.(bool)
			if !ok {
				return nil, fmt.Errorf("%s must be true or false", k)
			}
			body[k] = b
		case "threads":
			if n := argInt(args, k, 0); n > 0 {
				body[k] = n
			}
		case "mode":
			switch m := v.(type) {
			case string:
				if m = strings.TrimSpace(m); m != "" {
					body[k] = m
				}
			case float64: // asr takes 1-5; JSON numbers arrive as float64
				body[k] = fmt.Sprintf("%d", int(m))
			default:
				return nil, fmt.Errorf("mode must be a string")
			}
		case "region":
			s, _ := v.(string)
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			if !mcpRegionRe.MatchString(s) {
				return nil, fmt.Errorf("region must look like us-east-1")
			}
			body[k] = s
		case "webhook":
			if s := argStr(args, k); s != "" {
				body[k] = s
			}
		case "urls":
			list, ok := v.([]any)
			if s, is := v.(string); is {
				list, ok = []any{s}, true
			}
			urls := make([]string, 0, len(list))
			for _, x := range list {
				s, is := x.(string)
				ok = ok && is
				urls = append(urls, s)
			}
			if !ok {
				return nil, fmt.Errorf("urls must be an array of addresses")
			}
			if len(urls) > 0 {
				urls, err := swaggerURLs(append([]string{target}, urls...))
				if err != nil {
					return nil, err
				}
				delete(body, field)
				body[k] = urls
			}
		case "namespaces":
			list, err := mcpNamespaces(v)
			if err != nil {
				return nil, err
			}
			if len(list) > 0 {
				body[k] = strings.Join(list, ",")
			}
		case "cves":
			list, ok := v.([]any)
			if !ok {
				return nil, fmt.Errorf("cves must be an array of CVE IDs")
			}
			if len(list) > 50 {
				return nil, fmt.Errorf("at most 50 cves")
			}
			cves := make([]string, 0, len(list))
			for _, x := range list {
				s, _ := x.(string)
				if s = strings.TrimSpace(s); !mcpCVERe.MatchString(s) {
					return nil, fmt.Errorf("invalid CVE ID %q", s)
				}
				cves = append(cves, strings.ToUpper(s))
			}
			if len(cves) > 0 {
				body[k] = cves
			}
		}
	}
	return body, nil
}

// mcpLaunchTargeted is a seam over launchTargetedNuclei for tests.
var mcpLaunchTargeted = launchTargetedNuclei

// mcpCVEsVerifierOnly reports whether run_scan's cves arg is non-empty and names
// only folded zerodays verifiers (no core React2Shell/MongoDB/wp2shell CVE) —
// the one case where a zerodays run may omit a target and sweep the corpus.
func mcpCVEsVerifierOnly(args map[string]any) bool {
	list, ok := args["cves"].([]any)
	if !ok || len(list) == 0 {
		return false
	}
	verifier := map[string]bool{cveSmarty: true, cveZammad: true, cvePhp2Shell1: true, cvePhp2Shell2: true}
	for _, x := range list {
		s, _ := x.(string)
		if !verifier[strings.ToUpper(strings.TrimSpace(s))] {
			return false
		}
	}
	return true
}

// mcpLaunchScan starts a whitelisted run_scan type for an MCP token of the
// given role and returns its scan id.
func mcpLaunchScan(role, typ, target, template, name string, args map[string]any) (string, string, error) {
	if normalizeMCPScanType(typ) == scanTypePipeline {
		return mcpLaunchPipeline(role, target, template, name, args)
	}
	return launchScanByType(mcpActorOf(role), typ, target, template, name, args)
}

// launchScanByType starts any run_scan type as actor (mcp, scope-autopilot …).
func launchScanByType(actor, typ, target, template, name string, args map[string]any) (string, string, error) {
	launch, err := planScanByType(typ, target, template, args)
	if err != nil {
		return "", "", err
	}
	return launch(actor, name)
}

// scanLaunch starts a planned scan and returns its scan id and a message.
type scanLaunch func(actor, name string) (scanID, msg string, err error)

// planScanByType checks the arguments of a run_scan type and returns what
// starts it, now or later (a schedule).
func planScanByType(typ, target, template string, args map[string]any) (scanLaunch, error) {
	typ = normalizeMCPScanType(typ)
	webhook, err := webhookOfArgs(typ, template, args)
	if err != nil {
		return nil, err
	}
	switch typ {
	case "discover":
		if target == "" {
			return nil, fmt.Errorf("discover needs a root domain in target")
		}
		return func(actor, name string) (string, string, error) { return launchAssetDiscovery(target, name, actor) }, nil
	case "ports":
		// A blank target scans every live host of every program. An agent once
		// launched that with a description saying "one program only" and it
		// port-scanned other programs' hosts, so the whole-corpus run needs an
		// explicit corpus=true; a root domain in target stays in scope.
		if strings.TrimSpace(target) == "" {
			if c, _ := args["corpus"].(bool); !c {
				return nil, fmt.Errorf("ports with a blank target scans EVERY live host of EVERY program (no scope filter); " +
					"give one in-scope root domain in target, or set corpus=true to confirm a whole-corpus scan")
			}
		}
		return func(actor, name string) (string, string, error) { return launchPortSurface(target, name, actor) }, nil
	case "nuclei":
		return planTemplateScan(target, template, webhook, args)
	}
	t, ok := mcpScanTypes[typ]
	if !ok {
		return nil, fmt.Errorf("unknown scan type %q — use one of: %s", typ, strings.Join(mcpScanTypeNames(), ", "))
	}
	if target == "" {
		// zerodays may run its folded verifiers (smarty/zammad/php2shell)
		// corpus-wide with no target, and csp_gadget sweeps every live host
		// with an explicit corpus=true; swagger can have its addresses in urls;
		// every other handler type needs one.
		corpus, _ := args["corpus"].(bool)
		if !(typ == "zerodays" && mcpCVEsVerifierOnly(args)) && !(typ == "csp_gadget" && corpus) && !(typ == swaggerScan && args["urls"] != nil) {
			return nil, fmt.Errorf("%s needs a target (%s)", typ, t.target())
		}
	}
	body, err := mcpScanBody(t, target, args)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return func(actor, _ string) (string, string, error) {
		return invokeScanHandler(t.handler, raw, actor, &pendingLaunch{kind: scanLaunchKindMCP, name: typ, body: string(raw)}, "")
	}, nil
}

// planTemplateScan is planScanByType for type=nuclei: one template on the
// hosts it names, on those its tags match, or on every live host.
func planTemplateScan(target, template, webhook string, args map[string]any) (scanLaunch, error) {
	hosts, _ := args["hosts"].(string)
	targeted, _ := args["targeted"].(bool)
	if strings.TrimSpace(template) == "" {
		if target != "" {
			// One host or domain with the built-in templates is nuclei_target.
			return planScanByType("nuclei_target", target, "", args)
		}
		return nil, fmt.Errorf("nuclei needs a template (path/ID or raw YAML) to run on hosts=<product,…> or the whole corpus; " +
			"for one host or domain with the built-in templates use type=nuclei_target with target and mode full|cves|panels|default-logins|vulnerabilities")
	}
	if target != "" && strings.TrimSpace(hosts) == "" && !targeted {
		// target used to be ignored here, turning a one-host request into a
		// corpus-wide sweep.
		return nil, fmt.Errorf("type=nuclei with a template runs on fingerprint-matched hosts (hosts=<product,…> or targeted=true) or the whole corpus, not on one target; " +
			"drop target for a corpus sweep, or use type=nuclei_target (built-in templates, mode full|cves|panels|default-logins|vulnerabilities) for one host")
	}
	if strings.TrimSpace(hosts) != "" {
		maxHosts := 0
		if f, ok := args["max_hosts"].(float64); ok {
			maxHosts = int(f)
		}
		return func(actor, name string) (string, string, error) {
			return mcpLaunchTargeted(template, hosts, maxHosts, name, actor, webhook)
		}, nil
	}
	queue, _ := args["queue"].(bool)
	return func(actor, name string) (string, string, error) {
		// Auto-target by the template's own tech tags runs alongside a full
		// sweep, not behind it, so only the full one looks for another.
		if !targeted && !queue {
			if busy := globalNucleiSweepBusy(); busy != "" {
				return "", "", fmt.Errorf("a full-corpus sweep is already running or queued (%s), so this one would wait hours — "+
					"pass hosts=<product,…> for a targeted pass on fingerprinted hosts (minutes), or targeted=true to auto-target by the template's tags, or queue=true to wait in line", busy)
			}
		}
		return launchGlobalNuclei(template, name, actor, targeted, webhook)
	}, nil
}
