package agent

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	// scoutStartRe matches a direction that starts with reconnaissance.
	scoutStartRe = regexp.MustCompile(`^\W*(?:(?:perform|run|do|conduct|start|continue|complete|finish|a|an|the|and|with|initial|quick|light|broad|wide|full|further|active|passive|passively|unauthenticated|external|surface|basic|general) )*` +
		`(?:recon(?:naissance)?\b|enumerat|fingerprint|crawl|spider|inventory\b|map(?:ping)?\b|survey\b|discover|` +
		`(?:port|service|host|network|subdomain|dns|content|directory|route|endpoint|technology|asset)[ -](?:scan|sweep|discovery|enumeration|mapping|inventory|fingerprint)|` +
		`(?:scan|identify|list|collect|catalog|catalogue|gather) (?:[\w./:-]+ ){0,6}(?:ports|services|hosts|subdomains|technologies|versions|endpoints|routes|directories|pages|assets|javascript|entry points|attack surface)\b)`)

	// scoutOtherRe matches a word of any other work. One is enough: the direction is then
	// more than reconnaissance, or it is not clear that it is not.
	scoutOtherRe = regexp.MustCompile(`\b(?:exploit|payload|inject|bypass|circumvent|evad|verif|confirm|prov(?:e|ing)\b|proof|validat|reproduc|retest|poc\b|pwn|attack|abus|test|try\b|attempt|check|vulnerab|weak|flaw|bug|cve\b|hypothes|finding|capabilit|` +
		`chain|escalat|privileg|pivot|lateral|tunnel|flags?\b|goal|takeover|take over|hijack|forg|craft|tamper|manipulat|modif|chang|spoof|smuggl|desync|rac(?:e|ing)\b|fuzz|brute|spray|crack|shell|execut|command|root\b|admin|` +
		`log[- ]?in|log[- ]?out|log[- ]?on|log[- ]?off|sign[- ]?in|sign[- ]?out|sign[- ]?up|auth|session|cookie|jwt|token|oauth|credential|password|passwd|secret|keys?\b|api ?key|users?\b|username|accounts?\b|e?mails?\b|identit|tenant|objects?\b|ids?\b|roles?\b|permission|access control|` +
		`mutat|(?:post|put|patch)\s+(?:to\b|/)|(?:send|issue|make)\s+(?:a\s+|an\s+)?(?:post|put|patch)\b|(?:post|put|patch)\s+requests?\b|posting\b|` +
		`upload|overwrit|writ(?:e|ing)\b|creat|delet|registr|register|submit|extract|dump|leak|exfil|steal|sensitive|disclos|decrypt|decompil|revers|binar|then use|use it|use them)`)

	// scoutURLAuthorityRe matches the scheme and full authority (including optional
	// userinfo@) of an explicit HTTP(S) URL, stopping before prose and Markdown delimiters.
	scoutURLAuthorityRe = regexp.MustCompile(`https?://[^\s/?#"'<>(),;\x60\x{2013}\x{2014}]+`)

	// scoutHostRe matches a bare dotted hostname (optionally with port).
	scoutHostRe = regexp.MustCompile(`[\w-]+(?:\.[\w-]+)+(?::\d+)?`)

	// scoutExtraFileExts supplements nonHostFileExtensions with additional script and
	// artifact extensions so filenames like exploit.pl or token.jwt are not treated as hosts.
	scoutExtraFileExts = map[string]bool{
		"pl": true, "pm": true, "rs": true, "lua": true, "cgi": true, "elf": true,
		"poc": true, "jwt": true, "pcap": true, "pcapng": true, "har": true,
		"class": true, "out": true, "vbs": true, "cmd": true, "msi": true,
		"deb": true, "rpm": true, "ovpn": true, "pfx": true, "jks": true,
	}

	// scoutPayloadKeys are the fields of an intent that belong to a chain, a hypothesis or
	// a mutation.
	scoutPayloadKeys = []string{"gains", "consumes", "hypothesis_id", "wait_for_lease", "gate_constant_shadow_warning"}
)

func isScoutFileExt(host string) bool {
	if i := strings.LastIndexByte(host, '.'); i >= 0 {
		ext := host[i+1:]
		return nonHostFileExtensions[ext] || scoutExtraFileExts[ext]
	}
	return false
}

// stripScoutTargetHosts removes identified target hosts (URL authorities, payload host
// fields, or the first schemeless host when no URL is present) without stripping dotted
// filenames such as exploit.py. hasCredURL is true when any HTTP(S) URL authority
// contains userinfo credentials (e.g. http://user:pass@host/).
func stripScoutTargetHosts(p map[string]any, text string) (cleaned string, hasCredURL bool) {
	hosts := map[string]bool{}
	if h := extractFactHost(p, ""); h != "" {
		hosts[h] = true
	}
	foundURL := false
	cleaned = scoutURLAuthorityRe.ReplaceAllStringFunc(text, func(tok string) string {
		foundURL = true
		trimmed := strings.TrimRight(tok, ".:")
		suffix := tok[len(trimmed):]
		schemeEnd := strings.Index(trimmed, "://")
		authority := trimmed[schemeEnd+3:]
		if strings.Contains(authority, "@") {
			hasCredURL = true
			return tok
		}
		if u, err := url.Parse(trimmed); err == nil {
			if u.User != nil {
				hasCredURL = true
				return tok
			}
			if h := strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")); h != "" {
				hosts[h] = true
				return " " + suffix
			}
		}
		return tok
	})
	if hasCredURL {
		return cleaned, true
	}
	if !foundURL {
		for _, raw := range strings.Fields(cleaned) {
			tok := strings.TrimRight(trimHostToken(raw), ":")
			if h := parseSchemelessHostToken(tok); h != "" && !isScoutFileExt(h) {
				hosts[h] = true
				break
			}
		}
	}
	if len(hosts) == 0 {
		return cleaned, false
	}
	return scoutHostRe.ReplaceAllStringFunc(cleaned, func(tok string) string {
		bare := tok
		if h, _, err := net.SplitHostPort(tok); err == nil {
			bare = h
		}
		if hosts[strings.TrimSuffix(bare, ".")] {
			return " "
		}
		return tok
	}), false
}

// ScoutIntent reports whether an intent of the planner is plain reconnaissance, so that a
// small model can do it. Whatever is not clear is no reconnaissance: exploitation, a step
// of a chain, a verification, a tournament branch, a direction of the operator.
func ScoutIntent(intent *db.Node) bool {
	if intent == nil || intent.Origin != "planner" {
		return false
	}
	var p map[string]any
	if json.Unmarshal(intent.Payload, &p) != nil {
		return false
	}
	for _, key := range scoutPayloadKeys {
		if _, ok := p[key]; ok {
			return false
		}
	}
	summary, _ := p["summary"].(string)
	text := strings.Join(strings.Fields(strings.ToLower(summary)), " ")
	if !scoutStartRe.MatchString(text) {
		return false
	}
	hostless, hasCredURL := stripScoutTargetHosts(p, text)
	if hasCredURL {
		return false
	}
	if family := extractIntentVector(p, hostless); family != "" && family != "recon" {
		return false
	}
	return !scoutOtherRe.MatchString(strings.ReplaceAll(hostless, "attack surface", ""))
}
