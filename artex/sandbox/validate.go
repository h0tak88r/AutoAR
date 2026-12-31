package sandbox

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

var (
	// A scope domain: labels of letters, digits, '-' or '_', optionally "*." first.
	// Used as fallback for non-ASCII Unicode domains; ASCII domains use a zero-alloc fast path.
	scopeDomainRE = regexp.MustCompile(`^(\*\.)?[\p{L}\p{N}_-]+(\.[\p{L}\p{N}_-]+)*\.?$`)
)

func isValidTaskID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	c0 := id[0]
	if !(c0 >= 'a' && c0 <= 'z' || c0 >= 'A' && c0 <= 'Z' || c0 >= '0' && c0 <= '9') {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
		if c == '.' && id[i-1] == '.' {
			return false
		}
	}
	return true
}

func isValidEnvName(k string) bool {
	if len(k) == 0 || len(k) > 128 {
		return false
	}
	c0 := k[0]
	if !(c0 >= 'A' && c0 <= 'Z' || c0 >= 'a' && c0 <= 'z' || c0 == '_') {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func toUpperFast(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 0x80 {
			return strings.ToUpper(s)
		}
	}
	return s
}

// MaxScopeEntries caps scope_domains and scope_cidrs (each) in one request, and
// MaxScopeBytes their comma-joined length: the egress proxy gets each list as one
// environment string, which Linux limits to 128 KiB.
const (
	MaxScopeEntries = 8192
	MaxScopeBytes   = 120 << 10
)

// ValidateTaskID verifies a task ID is safe for Docker names, labels, and workspace paths.
func ValidateTaskID(id string) error {
	id = strings.TrimSpace(id)
	if !isValidTaskID(id) {
		return fmt.Errorf("%w: invalid task id %q", ErrBadRequest, id)
	}
	return nil
}

func isValidHexToken(s string) bool {
	if len(s) < 16 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ValidateExecID verifies an exec_id token is 16 to 64 lowercase hex characters.
func ValidateExecID(id string) error {
	if !isValidHexToken(id) {
		return fmt.Errorf("%w: exec_id must be 16 to 64 lowercase hex characters", ErrBadRequest)
	}
	return nil
}

// IsForbiddenEnvName reports whether name matches any forbidden secret/cloud/DB pattern
// pinned in CONTRACT.md §3: ARTEX_*, *_KEY, *_TOKEN, *_PASSWORD, *_SECRET, PG*, AWS_*, GCP_*, AZURE_*.
func IsForbiddenEnvName(name string) bool {
	u := toUpperFast(strings.TrimSpace(name))
	if u == "" {
		return true
	}
	if strings.HasPrefix(u, "ARTEX_") || strings.HasPrefix(u, "PG") ||
		strings.HasPrefix(u, "AWS_") || strings.HasPrefix(u, "GCP_") || strings.HasPrefix(u, "AZURE_") {
		return true
	}
	return strings.HasSuffix(u, "_KEY") || strings.HasSuffix(u, "_TOKEN") ||
		strings.HasSuffix(u, "_PASSWORD") || strings.HasSuffix(u, "_SECRET")
}

// isReservedEnvName reports whether name is set by the worker itself (proxy
// routing, TLS trust, PATH, where Python reads bytecode) or makes a shell, the
// loader or Python run code the command did not ask for (LD_*, BASH_ENV, ENV,
// GCONV_PATH, PYTHONPATH). A request may not set these in either backend: the
// panel's own proxy and CA variables name panel paths that do not exist in the
// worker, and with the recorder sidecar on the worker's TLS trust must stay the
// recorder's (#946).
func isReservedEnvName(name string) bool {
	u := toUpperFast(name)
	switch u {
	case "PATH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "WGETRC",
		"PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE",
		"BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "IFS", "PROMPT_COMMAND",
		"GCONV_PATH", "GLIBC_TUNABLES", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
		"NODE_OPTIONS", "PERL5OPT", "PERL5LIB", "RUBYOPT", "JAVA_TOOL_OPTIONS",
		"GIT_SSH_COMMAND", "GIT_CONFIG_PARAMETERS":
		return true
	}
	return strings.HasPrefix(u, "LD_")
}

// ValidateEnv rejects forbidden or reserved variable names, invalid names, NUL bytes, or values > 8192 bytes.
// Per CONTRACT.md §3 this is always a 400 validation error, never a silent drop.
func ValidateEnv(env map[string]string) error {
	return validateEnv(env, false)
}

// ValidateProfileEnv validates the environment of an administrator-owned MCP
// profile. It is ValidateEnv except that WGETRC is allowed: the capture
// restriction that makes WGETRC reserved applies to task exec requests, while a
// profile may legitimately configure its own MCP server. Rejecting it here would
// make an existing profiles file fail to load as a whole.
func ValidateProfileEnv(env map[string]string) error {
	return validateEnv(env, true)
}

func validateEnv(env map[string]string, allowWgetRC bool) error {
	for k, v := range env {
		if !isValidEnvName(k) {
			return fmt.Errorf("%w: invalid env variable name %q", ErrBadRequest, k)
		}
		reserved := isReservedEnvName(k)
		if allowWgetRC && strings.EqualFold(k, captureWgetRCEnv) {
			reserved = false
		}
		if IsForbiddenEnvName(k) || reserved {
			return fmt.Errorf("%w: forbidden env variable %q", ErrBadRequest, k)
		}
		if len(v) > MaxEnvValueBytes {
			return fmt.Errorf("%w: env variable %q exceeds %d bytes", ErrBadRequest, k, MaxEnvValueBytes)
		}
		if strings.IndexByte(v, 0) >= 0 {
			return fmt.Errorf("%w: env variable %q contains NUL byte", ErrBadRequest, k)
		}
	}
	return nil
}

// FilterPanelEnv strips forbidden variables from an ambient/session env slice before
// sending additive env vars from the panel to the runner (the runner still validates strictly).
func FilterPanelEnv(kvs []string) map[string]string {
	out := make(map[string]string)
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !isValidEnvName(k) || IsForbiddenEnvName(k) || isReservedEnvName(k) || len(v) > MaxEnvValueBytes || strings.IndexByte(v, 0) >= 0 {
			continue
		}
		// Never override worker home variables from panel process env.
		switch toUpperFast(k) {
		case "HOME", "XDG_CACHE_HOME":
			continue
		}
		out[k] = v
	}
	return out
}

// ValidateExecRequest validates and normalizes an ExecRequest in place.
func ValidateExecRequest(req *ExecRequest) error {
	if req == nil {
		return fmt.Errorf("%w: missing request body", ErrBadRequest)
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return fmt.Errorf("%w: argv must be non-empty", ErrBadRequest)
	}
	if req.ExecID != "" {
		if err := ValidateExecID(req.ExecID); err != nil {
			return err
		}
	}
	for i, arg := range req.Argv {
		if strings.ContainsRune(arg, 0) {
			return fmt.Errorf("%w: argv[%d] contains NUL byte", ErrBadRequest, i)
		}
	}
	profile, err := NormalizeWorkerMemoryProfile(string(req.WorkerMemoryProfile))
	if err != nil {
		return err
	}
	req.WorkerMemoryProfile = profile
	if req.TimeoutMS < 0 || req.TimeoutMS > MaxTimeoutMS {
		return fmt.Errorf("%w: timeout_ms must be between 0 and %d", ErrBadRequest, MaxTimeoutMS)
	}
	if req.TimeoutMS == 0 {
		req.TimeoutMS = DefaultTimeoutMS
	}
	if strings.TrimSpace(req.Workdir) == "" {
		req.Workdir = "/workspace"
	} else {
		clean := path.Clean(req.Workdir)
		if clean != "/workspace" && !strings.HasPrefix(clean, "/workspace/") {
			return fmt.Errorf("%w: workdir must stay inside /workspace (got %q)", ErrBadRequest, req.Workdir)
		}
		req.Workdir = clean
	}
	if len(req.PathGrants) > MaxPathGrants {
		return fmt.Errorf("%w: more than %d path grants", ErrBadRequest, MaxPathGrants)
	}
	seenGrant := map[string]bool{}
	kept := req.PathGrants[:0:0]
	for _, g := range req.PathGrants {
		rule, err := g.LandlockRule()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBadRequest, err)
		}
		g.Path = rule.Path
		key := g.Path + "\x00" + g.Access
		if seenGrant[key] {
			continue
		}
		seenGrant[key] = true
		kept = append(kept, g)
	}
	req.PathGrants = kept
	if len(req.ScopeDomains) > MaxScopeEntries || len(req.ScopeCIDRs) > MaxScopeEntries {
		return fmt.Errorf("%w: more than %d scope entries", ErrBadRequest, MaxScopeEntries)
	}
	var d1, d2 []string
	req.ScopeDomains, d1 = filterScope(req.ScopeDomains, canonScopeDomain)
	req.ScopeCIDRs, d2 = filterScope(req.ScopeCIDRs, canonScopeCIDR)
	req.droppedScope = append(d1, d2...)
	if joinedLen(req.ScopeDomains) > MaxScopeBytes || joinedLen(req.ScopeCIDRs) > MaxScopeBytes {
		return fmt.Errorf("%w: scope lists longer than %d bytes", ErrBadRequest, MaxScopeBytes)
	}
	if len(req.DenyRules) > MaxDenyRules {
		return fmt.Errorf("%w: at most %d deny rules are allowed (got %d)", ErrBadRequest, MaxDenyRules, len(req.DenyRules))
	}
	for i, r := range req.DenyRules {
		// Same parser the policy builds from, so a request cannot pass the door
		// with a rule SetDeny would refuse (unknown kind, bad IP/CIDR syntax, a
		// pattern no host name can contain). Failing here keeps that error
		// attributed to the caller instead of surfacing as a runner failure.
		if _, err := parseDenyRule(r); err != nil {
			return fmt.Errorf("%w: deny_rules[%d]: %v", ErrBadRequest, i, err)
		}
	}
	if len(req.DenyRules) > 0 {
		req.DenyRules = fitDenyEnv(req.DenyRules)
		raw, err := json.Marshal(req.DenyRules)
		if err != nil {
			return fmt.Errorf("%w: deny_rules could not be serialized: %v", ErrBadRequest, err)
		}
		if n := len("ARTEX_DENY_RULES=") + len(raw); n > MaxDenyEnvBytes {
			return fmt.Errorf("%w: deny_rules serialize to %d bytes; ARTEX_DENY_RULES must stay below %d bytes (Linux MAX_ARG_STRLEN)", ErrBadRequest, n, MaxDenyEnvBytes)
		}
	}
	if err := validateCapture(req.Capture); err != nil {
		return err
	}
	if req.Tunnels != nil {
		tunnels, err := ValidateTunnels(*req.Tunnels)
		if err != nil {
			return err
		}
		req.Tunnels = &tunnels
	}
	return ValidateEnv(req.Env)
}

// filterScope keeps the canonical form of each entry canon accepts and returns
// the dropped ones. Backends join scope entries with commas into the egress
// proxy's environment, so only the canonical form (which never holds a comma,
// space or IPv6 zone) is passed on, and an invalid entry is dropped whole,
// never split. The panel builds scope from free-text fields, so one odd entry
// must not fail every command: a narrower scope fails closed at the
// deny-by-default proxy.
func filterScope(entries []string, canon func(string) (string, bool)) (kept, dropped []string) {
	kept = make([]string, 0, len(entries))
	for _, e := range entries {
		if c, ok := canon(e); ok {
			kept = append(kept, c)
		} else {
			dropped = append(dropped, e)
		}
	}
	return kept, dropped
}

func joinedLen(entries []string) int {
	n := 0
	for _, e := range entries {
		n += len(e) + 1
	}
	return n
}

func canonScopeDomain(d string) (string, bool) {
	if len(d) == 0 || len(d) > 260 {
		return d, false
	}
	s := d
	exact := false
	// "=" marks one exact host. The marker stays in the returned value so the
	// egress policy does not treat the name as a suffix.
	if strings.HasPrefix(s, "=") {
		exact = true
		s = s[1:]
		if s == "" || strings.Contains(s, "=") || strings.HasPrefix(s, "*.") {
			return d, false
		}
	}
	port := 0
	if idx := strings.IndexByte(s, ':'); idx >= 0 {
		if strings.IndexByte(s[idx+1:], ':') >= 0 {
			return d, false
		}
		p, err := parseScopePort(s[idx+1:])
		if err != nil {
			return d, false
		}
		port = p
		s = s[:idx]
	}
	if len(s) == 0 || len(s) > 253 {
		return d, false
	}
	hostPart := s
	if strings.HasPrefix(s, "*.") {
		s = s[2:]
	}
	if len(s) == 0 {
		return d, false
	}
	if s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	if len(s) == 0 {
		return d, false
	}
	formatOut := func() string {
		if port == 0 {
			return d
		}
		out := hostPart + ":" + strconv.Itoa(port)
		if exact {
			out = "=" + out
		}
		return out
	}
	labelLen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			// s has no "=" marker or ":port" suffix. The regex rejects both, so
			// the check uses the hostname and the returned value keeps them.
			return formatOut(), scopeDomainRE.MatchString(s)
		}
		if c == '.' {
			if labelLen == 0 {
				return d, false
			}
			labelLen = 0
			continue
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return d, false
		}
		labelLen++
	}
	return formatOut(), labelLen > 0
}

// canonScopeCIDR returns a prefix or address (with optional :port) in
// canonical form. Whitespace or an IPv6 zone is refused, IPv4-mapped IPv6
// entries become the IPv4 range they map, and port-qualified entries use the
// canonical wire spelling ("10.0.0.2/32:19321", "[2001:db8::1]/128:8443").
func canonScopeCIDR(c string) (string, bool) {
	if c == "" || strings.TrimSpace(c) != c {
		return "", false
	}
	pfx, port, wasBareIP, err := parseScopeCIDREntry(c)
	if err != nil {
		return "", false
	}
	if port == 0 {
		if wasBareIP {
			return pfx.Addr().String(), true
		}
		return pfx.String(), true
	}
	if pfx.Addr().Is6() {
		return fmt.Sprintf("[%s]/%d:%d", pfx.Addr().String(), pfx.Bits(), port), true
	}
	return fmt.Sprintf("%s:%d", pfx.String(), port), true
}

// validateCapture accepts a capture CA made only of CA certificates, so the
// runner never writes a private key, or anything else, into a worker mount,
// and a capture token that is safe in an environment variable and in the
// marker's credentials.
func validateCapture(c *ExecCapture) error {
	if c == nil {
		return nil
	}
	if c.Token == "" || len(c.Token) > MaxCaptureTokenBytes || strings.ContainsFunc(c.Token, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) {
		return fmt.Errorf("%w: capture token is empty or not 1 to %d characters of [A-Za-z0-9_-]", ErrBadRequest, MaxCaptureTokenBytes)
	}
	if c.CallToken != "" && !isValidHexToken(c.CallToken) {
		return fmt.Errorf("%w: capture call_token must be 16 to 64 lowercase hex characters", ErrBadRequest)
	}
	if len(c.CACertPEM) > MaxCaptureCAPEMBytes {
		return fmt.Errorf("%w: capture CA exceeds %d bytes", ErrBadRequest, MaxCaptureCAPEMBytes)
	}
	rest := []byte(c.CACertPEM)
	n := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("%w: capture CA holds a %q block, want certificates only", ErrBadRequest, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return fmt.Errorf("%w: capture CA is not a CA certificate", ErrBadRequest)
		}
		n++
	}
	if n == 0 || strings.TrimSpace(string(rest)) != "" {
		return fmt.Errorf("%w: capture CA is not PEM certificates", ErrBadRequest)
	}
	return nil
}
