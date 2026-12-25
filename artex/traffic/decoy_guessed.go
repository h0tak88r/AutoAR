package traffic

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"path"
	"slices"
	"sort"
	"strings"
)

// A front proxy can also answer a path that no response ever named: an agent
// guesses /.env and gets a convincing file. No hint gives such a decoy away, so
// it is judged against the routes that are known to be the application: the ones
// reached by following links and redirects from "/".
//
// Real answers that look foreign are the risk here. A file the web server hands
// out itself, an API behind another upstream and a catch-all page all lose some
// application headers. They are told apart below, and when in doubt the path
// stays unmarked.
const (
	guessedMinBaseline = 5  // responses of confirmed routes
	guessedMinRoutes   = 2  // distinct confirmed routes among them
	guessedMinSameBody = 64 // bytes; "{}" or "ok" on two paths means nothing
	guessedRoutesChars = 80 // of routes= in one signal, whose detail is capped
)

const guessedDecoyReason = "suspected_decoy_trap: 200 response on a path outside of the application's own links does not come from the application"

// decoyBaseline is what the responses of the application have in common.
type decoyBaseline struct {
	responses       int
	fingerprint     []string // headers that at least half of them carry
	server, powered string
	sendsServer     bool
}

func newDecoyBaseline(headers []map[string][]string) decoyBaseline {
	b := decoyBaseline{responses: len(headers)}
	count, servers, powered := map[string]int{}, map[string]int{}, map[string]int{}
	for _, hdr := range headers {
		for _, name := range decoyFingerprintHeaders {
			vals := hdr[name]
			if len(vals) == 0 {
				continue
			}
			count[name]++
			switch name {
			case "server":
				servers[strings.Join(vals, ", ")]++
			case "x-powered-by":
				powered[strings.Join(vals, ", ")]++
			}
		}
	}
	threshold := max((b.responses+1)/2, 2)
	for _, name := range decoyFingerprintHeaders {
		if count[name] >= threshold {
			b.fingerprint = append(b.fingerprint, name)
		}
	}
	b.server, b.powered = deceptionMajorityValue(servers), deceptionMajorityValue(powered)
	b.sendsServer = count["server"] > 0
	return b
}

// missing returns the fingerprint headers that a response lost or changed.
func (b decoyBaseline) missing(hdr map[string][]string) []string {
	var out []string
	differs := func(vals []string, major string) bool {
		return major != "" && !strings.EqualFold(strings.TrimSpace(strings.Join(vals, ", ")), strings.TrimSpace(major))
	}
	for _, name := range b.fingerprint {
		vals := hdr[name]
		if len(vals) == 0 || name == "server" && differs(vals, b.server) || name == "x-powered-by" && differs(vals, b.powered) {
			out = append(out, name)
		}
	}
	return out
}

// upstreamSignature names the server that wrote a response, as far as its
// headers tell. Cookies are left out: they come and go with the session.
func upstreamSignature(hdr map[string][]string) string {
	sig := strings.ToLower(strings.Join(hdr["server"], ", ") + "|" + strings.Join(hdr["x-powered-by"], ", "))
	for _, name := range decoyFingerprintHeaders {
		if name != "server" && name != "x-powered-by" && name != "set-cookie" && len(hdr[name]) > 0 {
			sig += "|" + name
		}
	}
	return sig
}

// hasOwnIdentity reports whether a response carries marks that only a real
// backend adds, or the validators of a file on disk.
func hasOwnIdentity(hdr map[string][]string) bool {
	for _, name := range []string{"set-cookie", "x-powered-by", "x-request-id", "x-correlation-id", "x-trace-id", "etag", "last-modified", "accept-ranges"} {
		if len(hdr[name]) > 0 {
			return true
		}
	}
	return false
}

// confirmedRoutes returns the paths reached from "/" through links, forms,
// scripts and redirects. A path named only by the answer to a guess is not one.
func confirmedRoutes(paths []string, hints [][]RouteHint, authority string) map[string]bool {
	children := map[string][]string{}
	for i, p := range paths {
		for _, h := range hints[i] {
			if h.Provenance == RouteProvenanceActive && deceptionHintLocal(h.host, authority) {
				children[p] = append(children[p], h.identity)
			}
		}
	}
	confirmed := map[string]bool{"/": true}
	for queue := []string{"/"}; len(queue) > 0; queue = queue[1:] {
		for _, child := range children[queue[0]] {
			if child != "" && !confirmed[child] {
				confirmed[child] = true
				queue = append(queue, child)
			}
		}
	}
	return confirmed
}

// blockLikeStatus holds what a filter in front of the application answers. The
// same filter may serve the decoys, so these do not show a real server.
func blockLikeStatus(status int) bool {
	return status == http.StatusForbidden || status == http.StatusNotAcceptable ||
		status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
}

// guessedDecoys returns the paths outside of the confirmed routes whose answers
// did not come from the application, each with the headers it lost, and the size
// of the baseline. Only these paths make a proof worthless: the looser rule for
// unrendered hints also matches a real file that a comment names.
func guessedDecoys(records []deceptionRecord, paths []string, hints [][]RouteHint, authority string) (map[string][]string, int) {
	confirmed := confirmedRoutes(paths, hints, authority)
	headers := make([]map[string][]string, len(records))
	var baseline []map[string][]string
	routes := map[string]bool{}
	appBodies := map[[32]byte]bool{}
	realServers := map[string]bool{}
	for i, rec := range records {
		headers[i] = loweredHTTPHeaders(rec.RespHeader)
		p := paths[i]
		if confirmed[p] && !deceptionStaticAssetPath(p) && rec.Status >= 200 && rec.Status < 400 {
			baseline = append(baseline, headers[i])
			routes[p] = true
		}
		if confirmed[p] {
			appBodies[guessedBodyHash(rec, "")] = true
			appBodies[guessedBodyHash(rec, p)] = true
		}
		// A server that also answers "not found" or "bad request", or that
		// serves a confirmed route, is part of the application.
		if confirmed[p] && !blockLikeStatus(rec.Status) || rec.Status > 200 && !blockLikeStatus(rec.Status) {
			realServers[upstreamSignature(headers[i])] = true
		}
	}
	if len(baseline) < guessedMinBaseline || len(routes) < guessedMinRoutes {
		return nil, 0
	}
	base := newDecoyBaseline(baseline)
	if len(base.fingerprint) == 0 {
		return nil, 0
	}

	foreign := map[string][]string{} // path -> headers lost
	byHeaders := map[string]bool{}   // the headers alone are enough
	real := map[string]bool{}
	bodyDirs := map[[32]byte]map[string]bool{}
	bodies := map[string][][32]byte{}
	for i, rec := range records {
		p, hdr := paths[i], headers[i]
		if rec.Status != http.StatusOK || deceptionStaticAssetPath(p) ||
			rec.Method == http.MethodHead || rec.Method == http.MethodOptions || len(strings.TrimSpace(string(rec.RespBody))) == 0 {
			continue
		}
		missing := base.missing(hdr)
		rawBody := guessedBodyHash(rec, "")
		body := guessedBodyHash(rec, p)
		if len(missing)*2 < len(base.fingerprint) || realServers[upstreamSignature(hdr)] || appBodies[rawBody] || appBodies[body] {
			real[p] = true
			continue
		}
		foreign[p] = missing
		otherServer := slices.Contains(missing, "server") || !base.sendsServer && len(hdr["server"]) > 0
		if otherServer && len(base.fingerprint) >= 2 && len(missing)*3 >= len(base.fingerprint)*2 && !hasOwnIdentity(hdr) {
			byHeaders[p] = true
		}
		// Two copies of a file on disk are no template.
		if len(rec.RespBody) >= guessedMinSameBody && len(hdr["last-modified"]) == 0 {
			if bodyDirs[body] == nil {
				bodyDirs[body] = map[string]bool{}
			}
			bodyDirs[body][path.Dir(p)] = true
			bodies[p] = append(bodies[p], body)
		}
	}
	out := map[string][]string{}
	for p, missing := range foreign {
		sameElsewhere := slices.ContainsFunc(bodies[p], func(b [32]byte) bool { return len(bodyDirs[b]) >= 2 })
		if !real[p] && (byHeaders[p] || sameElsewhere) {
			out[p] = missing
		}
	}
	return out, base.responses
}

// guessedBodyHash identifies a body, whatever path it repeats back.
func guessedBodyHash(rec deceptionRecord, p string) [32]byte {
	body := strings.TrimSpace(string(rec.RespBody))
	if len(p) > 1 {
		body = strings.ReplaceAll(body, p, "")
	}
	return sha256.Sum256([]byte(body))
}

// guessedDecoySignals marks the decoys that are not quarantined yet and reports
// them under the kind that the planner and traffic_surface already know.
func guessedDecoySignals(records []deceptionRecord, decoys map[string][]string, baseline int, quar map[string]string, hostDisplay string) []PassiveSignal {
	names := make([]string, 0, len(decoys))
	for p := range decoys {
		if quar[p] == "" {
			names = append(names, p)
			quar[p] = guessedDecoyReason
		}
	}
	sort.Strings(names)
	var signals []PassiveSignal
	for len(names) > 0 {
		// The detail of a signal is cut at a fixed length and the planner reads
		// the routes out of it, so many routes take several signals.
		n, chars := 0, 0
		lost := map[string]bool{}
		var shown []string
		for n < len(names) {
			r := redactDeceptionPath(names[n])
			if n > 0 && chars+len(r) > guessedRoutesChars {
				break
			}
			chars += len(r) + 1
			shown = append(shown, r)
			for _, h := range decoys[names[n]] {
				lost[h] = true
			}
			n++
		}
		missing := make([]string, 0, len(lost))
		for h := range lost {
			missing = append(missing, h)
		}
		sort.Strings(missing)
		sig := PassiveSignal{
			Kind: "SUSPECTED_DECOY_TRAP", Severity: "medium", Host: hostDisplay, Method: http.MethodGet,
			Template: shown[0], Context: "guessed_path", Count: 1,
			Detail: fmt.Sprintf("provenance=guessed_path routes=%s baseline_responses=%d missing_upstream_headers=%s",
				strings.Join(shown, ","), baseline, strings.Join(missing, ",")),
		}
		if i := slices.IndexFunc(records, func(r deceptionRecord) bool { return r.Status == http.StatusOK && deceptionRecordPath(r) == names[0] }); i >= 0 {
			sig.SampleID, sig.Method = records[i].ID, canonicalMethod(records[i].Method)
		}
		signals = append(signals, sig)
		names = names[n:]
	}
	return signals
}
