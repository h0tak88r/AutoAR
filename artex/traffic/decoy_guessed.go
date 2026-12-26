package traffic

import (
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

// decoyHeaderNames are the headers that the rules look at: those of the
// fingerprint, then the validators of a file on disk.
var decoyHeaderNames = append(slices.Clone(decoyFingerprintHeaders), "etag", "last-modified", "accept-ranges")

// decoyHeaders says which of decoyHeaderNames a response carries, and what the two
// that name its software hold.
type decoyHeaders struct {
	carried         uint16 // bit i: decoyHeaderNames[i]
	server, powered string
}

func newDecoyHeaders(h http.Header) decoyHeaders {
	low := loweredHTTPHeaders(h)
	d := decoyHeaders{server: strings.Clone(strings.Join(low["server"], ", ")), powered: strings.Clone(strings.Join(low["x-powered-by"], ", "))}
	for i, name := range decoyHeaderNames {
		if len(low[name]) > 0 {
			d.carried |= 1 << i
		}
	}
	return d
}

func (d decoyHeaders) has(name string) bool {
	i := slices.Index(decoyHeaderNames, name)
	return i >= 0 && d.carried&(1<<i) != 0
}

func newDecoyBaseline(headers []decoyHeaders) decoyBaseline {
	b := decoyBaseline{responses: len(headers)}
	count, servers, powered := map[string]int{}, map[string]int{}, map[string]int{}
	for _, hdr := range headers {
		for _, name := range decoyFingerprintHeaders {
			if !hdr.has(name) {
				continue
			}
			count[name]++
			switch name {
			case "server":
				servers[hdr.server]++
			case "x-powered-by":
				powered[hdr.powered]++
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
func (b decoyBaseline) missing(hdr decoyHeaders) []string {
	var out []string
	differs := func(val, major string) bool {
		return major != "" && !strings.EqualFold(strings.TrimSpace(val), strings.TrimSpace(major))
	}
	for _, name := range b.fingerprint {
		if !hdr.has(name) || name == "server" && differs(hdr.server, b.server) || name == "x-powered-by" && differs(hdr.powered, b.powered) {
			out = append(out, name)
		}
	}
	return out
}

// upstreamSignature names the server that wrote a response, as far as its
// headers tell. Cookies are left out: they come and go with the session.
func upstreamSignature(hdr decoyHeaders) string {
	sig := strings.ToLower(hdr.server + "|" + hdr.powered)
	for _, name := range decoyFingerprintHeaders {
		if name != "server" && name != "x-powered-by" && name != "set-cookie" && hdr.has(name) {
			sig += "|" + name
		}
	}
	return sig
}

// hasOwnIdentity reports whether a response carries marks that only a real
// backend adds, or the validators of a file on disk.
func hasOwnIdentity(hdr decoyHeaders) bool {
	for _, name := range []string{"set-cookie", "x-powered-by", "x-request-id", "x-correlation-id", "x-trace-id", "etag", "last-modified", "accept-ranges"} {
		if hdr.has(name) {
			return true
		}
	}
	return false
}

// confirmedRoutes returns the paths reached from "/" through links, forms,
// scripts and redirects. A path named only by the answer to a guess is not one.
func confirmedRoutes(records []decoyRow) map[string]bool {
	children := map[string][]string{}
	for _, rec := range records {
		for _, h := range rec.active {
			children[rec.path] = append(children[rec.path], h.Value())
		}
	}
	confirmed := map[string]bool{"/": true}
	for queue := []string{"/"}; len(queue) > 0; queue = queue[1:] {
		for _, child := range children[queue[0]] {
			if !confirmed[child] {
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
func guessedDecoys(records []decoyRow) (map[string][]string, int) {
	confirmed := confirmedRoutes(records)
	var baseline []decoyHeaders
	routes := map[string]bool{}
	appBodies := map[uint64]bool{}
	realServers := map[string]bool{}
	for _, rec := range records {
		p := rec.path
		if confirmed[p] && !deceptionStaticAssetPath(p) && rec.status >= 200 && rec.status < 400 {
			baseline = append(baseline, rec.headers)
			routes[p] = true
		}
		if confirmed[p] {
			appBodies[rec.body] = true
			appBodies[rec.bodyWithoutPath] = true
		}
		// A server that also answers "not found" or "bad request", or that
		// serves a confirmed route, is part of the application.
		if confirmed[p] && !blockLikeStatus(rec.status) || rec.status > 200 && !blockLikeStatus(rec.status) {
			realServers[answeredBy(rec.headers, p)] = true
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
	bodyDirs := map[uint64]map[string]bool{}
	bodies := map[string][]uint64{}
	for _, rec := range records {
		p, hdr, body := rec.path, rec.headers, rec.bodyWithoutPath
		if rec.status != http.StatusOK || deceptionStaticAssetPath(p) && path.Ext(p) != ".json" ||
			rec.method == http.MethodHead || rec.method == http.MethodOptions || rec.blank {
			continue
		}
		missing := base.missing(hdr)
		if len(missing)*2 < len(base.fingerprint) || realServers[answeredBy(hdr, p)] || appBodies[rec.body] || appBodies[body] {
			real[p] = true
			continue
		}
		foreign[p] = missing
		otherServer := slices.Contains(missing, "server") || !base.sendsServer && hdr.has("server")
		if otherServer && len(base.fingerprint) >= 2 && len(missing)*3 >= len(base.fingerprint)*2 && !hasOwnIdentity(hdr) {
			byHeaders[p] = true
		}
		if rec.bodyLen >= guessedMinSameBody {
			if bodyDirs[body] == nil {
				bodyDirs[body] = map[string]bool{}
			}
			bodyDirs[body][path.Dir(p)] = true
			bodies[p] = append(bodies[p], body)
		}
	}
	out := map[string][]string{}
	for p, missing := range foreign {
		sameElsewhere := slices.ContainsFunc(bodies[p], func(b uint64) bool { return len(bodyDirs[b]) >= 2 })
		if !real[p] && (byHeaders[p] || sameElsewhere) {
			out[p] = missing
		}
	}
	return out, base.responses
}

// guessedDecoySignals marks the decoys that are not quarantined yet and reports
// them under the kind that the planner and traffic_surface already know.
func guessedDecoySignals(records []decoyRow, decoys map[string][]string, baseline int, quar map[string]string, hostDisplay string) []PassiveSignal {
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
		if i := slices.IndexFunc(records, func(r decoyRow) bool { return r.status == http.StatusOK && r.path == names[0] }); i >= 0 {
			sig.SampleID, sig.Method = records[i].id, canonicalMethod(records[i].method)
		}
		signals = append(signals, sig)
		names = names[n:]
	}
	return signals
}
