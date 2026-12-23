package db

import (
	"errors"
	"slices"
	"strings"
)

// Hosts between AutoAR's scans and the hunts. HostsUnder reads what the scans know, for
// a hunt to start from. SaveHuntHosts puts what a hunt recorded into the same tables, so
// that it shows wherever the result of a scan does.

// SourceHunt marks what a hunt brought in.
const SourceHunt = "hunt"

// KnownHost is a name with what the scans, and hunts before, stored about it.
type KnownHost struct {
	SubdomainStatus
	ID      int64
	Domain  string // the domain it is stored under
	Title   string
	FoundAt int64 // unix time it was added
	SeenAt  int64 // unix time it last answered; of a name that never did, of the last write
}

// hadAnswer is true for a row of subdomains whose updated_at says when the host answered.
// To list the name again or to look up its DNS records must not move that.
const hadAnswer = `(subdomains.is_live OR subdomains.http_status > 0 OR subdomains.https_status > 0)`

const knownHostSelect = `SELECT s.id, COALESCE(d.domain, ''), s.subdomain, COALESCE(s.http_url, ''), COALESCE(s.https_url, ''),
		COALESCE(s.http_status, 0), COALESCE(s.https_status, 0), CASE WHEN s.is_live THEN 1 ELSE 0 END,
		COALESCE(s.techs, ''), COALESCE(s.cnames, ''), s.fp_title, s.source, s.seen_by, EXTRACT(EPOCH FROM s.created_at::timestamptz)::bigint, EXTRACT(EPOCH FROM s.updated_at::timestamptz)::bigint
		FROM subdomains s LEFT JOIN domains d ON d.id = s.domain_id `

func scanKnownHost(r rowScanner) (h KnownHost, err error) {
	var live int
	var found, seen any
	err = r.Scan(&h.ID, &h.Domain, &h.Subdomain, &h.HTTPURL, &h.HTTPSURL, &h.HTTPStatus, &h.HTTPSStatus, &live,
		&h.Techs, &h.CNAMEs, &h.Title, &h.Source, &h.SeenBy, &found, &seen)
	h.IsLive, h.FoundAt, h.SeenAt = live != 0, programAssetSQLTime(found), programAssetSQLTime(seen)
	return h, err
}

// eachPart runs query for the values in parts, with the placeholders for one part.
func eachPart(values []string, query func(in string, args []any) error) error {
	for part := range slices.Chunk(values, 500) {
		args := make([]any, len(part))
		for i, v := range part {
			args[i] = v
		}
		if err := query(`(?`+strings.Repeat(",?", len(part)-1)+`)`, args); err != nil {
			return err
		}
	}
	return nil
}

// storedUnder returns the domains AutoAR has that are one of domains or a subdomain of one.
func storedUnder(c triageConn, domains []string) (stored []string, err error) {
	asked := map[string]bool{}
	for _, d := range domains {
		asked[d] = true
	}
	err = c.query(`SELECT domain FROM domains`, func(r rowScanner) error {
		var d string
		err := r.Scan(&d)
		if slices.ContainsFunc(ParentDomains(d), func(p string) bool { return asked[p] }) {
			stored = append(stored, d)
		}
		return err
	})
	return stored, err
}

// HostsUnder calls f with every name AutoAR has below domains.
func HostsUnder(domains []string, f func(KnownHost)) error {
	c, err := fingerprintDB()
	if err != nil {
		return err
	}
	stored, err := storedUnder(c, domains)
	if err != nil {
		return err
	}
	return eachPart(stored, func(in string, args []any) error {
		return c.query(knownHostSelect+`WHERE d.domain IN `+in, func(r rowScanner) error {
			h, err := scanKnownHost(r)
			if err == nil {
				f(h)
			}
			return err
		}, args...)
	})
}

// EndpointsUnder calls f with every endpoint that AutoAR has for domains and what is below.
func EndpointsUnder(domains []string, f func(JSEndpoint)) error {
	c, err := fingerprintDB()
	if err != nil {
		return err
	}
	stored, err := storedUnder(c, domains)
	if err != nil {
		return err
	}
	for _, d := range domains {
		if !slices.Contains(stored, d) {
			stored = append(stored, d)
		}
	}
	return eachPart(stored, func(in string, args []any) error {
		return c.query(`SELECT endpoint, COALESCE(source_js, '') FROM js_endpoints WHERE domain IN `+in+` ORDER BY id`, func(r rowScanner) error {
			var e JSEndpoint
			err := r.Scan(&e.Endpoint, &e.SourceJS)
			if err == nil {
				f(e)
			}
			return err
		}, args...)
	})
}

// RoutesOf returns up to limit routes of each host that the scans collected, a path once.
// Those of an interface, with an id or with parameters come first, then those that were
// seen in more forms. What only a private scan saw is left out: members read what a hunt has.
func RoutesOf(hosts []string, limit int) (map[string][]AssetRoute, error) {
	c, err := ensureAssetTables()
	if err != nil {
		return nil, err
	}
	out := map[string][]AssetRoute{}
	err = eachPart(hosts, func(in string, args []any) error {
		return c.query(`SELECT host, method, url, path FROM (SELECT host, MAX(method) AS method, MAX(url) AS url, path,
			ROW_NUMBER() OVER (PARTITION BY host ORDER BY MAX(CASE WHEN params <> '' OR path LIKE '%{id}%' OR path LIKE '%api%' THEN 1 ELSE 0 END) DESC, COUNT(*) DESC, path) AS n
			FROM asset_endpoints WHERE host IN `+in+` AND NOT private GROUP BY host, path) r
			WHERE n <= ? ORDER BY host, n`, func(r rowScanner) error {
			var e AssetRoute
			err := r.Scan(&e.Host, &e.Method, &e.URL, &e.Path)
			out[e.Host] = append(out[e.Host], e)
			return err
		}, append(args[:len(args):len(args)], limit)...)
	})
	return out, err
}

// AddressPorts calls f with every open port that AutoAR has for an address instead of a
// name, the newest first.
func AddressPorts(f func(HostPort)) error {
	if err := ensureHostPorts(); err != nil {
		return err
	}
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	// Every name has a letter, in its last label.
	return c.query(`SELECT host, port, last_seen FROM host_ports WHERE LOWER(host) = UPPER(host) OR host LIKE '%:%' ORDER BY last_seen DESC, host, port`, func(r rowScanner) error {
		var p HostPort
		err := r.Scan(&p.Host, &p.Port, &p.LastSeen)
		if err == nil {
			f(p)
		}
		return err
	})
}

// PortsOf returns the open ports that AutoAR has for hosts.
func PortsOf(hosts []string) (map[string][]int, error) {
	if err := ensureHostPorts(); err != nil {
		return nil, err
	}
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	out := map[string][]int{}
	err = eachPart(hosts, func(in string, args []any) error {
		return c.query(`SELECT host, port FROM host_ports WHERE host IN `+in+` ORDER BY host, port`, func(r rowScanner) error {
			var host string
			var port int
			err := r.Scan(&host, &port)
			out[host] = append(out[host], port)
			return err
		}, args...)
	})
	return out, err
}

// LastDiscovery is when AutoAR last searched for the names below domain or found one, in
// unix time. 0 means that it never did. Hunts read it to members, so a private scan does
// not count. The scans of many programs together leave only the names they found.
func LastDiscovery(domain string) (last int64, err error) {
	if _, err := privateScansDB(); err != nil {
		return 0, err
	}
	c, err := fingerprintDB()
	if err != nil {
		return 0, err
	}
	at := func(col string) string { return "EXTRACT(EPOCH FROM " + col + "::timestamptz)::bigint" }
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`SELECT ` + at("started_at") + ` FROM scans WHERE scan_type IN ('domain_run', 'subdomains') AND status = 'completed' AND target = ?
			AND scan_id NOT IN (SELECT scan_id FROM private_scans) ORDER BY id DESC LIMIT 1`, []any{domain}},
		{`SELECT ` + at("last_run_at") + ` FROM subdomain_monitor_targets WHERE check_new AND last_run_at IS NOT NULL AND domain = ?`, []any{domain}},
		{`SELECT ` + at("MAX(s.created_at)") + ` FROM subdomains s JOIN domains d ON d.id = s.domain_id
			WHERE (d.domain = ? OR d.domain LIKE ?) AND s.source <> 'hunt' HAVING COUNT(*) > 0`, []any{domain, "%." + domain}},
	} {
		if err := c.query(q.sql, func(r rowScanner) error {
			var at any
			err := r.Scan(&at)
			last = max(last, programAssetSQLTime(at))
			return err
		}, q.args...); err != nil {
			return 0, err
		}
	}
	return last, nil
}

// SearchedSubdomains returns the names stored under domain once AutoAR has found some
// itself, and none before: a scan takes them instead of searching for names.
func SearchedSubdomains(domain string) ([]string, error) {
	names, _, err := Collected(domain)
	if err != nil || names == 0 {
		return nil, err
	}
	return ListSubdomains(domain)
}

// AnsweredSubdomains returns the live hosts stored under domain once AutoAR had an answer
// from one itself, and none before: a scan takes them instead of asking every name.
func AnsweredSubdomains(domain string) ([]SubdomainStatus, error) {
	_, live, err := Collected(domain)
	if err != nil || live == 0 {
		return nil, err
	}
	return ListLiveSubdomains(domain)
}

// Collected counts the names stored under domain that AutoAR found itself, and the hosts
// it had an answer from itself. What only a hunt brought in is no sign that a scan did
// its work there.
func Collected(domain string) (names, live int, err error) {
	c, err := fingerprintDB()
	if err != nil {
		return 0, 0, err
	}
	err = c.query(`SELECT COUNT(CASE WHEN s.source <> 'hunt' THEN 1 END), COUNT(CASE WHEN s.`+liveCond+` AND s.seen_by <> 'hunt' THEN 1 END)
		FROM subdomains s JOIN domains d ON d.id = s.domain_id WHERE d.domain = ?`, func(r rowScanner) error { return r.Scan(&names, &live) }, domain)
	return names, live, err
}

// ParentDomains lists name and every domain above it, the longest first.
func ParentDomains(name string) []string {
	out := []string{name}
	for {
		_, rest, ok := strings.Cut(name, ".")
		if !ok || !strings.Contains(rest, ".") {
			return out
		}
		out, name = append(out, rest), rest
	}
}

// OwnDomains lists the domains that a person or a scan added. The others are only there
// because a hunt has a host below them, and the rest of such a domain can belong to anyone.
func OwnDomains() (out []string, err error) {
	c, err := fingerprintDB()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT domain FROM domains WHERE source <> 'hunt' ORDER BY domain`, func(r rowScanner) error {
		var d string
		err := r.Scan(&d)
		out = append(out, d)
		return err
	})
	return out, err
}

// DomainsNamed returns those of names that are one of AutoAR's OwnDomains.
func DomainsNamed(names []string) (map[string]bool, error) {
	c, err := fingerprintDB()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	err = eachPart(names, func(in string, args []any) error {
		return c.query(`SELECT domain FROM domains WHERE source <> 'hunt' AND domain IN `+in, func(r rowScanner) error {
			var d string
			err := r.Scan(&d)
			out[d] = true
			return err
		}, args...)
	})
	return out, err
}

// HuntHost is what hunts recorded about one host.
type HuntHost struct {
	Host   string
	Domain string // where a name goes that AutoAR does not have; "" for an address
	SeenAt int64
	Live   bool // something answered, also without a front page that did
	// The front pages that answered.
	HTTPURL, HTTPSURL       string
	HTTPStatus, HTTPSStatus int
	Title                   string
	Techs, CNAMEs           []string
	Ports                   []int
	Endpoints               []JSEndpoint
}

// SaveHuntHosts adds hosts to what the scans stored. It replaces and removes nothing: a
// name AutoAR has gets what is still empty, and counts as live from now on when AutoAR
// itself never had an answer from it. Storing the same again writes nothing.
//
// Every row is written by itself. A scan stores all its names in one transaction and
// would lose them, if the two waited for each other's rows.
func SaveHuntHosts(hosts []HuntHost) error {
	c, err := fingerprintDB()
	if err != nil {
		return err
	}
	ids := map[string]int{}
	endpoints := map[string][]JSEndpoint{}
	var names []HuntHost
	for _, h := range hosts {
		for _, port := range h.Ports {
			if err := UpsertHostPort(h.Host, port, "tcp", h.SeenAt); err != nil {
				return err
			}
		}
		if h.Domain == "" {
			continue
		}
		endpoints[h.Domain] = append(endpoints[h.Domain], h.Endpoints...)
		if ids[h.Domain] == 0 {
			if err := c.exec(`INSERT INTO domains (domain, source) VALUES (?, ?) ON CONFLICT (domain) DO NOTHING`, h.Domain, SourceHunt); err != nil {
				return err
			}
			if err := c.query(`SELECT id FROM domains WHERE domain = ?`, func(r rowScanner) error {
				var id int
				err := r.Scan(&id)
				ids[h.Domain] = id
				return err
			}, h.Domain); err != nil {
				return err
			}
		}
		h.Live = h.Live || h.HTTPStatus+h.HTTPSStatus > 0
		// Every hunt has the domain itself among its assets. It is a host once it answers.
		if h.Host != h.Domain || h.Live {
			h.Title = truncateRunes(fpSafe(h.Title), 300)
			names = append(names, h)
		}
	}
	for domain, list := range endpoints {
		if err := InsertJSEndpoints(domain, list); err != nil {
			return err
		}
	}
	for try := 0; len(names) > 0; try++ {
		if try == 5 {
			return errors.New("the hosts of a hunt could not be stored, they change all the time")
		}
		have := map[string]KnownHost{}
		list := make([]string, len(names))
		for i, h := range names {
			list[i] = h.Host
		}
		if err := eachPart(list, func(in string, args []any) error {
			return c.query(knownHostSelect+`WHERE s.subdomain IN `+in, func(r rowScanner) error {
				h, err := scanKnownHost(r)
				have[h.Subdomain] = h
				return err
			}, args...)
		}); err != nil {
			return err
		}
		var again []HuntHost
		for _, h := range names {
			q, args := h.insert(ids[h.Domain])
			if old, known := have[h.Host]; known {
				if q, args = h.update(old); q == "" {
					continue
				}
			}
			stored := false
			if err := c.query(q+` RETURNING id`, func(r rowScanner) error { stored = true; return r.Scan(new(int64)) }, args...); err != nil {
				return err
			}
			if !stored { // a scan wrote it since it was read
				again = append(again, h)
			}
		}
		names = again
	}
	return nil
}

// HadNoAnswer notes that AutoAR has asked a host itself now. Where nobody ever had an
// answer, the next one counts as AutoAR's own.
func HadNoAnswer(subdomain string) error {
	c, err := fingerprintDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE subdomains SET seen_by = '' WHERE subdomain = ? AND seen_by <> '' AND NOT (`+liveCond+`)`, subdomain)
}

// fromUnixTime is the value of a TIMESTAMP column for a placeholder with unix time.
const fromUnixTime = "to_timestamp(?::bigint)::timestamp"

func (h HuntHost) insert(domainID int) (string, []any) {
	return `INSERT INTO subdomains (domain_id, subdomain, is_live, http_url, https_url, http_status, https_status, techs, cnames,
		fp_title, source, seen_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,` + fromUnixTime + `,` + fromUnixTime + `) ON CONFLICT (subdomain) DO NOTHING`,
		[]any{domainID, h.Host, h.Live, h.HTTPURL, h.HTTPSURL, h.HTTPStatus, h.HTTPSStatus,
			addTechs("", h.Techs), strings.Join(h.CNAMEs, ","), h.Title, SourceHunt, SourceHunt, h.SeenAt, h.SeenAt}
}

// update is the statement that adds h to the row old, "" when there is nothing to add.
func (h HuntHost) update(old KnownHost) (string, []any) {
	var set []string
	var args []any
	put := func(col string, v any) { set, args = append(set, col), append(args, v) }
	if techs := addTechs(old.Techs, h.Techs); techs != old.Techs {
		put("techs = ?", techs)
	}
	if old.CNAMEs == "" && len(h.CNAMEs) > 0 {
		put("cnames = ?", strings.Join(h.CNAMEs, ","))
	}
	// Where AutoAR had an answer itself, that answer stays.
	hunted := old.SeenBy == SourceHunt || !old.IsLive && old.HTTPStatus == 0 && old.HTTPSStatus == 0
	// The title is that of the https page where there is one.
	if h.Title != "" && h.Title != old.Title && (old.Title == "" || hunted && old.HTTPSStatus == 0 && h.HTTPSStatus > 0) {
		put("fp_title = ?", h.Title)
	}
	if hunted {
		if old.HTTPStatus == 0 && h.HTTPStatus > 0 {
			put("http_url = ?", h.HTTPURL)
			put("http_status = ?", h.HTTPStatus)
		}
		if old.HTTPSStatus == 0 && h.HTTPSStatus > 0 {
			put("https_url = ?", h.HTTPSURL)
			put("https_status = ?", h.HTTPSStatus)
		}
		if !old.IsLive && h.Live {
			put("is_live = ?", true)
			put("seen_by = ?", SourceHunt)
			put("updated_at = "+fromUnixTime, h.SeenAt)
		}
	}
	if len(set) == 0 {
		return "", nil
	}
	return `UPDATE subdomains SET ` + strings.Join(set, ", ") + ` WHERE id = ? AND COALESCE(techs, '') = ? AND COALESCE(cnames, '') = ?
		AND fp_title = ? AND seen_by = ? AND COALESCE(http_status, 0) = ? AND COALESCE(https_status, 0) = ?`,
		append(args, old.ID, old.Techs, old.CNAMEs, old.Title, old.SeenBy, old.HTTPStatus, old.HTTPSStatus)
}

// addTechs returns the stored list of technologies with those of more that it lacks.
func addTechs(stored string, more []string) string {
	var have []string
	if stored != "[]" && stored != "null" { // from old scans
		for _, t := range strings.Split(stored, ",") {
			have = append(have, strings.ToLower(strings.TrimSpace(t)))
		}
	}
	out := stored
	if len(have) == 0 {
		out = ""
	}
	for _, t := range more {
		if t = fpSafe(strings.ReplaceAll(t, ",", " ")); t == "" || slices.Contains(have, strings.ToLower(t)) || len(out)+len(t) > 1000 {
			continue
		}
		have = append(have, strings.ToLower(t))
		if out != "" {
			out += ","
		}
		out += t
	}
	if out == "" {
		return stored
	}
	return out
}
