package db

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// AutoAR and the hunts tell each other what they know about hosts: AddKnownHosts puts what
// AutoAR has into the assets of one hunt, AssetUpdates lists what the hunts recorded.

// An asset that AutoAR told about bears extra.autoar: the last_seen that it wrote there, or
// 0 when the engine had the asset before.

// onlyAutoARKnows is true for a row a of assets that stands as AutoAR put it there: nothing
// in the engine wrote it since, which moves last_seen, and no hunt has it from anywhere but
// AutoAR or its company. Such a row is there to be looked up. It is no work yet: it counts
// in no coverage, gets no frontier cell, and is no news for AutoAR.
const onlyAutoARKnows = `(a.extra->'autoar' IS NOT DISTINCT FROM to_jsonb(extract(epoch FROM a.last_seen))
  AND NOT EXISTS (SELECT 1 FROM task_asset_links k WHERE k.asset_id=a.id AND k.source NOT IN ('autoar','company')))`

// FoundInScope returns the newest assets of a type in a hunt's scope without those that only
// AutoAR knows: the finish check asks whether the hunt left something of its own open.
func (s *AssetStore) FoundInScope(typ string, taskID int64, limit int) ([]*Asset, error) {
	return s.queryTaskAssets(taskID, `WITH `+scopeTargetCTE+` `+assetSelectCols+`
WHERE type=$3 AND id IN (SELECT id FROM target) AND NOT EXISTS (
  SELECT 1 FROM assets a WHERE a.id=assets.id AND `+onlyAutoARKnows+`
    AND NOT EXISTS (SELECT 1 FROM exploration_anchors x WHERE x.asset_id=a.id))
ORDER BY last_seen DESC, id DESC LIMIT $2`, taskID, limit, typ)
}

// The most that one call of AddKnownHosts takes: hosts, and assets they become.
const (
	KnownHostsMax  = 5000
	KnownAssetsMax = 20000
)

// ErrTooManyKnownHosts refuses a call beyond them.
var ErrTooManyKnownHosts = fmt.Errorf("at most %d hosts and %d assets in one call", KnownHostsMax, KnownAssetsMax)

// The most that is kept of one host.
const (
	hostURLs, hostPorts, hostEndpoints = 10, 100, 200
	hostNames, hostTechnologies        = 100, 30
	assetURLMax                        = 2000
)

// noService is what the engine calls the service of an open port when nobody knows it.
const noService = "unknown"

// KnownHost is a host and what is known about it.
type KnownHost struct {
	Host      string          `json:"host"`           // a name or an address
	Live      *bool           `json:"live,omitempty"` // nil: not known
	SeenAt    time.Time       `json:"seen_at"`
	URLs      []KnownURL      `json:"urls,omitempty"` // what answered there
	CNAMEs    []string        `json:"cnames,omitempty"`
	IPs       []string        `json:"ips,omitempty"`
	Ports     []PortService   `json:"ports,omitempty"` // open ones
	Endpoints []KnownEndpoint `json:"endpoints,omitempty"`
}

type KnownURL struct {
	URL          string   `json:"url"`
	Status       int      `json:"status,omitempty"`
	Title        string   `json:"title,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
}

type KnownEndpoint struct {
	Method string `json:"method"`
	URL    string `json:"url"`
}

// KnownHostsResult says what became of the hosts of one call.
type KnownHostsResult struct {
	Hosts   int      `json:"hosts"`   // taken
	Added   int      `json:"added"`   // assets the hunt did not have
	Refused int      `json:"refused"` // hosts the hunt may not test, and what is no host
	Reasons []string `json:"reasons"` // of the first ones
}

// hostAsset is a row of assets, as far as both directions use it, with the names of the columns.
type hostAsset struct {
	ID           int64         `json:"id,omitempty"`
	Type         string        `json:"type"`
	CompanyID    *int64        `json:"company_id,omitempty"`
	Domain       string        `json:"domain,omitempty"`
	RootDomain   string        `json:"root_domain,omitempty"`
	IP           string        `json:"ip,omitempty"`
	CSegment     string        `json:"c_segment,omitempty"`
	Port         int           `json:"port,omitempty"`
	BoundDomains []string      `json:"bound_domains,omitempty"`
	OpenPorts    []PortService `json:"open_ports,omitempty"`
	RecordType   string        `json:"record_type,omitempty"`
	RecordValue  []string      `json:"record_value,omitempty"`
	URL          string        `json:"url,omitempty"`
	ServiceType  string        `json:"service_type,omitempty"`
	ServiceName  string        `json:"service_name,omitempty"`
	StatusCode   int           `json:"status_code,omitempty"`
	PageTitle    string        `json:"page_title,omitempty"`
	Technologies []string      `json:"technologies,omitempty"`
	Method       string        `json:"method,omitempty"`
	LastSeen     time.Time     `json:"last_seen"`
}

// knownRow is an asset with the text that says in the hunt how AutoAR knows it.
type knownRow struct {
	hostAsset
	Summary string `json:"summary"`
}

// AddKnownHosts puts hosts into the assets of a hunt, where its agents and its page look
// them up. It writes assets and their association with the hunt and nothing else: no scope,
// no coverage, no step, and it sends nothing to a target. A host that the rules of the hunt
// forbid is refused. Sending a host again changes only what is new. What a hunt recorded
// stays: it gets only what it lacks. Of an asset that comes from AutoAR the later observation
// counts, and nothing is replaced by nothing. Ports are always kept. Hosts seen at the same
// time are listed in the order they come in.
func (s *AssetStore) AddKnownHosts(taskID int64, hosts []KnownHost) (KnownHostsResult, error) {
	out := KnownHostsResult{Reasons: []string{}}
	if len(hosts) > KnownHostsMax {
		return out, ErrTooManyKnownHosts
	}
	block, err := s.ListAssetInterceptRules()
	if err != nil {
		return out, err
	}
	own, allow, err := s.TaskInterceptRulesSplit(taskID)
	if err != nil {
		return out, err
	}
	block = append(block, own...)
	var rows []knownRow
	taken := map[string]bool{}
	for _, h := range hosts {
		given := h.Host
		h.Host = assetHost(given)
		why := "not a host name or an address"
		if h.Host != "" {
			why = gateKnownHost(block, allow, h.Host)
		}
		if why != "" {
			if out.Refused++; out.Refused <= 10 {
				out.Reasons = append(out.Reasons, assetText(given, 100)+": "+why)
			}
			continue
		}
		if !taken[h.Host] {
			taken[h.Host] = true
			rows = append(rows, h.rows(block)...)
		}
	}
	if len(rows) > KnownAssetsMax {
		return out, ErrTooManyKnownHosts
	}
	out.Hosts = len(taken)
	// Lists show the newest id first. A part at a time, because the agents wait to write
	// their assets meanwhile.
	slices.Reverse(rows)
	for i, part := range slices.Collect(slices.Chunk(rows, 1000)) {
		if i == 1 {
			// The statistics of a small table do not know what comes in now. With them the
			// database reads all assets of a type for each row, and is slower with every part.
			if _, err := s.db.Exec(`ANALYZE assets, task_asset_links`); err != nil {
				return out, err
			}
		}
		added, err := s.withCompanyScopeMutation(func(tx *AssetStore) (int64, error) { return tx.addKnownRows(taskID, part) })
		if err != nil {
			return out, err
		}
		out.Added += int(added)
	}
	return out, nil
}

// gateKnownHost says why the hunt may not test host, "" when it may. A rule can name a host
// by its address in the web.
func gateKnownHost(block, allow []AssetInterceptRule, host string) string {
	domains, ips, at := []string{host}, []string(nil), host
	if net.ParseIP(host) != nil {
		domains, ips = nil, []string{host}
		if strings.Contains(host, ":") {
			at = "[" + host + "]"
		}
	}
	return EvaluateAssetGate(block, allow, domains, ips, []string{"https://" + at + "/", "http://" + at + "/"}).Reason
}

// rows are the assets h becomes: itself, what answers there, its other open ports and its
// endpoints, in the forms that the engine's own upserts write.
func (h KnownHost) rows(block []AssetInterceptRule) []knownRow {
	usable := func(raw string) string {
		at := assetURL(raw, h.Host)
		if _, _, blocked := MatchAssetInterceptRules(block, nil, nil, []string{at}); blocked {
			return ""
		}
		return at
	}
	seen, now := h.SeenAt, time.Now()
	if seen.Before(time.Unix(0, 0)) || seen.After(now) {
		seen = now
	}
	root, apex := RootDomain(h.Host)
	isIP, ips, ports := net.ParseIP(h.Host) != nil, assetHosts(h.IPs, true), openPorts(h.Ports)
	if isIP {
		ips = []string{h.Host}
	}
	base := knownRow{hostAsset{Domain: h.Host, RootDomain: root, LastSeen: seen}, "known to AutoAR"}
	if len(ips) > 0 {
		base.IP, base.CSegment = ips[0], calcCSegment(ips[0])
	}

	self := base
	switch {
	case isIP:
		self.Type, self.Domain, self.RootDomain, self.OpenPorts = "ip", "", "", ports
	case apex:
		self.Type, self.IP, self.CSegment = "root_domain", "", ""
	default:
		self.Type = "subdomain"
		if cnames := assetHosts(h.CNAMEs, false); len(cnames) > 0 {
			self.RecordType, self.RecordValue = "CNAME", cnames
		} else if len(ips) > 0 {
			v6 := strings.Contains(ips[0], ":")
			self.RecordType = map[bool]string{false: "A", true: "AAAA"}[v6]
			self.RecordValue = slices.DeleteFunc(ips, func(ip string) bool { return strings.Contains(ip, ":") != v6 })
		}
	}
	if h.Live != nil {
		self.Summary += map[bool]string{false: ", did not answer", true: ", live"}[*h.Live]
	}
	out := []knownRow{self}

	have := map[string]bool{}
	web := map[int]bool{} // ports that a url is known for
	for _, u := range h.URLs[:min(len(h.URLs), hostURLs)] {
		at := usable(u.URL)
		if at == "" || have[at] {
			continue
		}
		have[at] = true
		r := base
		r.Type, r.ServiceType, r.URL = "service", "http", at
		_, r.Port, r.ServiceName = parseURL(at)
		if u.Status >= 100 && u.Status < 1000 {
			r.StatusCode = u.Status
		}
		r.PageTitle, r.Technologies = assetText(u.Title, 300), technologies(u.Technologies)
		web[r.Port] = true
		out = append(out, r)
	}
	for _, p := range ports {
		if isIP || web[p.Port] {
			continue
		}
		r := base
		r.IP, r.CSegment = "", ""
		r.Type, r.ServiceType, r.Port, r.ServiceName = "service", "other", p.Port, cmp.Or(p.Service, noService)
		out = append(out, r)
	}
	for _, e := range h.Endpoints[:min(len(h.Endpoints), hostEndpoints)] {
		at, method := usable(e.URL), strings.ToUpper(cmp.Or(e.Method, "GET"))
		if at == "" || !httpMethod.MatchString(method) || have[method+" "+at] {
			continue
		}
		have[method+" "+at] = true
		r := base
		r.Type, r.Method, r.URL = "endpoint", method, at
		_, r.Port, _ = parseURL(at)
		out = append(out, r)
	}
	return out
}

// addKnownRows writes rows inside a transaction and returns how many of them the hunt did
// not have. A name has one row, whatever its record type, and a port of a name one,
// whatever its service.
func (s *AssetStore) addKnownRows(taskID int64, rows []knownRow) (added int64, err error) {
	owners := map[string]*int64{}
	for i := range rows {
		r := &rows[i]
		key := r.RootDomain + " " + r.IP
		if _, ok := owners[key]; !ok {
			if owners[key], err = s.resolveCompanyForTask(r.RootDomain, r.IP, "", taskID); err != nil {
				return 0, err
			}
		}
		r.CompanyID = owners[key]
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return 0, err
	}
	const given = `WITH r AS (
  SELECT e.n, e.j->>'summary' AS summary, p.*
  FROM jsonb_array_elements($1::jsonb) WITH ORDINALITY AS e(j,n), jsonb_populate_record(NULL::assets, e.j) AS p
)`
	const sameName = `SELECT x.id FROM assets x WHERE x.type='subdomain' AND x.domain=r.domain
      ORDER BY COALESCE(x.record_type,'')=COALESCE(r.record_type,'') DESC, x.id LIMIT 1`
	const samePort = `SELECT x.id FROM assets x WHERE x.type='service' AND x.domain=r.domain AND x.port=r.port
      ORDER BY x.service_name=r.service_name DESC, x.id LIMIT 1`
	if _, err := s.tx.Exec(given+`
INSERT INTO assets(type,domain,root_domain,ip,c_segment,port,open_ports,record_type,record_value,url,service_type,service_name,
  status_code,page_title,technologies,method,company_id,company_source,last_seen,extra)
SELECT type,domain,root_domain,ip,c_segment,port,COALESCE(open_ports,'{}'),record_type,record_value,url,service_type,service_name,
  status_code,page_title,COALESCE(technologies,'{}'),method,company_id,'scope',last_seen,jsonb_build_object('autoar',extract(epoch FROM last_seen))
FROM r WHERE CASE WHEN type='subdomain' THEN NOT EXISTS (`+sameName+`) WHEN service_type='other' THEN NOT EXISTS (`+samePort+`) ELSE true END
ORDER BY n ON CONFLICT DO NOTHING`, string(raw)); err != nil {
		return 0, err
	}
	// The trigger on assets.task_ids finds the association made here and leaves it as it is.
	err = s.tx.QueryRow(given+`, m AS MATERIALIZED (
  SELECT r.*, CASE WHEN r.type='root_domain' THEN (SELECT x.id FROM assets x WHERE x.type='root_domain' AND x.domain=r.domain)
    WHEN r.type='ip' THEN (SELECT x.id FROM assets x WHERE x.type='ip' AND x.ip=r.ip)
    WHEN r.type='endpoint' THEN (SELECT x.id FROM assets x WHERE x.type='endpoint' AND x.url=r.url AND x.method=r.method)
    WHEN r.type='subdomain' THEN (`+sameName+`)
    WHEN r.service_type='http' THEN (SELECT x.id FROM assets x WHERE x.type='service' AND x.service_type='http' AND x.url=r.url)
    ELSE (`+samePort+`) END AS own
  FROM r
), v AS (
  SELECT a.id, r.summary,
    CASE WHEN mine AND later THEN COALESCE(r.ip,a.ip) ELSE COALESCE(NULLIF(a.ip,''),r.ip) END AS ip,
    CASE WHEN mine AND later THEN COALESCE(r.c_segment,a.c_segment) ELSE COALESCE(a.c_segment,r.c_segment) END AS c_segment,
    CASE WHEN mine AND later THEN COALESCE(r.status_code,a.status_code) ELSE COALESCE(a.status_code,r.status_code) END AS status_code,
    CASE WHEN mine AND later THEN COALESCE(r.page_title,a.page_title) ELSE COALESCE(NULLIF(a.page_title,''),r.page_title) END AS page_title,
    CASE WHEN mine AND r.record_type<>'' THEN r.record_type ELSE a.record_type END AS record_type,
    CASE WHEN mine AND r.record_type<>'' THEN r.record_value ELSE a.record_value END AS record_value,
    CASE WHEN mine THEN COALESCE(r.technologies,a.technologies)
      ELSE a.technologies||ARRAY(SELECT t FROM unnest(r.technologies) t WHERE t<>ALL(a.technologies)) END AS technologies,
    ARRAY(SELECT DISTINCT ON ((p->>'port')::int) p FROM unnest(CASE WHEN mine THEN r.open_ports||a.open_ports ELSE a.open_ports||r.open_ports END)
      WITH ORDINALITY AS o(p,n) ORDER BY (p->>'port')::int, COALESCE(p->>'service','')='', n) AS open_ports,
    CASE WHEN mine AND a.service_type='other' AND r.service_name<>'`+noService+`' THEN r.service_name ELSE a.service_name END AS service_name,
    GREATEST(a.last_seen,r.last_seen) AS last_seen,
    CASE WHEN mine THEN a.extra||jsonb_build_object('autoar',extract(epoch FROM GREATEST(a.last_seen,r.last_seen)))
      ELSE '{"autoar":0}'||a.extra END AS extra,
    CASE WHEN $2=ANY(a.task_ids) THEN a.task_ids ELSE a.task_ids||$2::bigint END AS task_ids
  FROM m r JOIN assets a ON a.id=r.own CROSS JOIN LATERAL (
    SELECT `+onlyAutoARKnows+` AS mine, r.last_seen>=a.last_seen AS later) w
), u AS (
  UPDATE assets a SET ip=v.ip, c_segment=v.c_segment, record_type=v.record_type, record_value=v.record_value, open_ports=v.open_ports,
    service_name=v.service_name, status_code=v.status_code, page_title=v.page_title, technologies=v.technologies, last_seen=v.last_seen, extra=v.extra, task_ids=v.task_ids
  FROM v WHERE a.id=v.id AND (a.ip,a.c_segment,a.record_type,a.record_value,a.open_ports,a.service_name,a.status_code,a.page_title,a.technologies,a.last_seen,a.extra,a.task_ids)
    IS DISTINCT FROM (v.ip,v.c_segment,v.record_type,v.record_value,v.open_ports,v.service_name,v.status_code,v.page_title,v.technologies,v.last_seen,v.extra,v.task_ids)
), l AS (
  INSERT INTO task_asset_links AS k (task_id,asset_id,source,source_summary) SELECT $2, id, 'autoar', summary FROM v
  ON CONFLICT (task_id,asset_id) DO UPDATE SET source_summary=EXCLUDED.source_summary
  WHERE k.source='autoar' AND k.source_summary<>EXCLUDED.source_summary RETURNING xmax=0 AS added
) SELECT count(*) FILTER (WHERE added) FROM l`, string(raw), taskID).Scan(&added)
	return added, err
}

// AssetUpdate is one asset as AutoAR reads it: the host it is about, with what this asset
// says of it.
type AssetUpdate struct {
	ID    int64    `json:"id"`
	Type  string   `json:"type"`
	Root  string   `json:"root,omitempty"`  // the registrable domain of a name
	Names []string `json:"names,omitempty"` // that point to an address
	Tasks []int64  `json:"tasks"`           // the hunts that recorded it
	KnownHost
}

const assetUpdatesSQL = `
SELECT a.id, (extract(epoch FROM a.updated_at)*1000000)::bigint, to_jsonb(a)-ARRAY['auth','params','extra'],
  COALESCE((SELECT jsonb_agg(t ORDER BY t) FROM unnest(a.task_ids) t WHERE NOT EXISTS (
    SELECT 1 FROM task_asset_links k WHERE k.asset_id=a.id AND k.task_id=t AND k.source IN ('autoar','company'))),'[]')
FROM assets a
WHERE (a.updated_at,a.id)>(to_timestamp($1/1000000.0),$2) AND a.updated_at<to_timestamp($3/1000000.0)
  AND a.type<>'app' AND NOT ` + onlyAutoARKnows + `
ORDER BY a.updated_at, a.id LIMIT $4`

// AssetUpdates lists up to limit assets that were recorded or changed after the cursor
// after, oldest first, and the cursor to continue from. Without one it starts at the
// first asset. more is set when limit was reached. An asset comes again whenever it is
// written again. Apps, and what only AutoAR knows, are left out. With now it does not wait
// for the newest ones to settle, for a look before assets are deleted: it can miss what is
// just being written, and next is good for that look only.
func (d *DB) AssetUpdates(ctx context.Context, after string, limit int, now bool) (out []AssetUpdate, next string, more bool, err error) {
	out = []AssetUpdate{}
	var at, id, until int64
	if n, _ := fmt.Sscanf(after, "%d-%d", &at, &id); n != 2 {
		at, id = 0, 0
	}
	// A row bears the time its transaction began and shows when that ends. So reading stops
	// before the oldest one still open: its rows would be behind the cursor.
	if err := d.QueryRowContext(ctx, `SELECT (extract(epoch FROM LEAST(now()-interval '5 seconds',
  GREATEST(min(xact_start),now()-interval '10 minutes')))*1000000)::bigint
FROM pg_stat_activity WHERE datname=current_database() AND backend_type='client backend'`).Scan(&until); err != nil {
		return nil, "", false, err
	}
	if now {
		until = time.Now().Add(time.Hour).UnixMicro()
	}
	rows, err := d.QueryContext(ctx, assetUpdatesSQL, at, id, until, limit)
	if err != nil {
		return nil, "", false, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var raw, tasks []byte
		if err := rows.Scan(&id, &at, &raw, &tasks); err != nil {
			return nil, "", false, err
		}
		n++
		var r hostAsset
		var u AssetUpdate
		// A field that an agent filled with something else stays empty.
		_, _ = json.Unmarshal(raw, &r), json.Unmarshal(tasks, &u.Tasks)
		if u.fill(r); u.Host != "" {
			out = append(out, u)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", false, err
	}
	if n < limit && at < until && !now { // nothing else is there
		at, id = until, 0
	}
	return out, fmt.Sprintf("%d-%d", at, id), n == limit, nil
}

// fill takes over what the row r says.
func (u *AssetUpdate) fill(r hostAsset) {
	u.ID, u.Type, u.Host, u.SeenAt = r.ID, r.Type, assetHost(cmp.Or(r.Domain, r.IP)), r.LastSeen
	if net.ParseIP(u.Host) == nil {
		u.Root, u.IPs = assetHost(r.RootDomain), assetHosts([]string{r.IP}, true)
	}
	at := assetURL(r.URL, u.Host)
	switch r.Type {
	case "ip":
		u.Ports, u.Names = openPorts(r.OpenPorts), assetHosts(r.BoundDomains, false)
	case "subdomain":
		values := strings.Split(strings.Join(r.RecordValue, ","), ",")
		if strings.EqualFold(r.RecordType, "CNAME") {
			u.CNAMEs = assetHosts(values, false)
		} else {
			u.IPs = assetHosts(append(values, u.IPs...), true)
		}
	case "service":
		u.Ports = openPorts([]PortService{{Port: r.Port, Service: r.ServiceName}})
		if at != "" {
			u.URLs = []KnownURL{{URL: at, Status: r.StatusCode, Title: assetText(r.PageTitle, 300), Technologies: technologies(r.Technologies)}}
			if live := r.StatusCode > 0; live {
				u.Live = &live
			}
		}
	case "endpoint":
		if at != "" && httpMethod.MatchString(r.Method) {
			u.Endpoints = []KnownEndpoint{{Method: r.Method, URL: at}}
		}
	}
}

// What is written on an asset comes from targets, scans and models. The functions below
// return it in the form the assets hold, and leave out what has none.

var (
	hostName   = regexp.MustCompile(`^(?:[a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]*[a-z0-9]$`)
	httpMethod = regexp.MustCompile(`^[A-Z]{1,20}$`)
)

func assetHost(raw string) string {
	d := CanonicalInterceptDomain(raw)
	if ip, ok := CanonicalInterceptIP(d); ok {
		return ip
	}
	if len(d) > 253 || !hostName.MatchString(d) {
		return ""
	}
	return d
}

// assetHosts returns the addresses in raw, or the names.
func assetHosts(raw []string, addresses bool) (out []string) {
	for _, h := range raw {
		h = assetHost(h)
		if h != "" && (net.ParseIP(h) != nil) == addresses && len(out) < hostNames && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// assetURL returns raw when it is a web address on host.
func assetURL(raw, host string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || assetHost(u.Hostname()) != host {
		return ""
	}
	at := normalizeURL(u.String())
	if _, port, _ := parseURL(at); port < 1 || port > 65535 || len(at) > assetURLMax {
		return ""
	}
	return at
}

func openPorts(raw []PortService) (out []PortService) {
	for _, p := range raw {
		if p.Port > 0 && p.Port <= 65535 && len(out) < hostPorts && !slices.ContainsFunc(out, func(o PortService) bool { return o.Port == p.Port }) {
			if p.Service = strings.ToLower(assetText(p.Service, 40)); p.Service == noService {
				p.Service = ""
			}
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b PortService) int { return a.Port - b.Port })
	return out
}

func technologies(raw []string) (out []string) {
	for _, t := range raw {
		if t = assetText(t, 100); t != "" && len(out) < hostTechnologies {
			out = append(out, t)
		}
	}
	return out
}

// assetText returns s as one line, cut after n characters.
func assetText(s string, n int) string {
	return truncateRunes(strings.Join(strings.FieldsFunc(strings.ToValidUTF8(s, ""), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " "), n)
}
