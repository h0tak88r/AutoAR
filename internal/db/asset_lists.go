package db

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The eight lists of the Assets page, over everything AutoAR knows: what the scans and the
// hunts found and what the scopes of the programs say. This file only reads.

// AssetTabs are the lists, in the order of the page.
var AssetTabs = []string{"programs", "domains", "subdomains", "ips", "endpoints", "js", "ports", "apps"}

// listedProgramRef names a program.
type listedProgramRef struct {
	Platform string `json:"platform"`
	Handle   string `json:"handle"`
	Name     string `json:"name"`
}

type listedProgram struct {
	listedProgramRef
	Domains    int      `json:"domains"`
	Subdomains int      `json:"subdomains"`
	Live       int      `json:"live"`
	Scope      []string `json:"scope"` // the first entries that are in scope
	ScopeTotal int      `json:"scope_total"`
}

// Times are unix seconds in all lists.

type listedDomain struct {
	ID         int64              `json:"id"`
	Domain     string             `json:"domain"`
	Programs   []listedProgramRef `json:"programs"`
	Subdomains int                `json:"subdomains"`
	Live       int                `json:"live"`
	Endpoints  int                `json:"endpoints"`
	Added      int64              `json:"added"`
}

type listedIP struct {
	IP         string       `json:"ip"`
	Net        string       `json:"net"`
	Hosts      []string     `json:"hosts"` // the first ones
	HostsTotal int          `json:"hosts_total"`
	Ports      []listedPort `json:"ports"` // the first ones
	PortsTotal int          `json:"ports_total"`
	LastSeen   int64        `json:"last_seen"`
}

type listedPort struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
}

type listedSubdomain struct {
	ID          int64              `json:"id"`
	Host        string             `json:"host"`
	Domain      string             `json:"domain"`
	Live        bool               `json:"live"`
	URL         string             `json:"url"`
	Status      int                `json:"status"` // of https when it answered, else of http
	HTTPStatus  int                `json:"http_status"`
	HTTPSStatus int                `json:"https_status"`
	Title       string             `json:"title"`
	Tech        []string           `json:"tech"`
	RecordType  string             `json:"record_type"` // CNAME, A, AAAA; "" when no record is known
	Records     []string           `json:"records"`
	IP          string             `json:"ip"`
	Programs    []listedProgramRef `json:"programs"`
	FirstSeen   int64              `json:"first_seen"`
	LastSeen    int64              `json:"last_seen"`
}

type listedApp struct {
	ID       int64            `json:"id"`
	Name     string           `json:"name"`
	BundleID string           `json:"bundle_id"`
	Platform string           `json:"platform"` // android, ios
	Program  listedProgramRef `json:"program"`
	InScope  bool             `json:"in_scope"`
	URL      string           `json:"url"`
}

type listedOpenPort struct {
	Host      string `json:"host"`
	URL       string `json:"url"` // "" for a port that no browser opens
	Port      int    `json:"port"`
	Service   string `json:"service"`
	IP        string `json:"ip"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
}

type listedEndpoint struct {
	ID        int64         `json:"id"`
	Method    string        `json:"method"`
	URL       string        `json:"url"`
	Host      string        `json:"host"`
	Path      string        `json:"path"`
	Params    []listedParam `json:"params"`
	Source    string        `json:"source"`
	FirstSeen int64         `json:"first_seen"`
	LastSeen  int64         `json:"last_seen"`
}

type listedParam struct {
	Name     string `json:"name"`
	Location string `json:"location"`
}

type listedScript struct {
	ID        int64  `json:"id"`
	URL       string `json:"url"` // the newest one of the file
	Host      string `json:"host"`
	Path      string `json:"path"`
	Endpoints int    `json:"endpoints"` // how many were found in it
	Source    string `json:"source"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
}

// assetList is how one list is read. In its SQL, EPOCH(column) is unix time.
type assetList struct {
	from    string
	only    string // what is in the list at all; "" = every row
	private string // what only private scans saw: it is for admins; "" = there is no such row
	order   string
	line    string // the name of a row in an export
	// The SQL of the fields of the search language, with the places to compare (see
	// assetSpot). "domain==" is for that operator and "record_type a" for that value.
	fields map[string]string
	words  []string // the fields that a bare word looks in
	rows   func(assetReader, assetPage) ([]any, error)
}

const (
	assetProgramIs  = `{ap.handle} OR {ap.name}`
	assetOfDomain   = `IN (SELECT d.id FROM domains d WHERE {d.domain})`
	assetOfProgram  = `IN (SELECT d.id FROM domains d JOIN asset_programs ap ON ap.domain = d.domain WHERE ` + assetProgramIs + `)`
	assetOfPlatform = `IN (SELECT d.id FROM domains d JOIN asset_programs ap ON ap.domain = d.domain WHERE {ap.platform})`
	assetHasIP      = `IN (SELECT a.host FROM asset_addresses a WHERE {a.ip})`
	assetNoCNAME    = `(s.cnames IS NULL OR s.cnames = '') AND LOWER(s.subdomain) IN ` // Postgres would misjudge a COALESCE
	assetNameOfIP   = `i.ip IN (SELECT a.ip FROM subdomains s JOIN asset_addresses a ON a.host = LOWER(s.subdomain) WHERE s.domain_id `
)

var assetLists map[string]assetList

func init() { // not a plain literal: the lists name the functions that read them
	assetLists = map[string]assetList{
		"programs": {
			from: `(SELECT platform, handle, MAX(program_name) AS name FROM program_scope_assets WHERE present = 1 GROUP BY platform, handle) p
				LEFT JOIN (SELECT ap.platform, ap.handle, COUNT(*) AS domains, SUM(COALESCE(c.names, 0)) AS names, SUM(COALESCE(c.live, 0)) AS live
					FROM asset_programs ap JOIN domains d ON d.domain = ap.domain
					LEFT JOIN (SELECT domain_id, COUNT(*) AS names, SUM(CASE WHEN is_live THEN 1 ELSE 0 END) AS live FROM subdomains GROUP BY domain_id) c ON c.domain_id = d.id
					GROUP BY ap.platform, ap.handle) n ON n.platform = p.platform AND n.handle = p.handle`,
			order: `COALESCE(n.names, 0) DESC, p.platform, p.handle`,
			line:  `p.handle`,
			fields: map[string]string{
				"program":  `{p.handle} OR {p.name}`,
				"platform": `{p.platform}`,
				"domain": `(p.platform, p.handle) IN (SELECT a.platform, a.handle FROM program_scope_assets a WHERE a.present = 1 AND a.in_scope = 1 AND ({a.asset}))
					OR (p.platform, p.handle) IN (SELECT ap.platform, ap.handle FROM asset_programs ap WHERE {ap.domain})`,
				"root_domain": `(p.platform, p.handle) IN (SELECT ap.platform, ap.handle FROM asset_programs ap WHERE {ap.domain})`,
			},
			words: []string{"program", "domain"},
			rows:  assetProgramRows,
		},
		"domains": {
			from:  `domains d`,
			order: `d.id DESC`,
			line:  `d.domain`,
			fields: map[string]string{
				"domain":      `{d.domain}`,
				"root_domain": `{d.domain}`,
				"program":     `d.id ` + assetOfProgram,
				"platform":    `d.id ` + assetOfPlatform,
				"live":        `EXISTS (SELECT 1 FROM subdomains s WHERE s.domain_id = d.id AND s.is_live)`,
			},
			words: []string{"domain", "program"},
			rows:  assetDomainRows,
		},
		"ips": {
			from:  `asset_ips i`,
			order: `i.last_seen DESC, i.ip`,
			line:  `i.ip`,
			fields: map[string]string{
				"ip":          `{i.ip}`,
				"domain":      `i.ip IN (SELECT a.ip FROM asset_addresses a WHERE {a.host})`,
				"domain==":    `i.ip IN (SELECT a.ip FROM asset_addresses a WHERE {a.host}) OR ` + assetNameOfIP + assetOfDomain + `)`,
				"root_domain": assetNameOfIP + assetOfDomain + `)`,
				"program":     assetNameOfIP + assetOfProgram + `)`,
				"platform":    assetNameOfIP + assetOfPlatform + `)`,
				"port": `i.ip IN (SELECT a.ip FROM asset_addresses a JOIN host_ports p ON p.host = a.host WHERE {p.port})
					OR i.ip IN (SELECT p.host FROM host_ports p WHERE {p.port})`,
				"service": `i.ip IN (SELECT a.ip FROM asset_addresses a JOIN host_ports p ON p.host = a.host WHERE {p.port})
					OR i.ip IN (SELECT p.host FROM host_ports p WHERE {p.port})`,
			},
			words: []string{"ip", "domain", "port", "service"},
			rows:  assetIPRows,
		},
		"subdomains": {
			from:  `subdomains s`,
			order: `s.id DESC`,
			line:  `s.subdomain`,
			fields: map[string]string{
				"domain":      `{s.subdomain}`,
				"domain==":    `{s.subdomain} OR s.domain_id ` + assetOfDomain,
				"root_domain": `s.domain_id ` + assetOfDomain,
				"ip":          `LOWER(s.subdomain) ` + assetHasIP,
				"url":         `{s.https_url} OR {s.http_url}`,
				"title":       `{s.fp_title}`,
				"tech":        `[COALESCE(s.techs, '')]`,
				"status":      `{CASE WHEN s.https_status > 0 THEN s.https_status ELSE s.http_status END}`,
				"cname":       `[COALESCE(s.cnames, '')]`,
				// As the rows show it: the CNAME, else what kind of address there is.
				"record_type":       `FALSE`,
				"record_type cname": `s.cnames <> ''`,
				"record_type a":     assetNoCNAME + `(SELECT a.host FROM asset_addresses a WHERE a.ip NOT LIKE '%:%')`,
				"record_type aaaa": assetNoCNAME + `(SELECT a.host FROM asset_addresses a WHERE a.ip LIKE '%:%'
					AND NOT EXISTS (SELECT 1 FROM asset_addresses b WHERE b.host = a.host AND b.ip NOT LIKE '%:%'))`,
				"program":  `s.domain_id ` + assetOfProgram,
				"platform": `s.domain_id ` + assetOfPlatform,
				"source":   `{s.source}`,
				"live":     `s.is_live`,
			},
			words: []string{"domain", "title", "tech", "cname", "status", "ip"},
			rows:  assetSubdomainRows,
		},
		"apps": {
			from:  `program_scope_assets a`,
			only:  `a.present = 1 AND a.type_class IN ('android', 'ios')`,
			order: `a.id DESC`,
			line:  `a.asset`,
			fields: map[string]string{
				"app": `{a.asset}`,
				// An entry is an id, or a store address with "id=<id>" or "/id<number>" in it.
				"bundle_id": `[REPLACE(REPLACE(REPLACE(a.asset, '/id', ','), '=', ','), '&', ',')]`,
				"platform":  `{a.type_class}`,
				"program":   `{a.handle} OR {a.program_name}`,
				"url":       `{a.asset}`,
			},
			words: []string{"app", "program"},
			rows:  assetAppRows,
		},
		"ports": {
			from:  `host_ports p LEFT JOIN subdomains s ON s.subdomain = p.host`,
			order: `p.first_seen DESC, p.host, p.port`,
			line:  `p.host || ':' || p.port`,
			fields: map[string]string{
				"domain":      `{p.host}`,
				"domain==":    `{p.host} OR p.host IN (SELECT h.subdomain FROM subdomains h WHERE h.domain_id ` + assetOfDomain + `)`, // ten times as fast as s.domain_id here
				"root_domain": `s.domain_id ` + assetOfDomain,
				// The host of an open port can be an address itself.
				"ip":       `LOWER(p.host) ` + assetHasIP + ` OR p.host IN (SELECT i.ip FROM asset_ips i WHERE {i.ip})`,
				"port":     `{p.port}`,
				"service":  `{p.port}`,
				"program":  `s.domain_id ` + assetOfProgram,
				"platform": `s.domain_id ` + assetOfPlatform,
				"live":     `s.is_live`,
			},
			words: []string{"domain", "service", "port", "ip"},
			rows:  assetPortRows,
		},
		"endpoints": {
			from:    `asset_endpoints e`,
			private: `e.private`,
			order:   `e.id DESC`,
			line:    `e.url`,
			fields: map[string]string{
				"domain":      `{e.host}`,
				"domain==":    `{e.host} OR {e.domain}`,
				"root_domain": `{e.domain}`,
				"ip":          `e.host ` + assetHasIP,
				"url":         `{e.url}`,
				"port":        `{CASE WHEN e.port > 0 THEN e.port WHEN e.url LIKE 'http:%' THEN 80 ELSE 443 END}`,
				"method":      `{e.method}`,
				"path":        `{e.path}`,
				// "id(query),qty(body)" without the places: the names alone.
				"param":    `[REPLACE(REPLACE(e.params, '(query)', ''), '(body)', '')]`,
				"program":  `e.domain IN (SELECT ap.domain FROM asset_programs ap WHERE ` + assetProgramIs + `)`,
				"platform": `e.domain IN (SELECT ap.domain FROM asset_programs ap WHERE {ap.platform})`,
				"source":   `{e.source}`,
			},
			words: []string{"url", "path", "param"},
			rows:  assetEndpointRows,
		},
		"js": {
			from:    `asset_scripts c`,
			private: `c.private`,
			order:   `c.last_seen DESC, c.id DESC`,
			line:    `c.url`,
			fields: map[string]string{
				"domain":      `{c.host}`,
				"domain==":    `{c.host} OR {c.domain}`,
				"root_domain": `{c.domain}`,
				"url":         `{c.url}`,
				"path":        `{c.path}`,
				"program":     `c.domain IN (SELECT ap.domain FROM asset_programs ap WHERE ` + assetProgramIs + `)`,
				"platform":    `c.domain IN (SELECT ap.domain FROM asset_programs ap WHERE {ap.platform})`,
				"source":      `{c.source}`,
			},
			words: []string{"url", "path"},
			rows:  assetScriptRows,
		},
	}
}

// AssetSearch is a search in one of the lists.
type AssetSearch struct {
	Ignored []string // the fields of the search that the list does not have
	list    assetList
	where   string
	args    []any
	private bool
}

// NewAssetSearch reads the search q for the list tab, one of AssetTabs. live leaves out what
// no live host has, in the lists that know it. Without private the endpoints and scripts that
// only private scans saw stay out: they are for admins.
func NewAssetSearch(tab, q string, live, private bool) (*AssetSearch, error) {
	list, ok := assetLists[tab]
	if !ok {
		return nil, &AssetSearchError{Message: "There is no list " + strconv.Quote(tab)}
	}
	node, err := parseAssetSearch(q)
	if err != nil {
		return nil, err
	}
	where := []string{"TRUE"}
	if list.only != "" {
		where = append(where, list.only)
	}
	if live && list.fields["live"] != "" {
		where = append(where, list.fields["live"])
	}
	if list.private != "" && !private {
		where = append(where, "NOT "+list.private)
	}
	w := assetWhere{list: list}
	if node != nil {
		where = append(where, w.sql(*node))
	}
	return &AssetSearch{Ignored: w.ignored, list: list, where: strings.Join(where, " AND "), args: w.args, private: private}, nil
}

// ErrAssetsSlow is a search that the database gave up on.
var ErrAssetsSlow = errors.New("This search takes too long. Add something that makes it narrower")

// Key stands for the rows that the search finds: two searches with one key find the same.
func (s *AssetSearch) Key() string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s %s %#v", s.list.from, s.where, s.args)) // the text of a long one takes 100 KB
	return string(sum[:])
}

type assetReader struct {
	conn    triageConn
	private bool
}

func (r assetReader) query(q string, scan func(rowScanner) error, args ...any) error {
	return r.conn.query(assetEpoch.ReplaceAllString(q, `EXTRACT(EPOCH FROM $1::timestamptz)::bigint`), scan, args...)
}

var assetEpoch = regexp.MustCompile(`EPOCH\(([a-z_.]+)\)`)

// assetReads lets three searches read at a time. A heavy one takes seconds, and the rest of
// AutoAR needs connections to the database too.
var assetReads = make(chan struct{}, 3)

// read runs f with every table in place. It can only read, and a statement
// ends after ten seconds: the scans need the database at the same time.
func (s *AssetSearch) read(f func(assetReader) error) error {
	if err := ensureHostPorts(); err != nil {
		return err
	}
	if _, err := programScopeAssetsDB(); err != nil {
		return err
	}
	if _, err := fingerprintDB(); err != nil {
		return err
	}
	if _, err := ensureAssetTables(); err != nil {
		return err
	}
	db, err := storeConn()
	if err != nil {
		return err
	}
	d := db.p
	assetReads <- struct{}{}
	defer func() { <-assetReads }()
	tx, err := d.pool.BeginTx(d.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(d.ctx) }()
	if _, err := tx.Exec(d.ctx, `SET LOCAL statement_timeout = '10s'; SET LOCAL jit = off; SET LOCAL work_mem = '32MB'`); err != nil {
		return err
	}
	err = f(assetReader{conn: pgProgramAssetsTx{p: d, tx: tx}, private: s.private})
	if e := (*pgconn.PgError)(nil); errors.As(err, &e) && e.Code == "57014" {
		return ErrAssetsSlow
	}
	return err
}

// Count is the exact number of rows that match.
func (s *AssetSearch) Count() (n int, err error) {
	err = s.read(func(r assetReader) error {
		return r.query(`SELECT COUNT(*) FROM `+s.list.from+` WHERE `+s.where, func(row rowScanner) error { return row.Scan(&n) }, s.args...)
	})
	return n, err
}

// Rows reads limit rows from offset on, newest first, scripts by when they were last seen (a
// script keeps its row when it gets a new version), programs by their number of subdomains.
// total is what Count said: a search that finds little must not walk through the whole list
// in its order, which is what Postgres does when it expects to find more.
func (s *AssetSearch) Rows(total, limit, offset int) (items []any, err error) {
	page := assetPage{AssetSearch: s, limit: limit, offset: offset, id: "id"}
	if total < 100000 {
		page.id = "id + 0" // no index has this: all that match are found first, then put in order
	}
	err = s.read(func(r assetReader) error {
		items, err = s.list.rows(r, page)
		return err
	})
	return items, err
}

// Names calls f with the name of every row that matches.
func (s *AssetSearch) Names(f func(string) error) error {
	oneLine := func(r rune) rune {
		if unicode.IsControl(r) { // some hosts and scopes have them, and a terminal obeys them
			return ' '
		}
		return r
	}
	return s.read(func(r assetReader) error {
		return r.query(`SELECT `+s.list.line+` FROM `+s.list.from+` WHERE `+s.where+` ORDER BY `+s.list.order, func(row rowScanner) error {
			var name string
			if err := row.Scan(&name); err != nil {
				return err
			}
			return f(strings.Map(oneLine, name))
		}, s.args...)
	})
}

// assetPage is the part of a list that is asked for.
type assetPage struct {
	*AssetSearch
	limit, offset int
	id            string // how the rows are put in the order of their id, see Rows
}

// sql selects cols of the page's rows; its arguments are pageArgs.
func (p assetPage) sql(cols string) string {
	return `SELECT ` + cols + ` FROM ` + p.list.from + ` WHERE ` + p.where + ` ORDER BY ` + strings.Replace(p.list.order, `.id `, `.`+p.id+` `, 1) + ` LIMIT ? OFFSET ?`
}

func (p assetPage) pageArgs() []any { return append(append([]any{}, p.args...), p.limit, p.offset) }

func assetProgramRows(r assetReader, p assetPage) (items []any, err error) {
	byRef := map[[2]string]*listedProgram{}
	var in []string
	var args []any
	err = r.query(p.sql(`p.platform, p.handle, p.name, COALESCE(n.domains, 0), COALESCE(n.names, 0), COALESCE(n.live, 0)`), func(row rowScanner) error {
		a := &listedProgram{Scope: []string{}}
		err := row.Scan(&a.Platform, &a.Handle, &a.Name, &a.Domains, &a.Subdomains, &a.Live)
		items = append(items, a)
		byRef[[2]string{a.Platform, a.Handle}] = a
		in, args = append(in, "(?, ?)"), append(args, a.Platform, a.Handle)
		return err
	}, p.pageArgs()...)
	if err != nil || len(items) == 0 {
		return items, err
	}
	err = r.query(`SELECT platform, handle, asset, total FROM (SELECT platform, handle, asset, COUNT(*) OVER (PARTITION BY platform, handle) AS total,
			ROW_NUMBER() OVER (PARTITION BY platform, handle ORDER BY CASE type_class WHEN 'web' THEN 0 ELSE 1 END, asset) AS n
			FROM program_scope_assets WHERE present = 1 AND in_scope = 1 AND (platform, handle) IN (VALUES `+strings.Join(in, ", ")+`)) x
		WHERE n <= 6 ORDER BY platform, handle, n`, func(row rowScanner) error {
		var ref [2]string
		var asset string
		var total int
		err := row.Scan(&ref[0], &ref[1], &asset, &total)
		if a := byRef[ref]; a != nil {
			a.Scope, a.ScopeTotal = append(a.Scope, asset), total
		}
		return err
	}, args...)
	return items, err
}

func assetDomainRows(r assetReader, p assetPage) (items []any, err error) {
	byID, byName := map[int64]*listedDomain{}, map[string]*listedDomain{}
	var ids, names []string
	err = r.query(`SELECT d.id, d.domain, EPOCH(d.created_at) FROM domains d WHERE d.id IN (`+p.sql(`d.id`)+`) ORDER BY d.id DESC`, func(row rowScanner) error {
		a := &listedDomain{Programs: []listedProgramRef{}}
		var added *int64
		err := row.Scan(&a.ID, &a.Domain, &added)
		if added != nil {
			a.Added = *added
		}
		items = append(items, a)
		byID[a.ID], byName[a.Domain] = a, a
		ids, names = append(ids, strconv.FormatInt(a.ID, 10)), append(names, a.Domain)
		return err
	}, p.pageArgs()...)
	if err != nil || len(items) == 0 {
		return items, err
	}
	err = r.query(`SELECT domain_id, COUNT(*), SUM(CASE WHEN is_live THEN 1 ELSE 0 END) FROM subdomains WHERE domain_id IN (`+strings.Join(ids, ",")+`) GROUP BY domain_id`, func(row rowScanner) error {
		var id int64
		var all, live int
		err := row.Scan(&id, &all, &live)
		if a := byID[id]; a != nil {
			a.Subdomains, a.Live = all, live
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	err = eachPart(names, func(in string, args []any) error {
		q := `SELECT domain, COUNT(*) FROM asset_endpoints e WHERE domain IN ` + in
		if !r.private {
			q += ` AND NOT e.private`
		}
		return r.query(q+` GROUP BY domain`, func(row rowScanner) error {
			var name string
			var n int
			err := row.Scan(&name, &n)
			if a := byName[name]; a != nil {
				a.Endpoints = n
			}
			return err
		}, args...)
	})
	if err != nil {
		return nil, err
	}
	programs, err := r.programsOf(names)
	for name, a := range byName {
		a.Programs = append(a.Programs, programs[name]...)
	}
	return items, err
}

func assetIPRows(r assetReader, p assetPage) (items []any, err error) {
	byIP := map[string]*listedIP{}
	var ips []string
	err = r.query(`SELECT i.ip, i.net, i.hosts, i.last_seen FROM asset_ips i WHERE i.ip IN (`+p.sql(`i.ip`)+`) ORDER BY i.last_seen DESC, i.ip`, func(row rowScanner) error {
		a := &listedIP{Hosts: []string{}, Ports: []listedPort{}}
		err := row.Scan(&a.IP, &a.Net, &a.HostsTotal, &a.LastSeen)
		items = append(items, a)
		byIP[a.IP], ips = a, append(ips, a.IP)
		return err
	}, p.pageArgs()...)
	if err != nil {
		return nil, err
	}
	err = eachPart(ips, func(in string, args []any) error {
		err := r.query(`SELECT ip, host FROM (SELECT ip, host, ROW_NUMBER() OVER (PARTITION BY ip ORDER BY host) AS n FROM asset_addresses WHERE ip IN `+in+`) x
			WHERE n <= 5 ORDER BY ip, host`, func(row rowScanner) error {
			var ip, host string
			err := row.Scan(&ip, &host)
			if a := byIP[ip]; a != nil {
				a.Hosts = append(a.Hosts, host)
			}
			return err
		}, args...)
		if err != nil {
			return err
		}
		return r.query(`SELECT a.ip, p.port FROM asset_addresses a JOIN host_ports p ON p.host = a.host WHERE a.ip IN `+in+`
			UNION SELECT p.host, p.port FROM host_ports p WHERE p.host IN `+in+` ORDER BY 1, 2`, func(row rowScanner) error {
			var ip string
			var port int
			err := row.Scan(&ip, &port)
			if a := byIP[ip]; a != nil {
				if a.PortsTotal++; a.PortsTotal <= 20 {
					a.Ports = append(a.Ports, listedPort{port, ServiceName(port)})
				}
			}
			return err
		}, append(args, args...)...)
	})
	return items, err
}

func assetSubdomainRows(r assetReader, p assetPage) (items []any, err error) {
	var list []*listedSubdomain
	var hosts, domains []string
	err = r.query(knownHostSelect+`WHERE s.id IN (`+p.sql(`s.id`)+`) ORDER BY s.id DESC`, func(row rowScanner) error {
		h, err := scanKnownHost(row)
		a := &listedSubdomain{ID: h.ID, Host: h.Subdomain, Domain: h.Domain, Live: h.IsLive, URL: h.BestURL(),
			Status: h.HTTPSStatus, HTTPStatus: h.HTTPStatus, HTTPSStatus: h.HTTPSStatus, Title: h.Title, Tech: assetWords(h.Techs),
			Records: assetWords(h.CNAMEs), Programs: []listedProgramRef{}, FirstSeen: h.FoundAt, LastSeen: h.SeenAt}
		if a.Status <= 0 {
			a.Status = h.HTTPStatus
		}
		list, items = append(list, a), append(items, a)
		hosts, domains = append(hosts, strings.ToLower(a.Host)), append(domains, a.Domain)
		return err
	}, p.pageArgs()...)
	if err != nil {
		return nil, err
	}
	ips, err := r.addressesOf(hosts)
	if err != nil {
		return nil, err
	}
	programs, err := r.programsOf(domains)
	for i, a := range list {
		a.Programs = append(a.Programs, programs[a.Domain]...)
		if known := ips[hosts[i]]; len(known) > 0 {
			a.IP = known[0]
			if len(a.Records) == 0 {
				a.RecordType, a.Records = "A", known
				if strings.Contains(a.IP, ":") {
					a.RecordType = "AAAA"
				}
				continue
			}
		}
		if len(a.Records) > 0 {
			a.RecordType = "CNAME"
		}
	}
	return items, err
}

func assetAppRows(r assetReader, p assetPage) (items []any, err error) {
	err = r.query(p.sql(`a.id, a.asset, a.type_class, a.platform, a.handle, a.program_name, a.in_scope`), func(row rowScanner) error {
		a := &listedApp{}
		var entry string
		var inScope any
		err := row.Scan(&a.ID, &entry, &a.Platform, &a.Program.Platform, &a.Program.Handle, &a.Program.Name, &inScope)
		a.InScope = truthy(inScope)
		a.Name, a.BundleID, a.URL = appOfEntry(entry, a.Platform)
		items = append(items, a)
		return err
	}, p.pageArgs()...)
	return items, err
}

var (
	appStoreID = regexp.MustCompile(`^(?:.*/)?id([0-9]+)`)
	appPackage = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$`)
)

// appOfEntry reads an app of a scope: the address in a store, the id, or only a name.
func appOfEntry(entry, platform string) (name, id, link string) {
	entry = strings.TrimSpace(entry)
	u, err := url.Parse(entry)
	switch {
	case err == nil && (u.Scheme == "https" || u.Scheme == "http"):
		link = entry
		if id = u.Query().Get("id"); id != "" {
			return id, id, link
		}
		if m := appStoreID.FindStringSubmatch(u.Path); m != nil {
			parts := strings.Split(strings.Trim(u.Path, "/"), "/")
			if len(parts) > 1 && parts[len(parts)-2] != "app" {
				return parts[len(parts)-2], m[1], link
			}
			return m[1], m[1], link
		}
	case platform == ProgramAssetIOS && strings.Trim(entry, "0123456789") == "" && entry != "":
		return entry, entry, "https://apps.apple.com/app/id" + entry
	case appPackage.MatchString(entry):
		id = entry
		if platform == ProgramAssetAndroid {
			link = "https://play.google.com/store/apps/details?id=" + entry
		}
	}
	return entry, id, link
}

func assetPortRows(r assetReader, p assetPage) (items []any, err error) {
	var list []*listedOpenPort
	var hosts []string
	err = r.query(p.sql(`p.host, p.port, p.protocol, p.first_seen, p.last_seen`), func(row rowScanner) error {
		a := &listedOpenPort{}
		var protocol string
		err := row.Scan(&a.Host, &a.Port, &protocol, &a.FirstSeen, &a.LastSeen)
		a.Service = ServiceName(a.Port)
		switch at := net.JoinHostPort(a.Host, strconv.Itoa(a.Port)); {
		case protocol != "" && protocol != "tcp":
			a.Service = strings.TrimPrefix(a.Service+"/"+protocol, "/")
		case strings.HasPrefix(a.Service, "https"):
			a.URL = "https://" + at
		case strings.HasPrefix(a.Service, "http"):
			a.URL = "http://" + at
		}
		list, items, hosts = append(list, a), append(items, a), append(hosts, strings.ToLower(a.Host))
		return err
	}, p.pageArgs()...)
	if err != nil {
		return nil, err
	}
	ips, err := r.addressesOf(hosts)
	for i, a := range list {
		if known := ips[hosts[i]]; len(known) > 0 {
			a.IP = known[0]
		} else if net.ParseIP(a.Host) != nil {
			a.IP = a.Host
		}
	}
	return items, err
}

func assetEndpointRows(r assetReader, p assetPage) (items []any, err error) {
	err = r.query(`SELECT e.id, e.method, e.url, e.host, e.path, e.params, e.source, e.first_seen, e.last_seen FROM asset_endpoints e
		WHERE e.id IN (`+p.sql(`e.id`)+`) ORDER BY e.id DESC`, func(row rowScanner) error {
		a := &listedEndpoint{Params: []listedParam{}}
		var params string
		err := row.Scan(&a.ID, &a.Method, &a.URL, &a.Host, &a.Path, &params, &a.Source, &a.FirstSeen, &a.LastSeen)
		for _, param := range assetWords(params) {
			name, location, _ := strings.Cut(strings.TrimSuffix(param, ")"), "(")
			a.Params = append(a.Params, listedParam{name, location})
		}
		items = append(items, a)
		return err
	}, p.pageArgs()...)
	return items, err
}

func assetScriptRows(r assetReader, p assetPage) (items []any, err error) {
	byKey, found := map[string]*listedScript{}, map[string]map[string]bool{}
	err = r.query(`SELECT c.id, c.key, c.host, c.path, c.url, c.source, c.first_seen, c.last_seen FROM asset_scripts c
		WHERE c.id IN (`+p.sql(`c.id`)+`) ORDER BY c.last_seen DESC, c.id DESC`, func(row rowScanner) error {
		a := &listedScript{}
		var key string
		err := row.Scan(&a.ID, &key, &a.Host, &a.Path, &a.URL, &a.Source, &a.FirstSeen, &a.LastSeen)
		items = append(items, a)
		byKey[key], found[key] = a, map[string]bool{}
		return err
	}, p.pageArgs()...)
	if err != nil || len(items) == 0 {
		return items, err
	}
	// What was found in a script is kept with the address that the script had then.
	var args []any
	for _, a := range byKey {
		if at := any("%://" + likeEscape(a.Host) + "%"); !slices.Contains(args, at) {
			args = append(args, at)
		}
	}
	for _, in := range []struct{ table, script, endpoints string }{{"js_endpoints", "source_js", "endpoint"}, {"js_monitor_files", "url", "endpoints"}} {
		ofHost := `LOWER(` + in.script + `) LIKE ? ESCAPE '!'`
		err = r.query(`SELECT `+in.script+`, `+in.endpoints+` FROM `+in.table+` WHERE `+ofHost+strings.Repeat(` OR `+ofHost, len(args)-1), func(row rowScanner) error {
			var script, text string
			err := row.Scan(&script, &text)
			route, _ := NewAssetRoute(script, "", nil)
			if in := found[route.Key()]; in != nil {
				names := []string{text}
				_ = json.Unmarshal([]byte(text), &names) // the JS monitor keeps a list
				for _, name := range names {
					in[name] = true
				}
			}
			return err
		}, args...)
		if err != nil {
			return nil, err
		}
	}
	for key, a := range byKey {
		a.Endpoints = len(found[key])
	}
	return items, nil
}

// assetWords splits a text that lists its values with commas.
func assetWords(s string) []string {
	out := []string{}
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" && v != "[]" && v != "null" {
			out = append(out, v)
		}
	}
	return out
}

func (r assetReader) addressesOf(hosts []string) (map[string][]string, error) {
	out := map[string][]string{}
	return out, eachPart(hosts, func(in string, args []any) error {
		// IPv4 first.
		return r.query(`SELECT host, ip FROM asset_addresses WHERE host IN `+in+` ORDER BY CASE WHEN ip LIKE '%:%' THEN 1 ELSE 0 END, ip`, func(row rowScanner) error {
			var host, ip string
			err := row.Scan(&host, &ip)
			out[host] = append(out[host], ip)
			return err
		}, args...)
	})
}

func (r assetReader) programsOf(domains []string) (map[string][]listedProgramRef, error) {
	out := map[string][]listedProgramRef{}
	return out, eachPart(domains, func(in string, args []any) error {
		return r.query(`SELECT domain, platform, handle, name FROM asset_programs WHERE domain IN `+in+` ORDER BY platform, handle`, func(row rowScanner) error {
			var domain string
			var p listedProgramRef
			err := row.Scan(&domain, &p.Platform, &p.Handle, &p.Name)
			out[domain] = append(out[domain], p)
			return err
		}, args...)
	})
}
