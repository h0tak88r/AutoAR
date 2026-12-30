package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// =====================================================================
// Unified assets table
// =====================================================================

// Asset is a row in the assets table.
type Asset struct {
	ID         int64   `json:"id"`
	Type       string  `json:"type"`
	CompanyID  *int64  `json:"company_id,omitempty"`
	TaskIDs    []int64 `json:"task_ids"`
	Domain     string  `json:"domain,omitempty"`
	RootDomain string  `json:"root_domain,omitempty"`
	IP         string  `json:"ip,omitempty"`
	CSegment   string  `json:"c_segment,omitempty"`
	Port       *int    `json:"port,omitempty"`
	ICP        string  `json:"icp,omitempty"`
	// ip fields
	BoundDomains []string         `json:"bound_domains,omitempty"`
	OpenPorts    []map[string]any `json:"open_ports,omitempty"`
	// subdomain fields
	RecordType  string   `json:"record_type,omitempty"`
	RecordValue []string `json:"record_value,omitempty"`
	// app fields
	BundleID       string `json:"bundle_id,omitempty"`
	AppName        string `json:"app_name,omitempty"`
	Category       string `json:"category,omitempty"`
	AppDescription string `json:"app_description,omitempty"`
	AppICP         string `json:"app_icp,omitempty"`
	// service fields
	URL           string           `json:"url,omitempty"`
	ServiceType   string           `json:"service_type,omitempty"`
	ServiceName   string           `json:"service_name,omitempty"`
	FaviconMMH3   string           `json:"favicon_mmh3,omitempty"`
	StatusCode    *int             `json:"status_code,omitempty"`
	ContentLength *int64           `json:"content_length,omitempty"`
	PageTitle     string           `json:"page_title,omitempty"`
	Technologies  []string         `json:"technologies,omitempty"`
	Auth          []map[string]any `json:"auth,omitempty"`
	// endpoint fields
	Method string           `json:"method,omitempty"`
	Params []map[string]any `json:"params,omitempty"`
	// meta
	Extra             map[string]any `json:"extra,omitempty"`
	LastSeen          string         `json:"last_seen"`
	TaskSource        string         `json:"task_source,omitempty"`
	TaskSourceSummary string         `json:"task_source_summary,omitempty"`
	TaskSourceNodeID  *int64         `json:"task_source_node_id,omitempty"`
}

// AuthItem is one entry in the auth array.
type AuthItem struct {
	Type        string `json:"type,omitempty"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	Token       string `json:"token,omitempty"`
	Description string `json:"description,omitempty"`
}

// ParamItem is one entry in the params array.
type ParamItem struct {
	Location string `json:"location"`
	Name     string `json:"name"`
	Value    string `json:"value,omitempty"`
	Type     string `json:"type,omitempty"`
}

// PortService is one entry in open_ports: {"port":22,"service":"ssh"}.
type PortService struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

// AssetStore operates on the assets table.
type AssetStore struct {
	db      *DB
	company *CompanyStore
	tx      *sql.Tx
}

// Assets returns the asset store.
func (d *DB) Assets() *AssetStore {
	return &AssetStore{db: d, company: d.Companies()}
}

// WithTx returns a store that writes on tx and does not commit it.
func (s *AssetStore) WithTx(tx *sql.Tx) *AssetStore {
	if s == nil {
		return nil
	}
	cp := *s
	cp.tx = tx
	return &cp
}

// Companies returns the company store associated with this asset store.
func (s *AssetStore) Companies() *CompanyStore { return s.company }

// withCompanyScopeMutation serializes scope resolution and every asset write
// that consumes its result in one transaction. Nested asset side effects reuse
// the same transaction through the scoped store.
func (s *AssetStore) withCompanyScopeMutation(fn func(*AssetStore) (int64, error)) (int64, error) {
	if s.tx != nil {
		return fn(s)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return 0, err
	}
	scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
	id, err := fn(scoped)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// resolveCompanyForTask prefers the company scope of the task writing the
// asset, then falls back to the global attribution lookup. This keeps a fresh
// company's writes attributable to that company when its scope overlaps an
// older company on a reused IP:port.
func (s *AssetStore) resolveCompanyForTask(rootDomain, ipStr, icp string, taskID int64) (*int64, error) {
	var q companyScopeQueryer = s.db
	if s.tx != nil {
		q = s.tx
	}
	if cid, err := resolveCompanyForTaskWithICP(q, taskID, rootDomain, ipStr, icp); err != nil || cid != nil {
		return cid, err
	}
	return resolveCompanyWithICP(q, rootDomain, ipStr, icp)
}

// =====================================================================
// Helpers
// =====================================================================

func taskIDArray(taskID int64) string {
	if taskID > 0 {
		return fmt.Sprintf("{%d}", taskID)
	}
	return "{}"
}

// calcCSegment computes the /24 (IPv4) or /48 (IPv6) network for an IP string.
func calcCSegment(ipStr string) string {
	if ipStr == "" {
		return ""
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		// IPv4 /24, from the address itself: an IPv4-mapped IPv6 spelling
		// (::ffff:10.1.2.3) has no dotted quad of its own to split.
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	// IPv6 /48
	_, ipnet, err := net.ParseCIDR(ipStr + "/48")
	if err != nil {
		return ""
	}
	return ipnet.String()
}

// normalizeURL lowercases scheme and host, drops userinfo (credentials must
// never reach assets.url), strips an explicit default port (:80 for http,
// :443 for https), and strips trailing slash from bare roots.
func normalizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return stripURLUserinfo(raw)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	if u.Hostname() != "" {
		if port := u.Port(); (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
			u.Host = strings.TrimSuffix(u.Host, ":"+port)
		} else if port == "" && strings.HasSuffix(u.Host, ":") {
			u.Host = strings.TrimSuffix(u.Host, ":")
		}
	}
	u.User = nil
	s := u.String()
	if strings.HasSuffix(s, "/") && u.Path == "/" && u.RawQuery == "" && u.Fragment == "" {
		s = strings.TrimSuffix(s, "/")
	}
	return s
}

// explicitDefaultPortURL returns the legacy explicit-default-port spelling
// (:80 for http, :443 for https) for a canonical portless URL, or "" if the
// URL is not http/https, has no host, or already carries a port.
func explicitDefaultPortURL(normURL string) string {
	u, err := url.Parse(normURL)
	if err != nil || u.Hostname() == "" || u.Port() != "" {
		return ""
	}
	var defPort string
	switch u.Scheme {
	case "http":
		defPort = "80"
	case "https":
		defPort = "443"
	default:
		return ""
	}
	u.Host = strings.TrimSuffix(u.Host, ":") + ":" + defPort
	return u.String()
}

// rekeyLegacyDefaultPortAsset updates a legacy explicit-default-port row in
// place to normURL when no canonical row exists yet, preserving its asset ID
// and dependent references across upgrade. A concurrent insert racing on the
// same canonical key rolls back only the savepoint and lets ON CONFLICT run.
func rekeyLegacyDefaultPortAsset(tx *sql.Tx, assetType, normURL, method string) error {
	legacyURL := explicitDefaultPortURL(normURL)
	if legacyURL == "" || legacyURL == normURL {
		return nil
	}
	if _, err := tx.Exec(`SAVEPOINT rekey_legacy_default_port`); err != nil {
		return err
	}
	var err error
	switch assetType {
	case "service":
		_, err = tx.Exec(`
UPDATE assets
SET url = $1
WHERE type = 'service' AND service_type = 'http' AND url = $2
  AND NOT EXISTS (SELECT 1 FROM assets WHERE type = 'service' AND service_type = 'http' AND url = $1)`,
			normURL, legacyURL)
	case "endpoint":
		_, err = tx.Exec(`
UPDATE assets
SET url = $1
WHERE type = 'endpoint' AND url = $2 AND method = $3
  AND NOT EXISTS (SELECT 1 FROM assets WHERE type = 'endpoint' AND url = $1 AND method = $3)`,
			normURL, legacyURL, method)
	}
	if err != nil {
		_, _ = tx.Exec(`ROLLBACK TO SAVEPOINT rekey_legacy_default_port`)
		_, _ = tx.Exec(`RELEASE SAVEPOINT rekey_legacy_default_port`)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil
		}
		return err
	}
	_, err = tx.Exec(`RELEASE SAVEPOINT rekey_legacy_default_port`)
	return err
}

// stripURLUserinfo removes scheme://userinfo@ when url.Parse cannot. The
// userinfo is the span before the last @ that still sits in the authority.
func stripURLUserinfo(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	authEnd := len(rest)
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		authEnd = j
	}
	at := strings.LastIndex(rest[:authEnd], "@")
	if at < 0 {
		return raw
	}
	return raw[:i+3] + rest[at+1:]
}

// parseURL extracts domain, port, service_name from a URL.
func parseURL(raw string) (domain string, port int, serviceName string) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0, ""
	}
	domain = strings.ToLower(u.Hostname())
	port = defaultPort(strings.ToLower(u.Scheme), u.Port())
	switch strings.ToLower(u.Scheme) {
	case "https":
		serviceName = "HTTPS"
	case "http":
		serviceName = "HTTP"
	default:
		serviceName = strings.ToUpper(u.Scheme)
	}
	return
}

func marshalJSONBArray(items []map[string]any) (string, error) {
	if len(items) == 0 {
		return "{}", nil
	}
	parts := make([]string, len(items))
	for i, m := range items {
		b, err := json.Marshal(m)
		if err != nil {
			return "", err
		}
		// PostgreSQL array literal for jsonb[]: each element must be
		// double-quoted with internal backslashes and double-quotes escaped.
		s := strings.ReplaceAll(string(b), `\`, `\\`)
		s = strings.ReplaceAll(s, `"`, `\"`)
		parts[i] = `"` + s + `"`
	}
	return "{" + strings.Join(parts, ",") + "}", nil
}

func marshalStringArray(items []string) string {
	if len(items) == 0 {
		return "{}"
	}
	escaped := make([]string, len(items))
	for i, s := range items {
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, `"`, `\"`)
		escaped[i] = `"` + s + `"`
	}
	return "{" + strings.Join(escaped, ",") + "}"
}

func marshalPortServices(ps []PortService) (string, error) {
	items := make([]map[string]any, len(ps))
	for i, p := range ps {
		items[i] = map[string]any{"port": p.Port, "service": p.Service}
	}
	return marshalJSONBArray(items)
}

// nullableInt64 returns sql.NullInt64.
func nullableInt(v int) interface{} {
	if v == 0 {
		return nil
	}
	return v
}

// =====================================================================
// UpsertRootDomain
// =====================================================================

// UpsertRootDomainReq is the input for UpsertRootDomain.
type UpsertRootDomainReq struct {
	Domain string
	ICP    string
	TaskID int64
}

// UpsertRootDomain idempotently inserts or merges a root domain asset.
func (s *AssetStore) UpsertRootDomain(req UpsertRootDomainReq) (int64, error) {
	domain := DomainKey(req.Domain)
	if domain == "" {
		return 0, fmt.Errorf("domain is required")
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) {
			return scoped.UpsertRootDomain(req)
		})
	}
	companyID, err := s.resolveCompanyForTask(domain, "", req.ICP, req.TaskID)
	if err != nil {
		return 0, err
	}

	taskIDs := taskIDArray(req.TaskID)

	var id int64
	err = s.tx.QueryRow(`
INSERT INTO assets(type, domain, root_domain, icp, company_id, company_source, task_ids)
VALUES ('root_domain', $1, $1, $2, $3, 'scope', $4::bigint[])
ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
    icp        = CASE WHEN `+upsertOwnerChanged+` THEN EXCLUDED.icp ELSE COALESCE(EXCLUDED.icp, assets.icp) END,
    `+upsertCompanyKeepExplicit+`
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    extra      = CASE WHEN `+upsertOwnerChanged+` THEN EXCLUDED.extra ELSE assets.extra || EXCLUDED.extra END,
    last_seen  = now()
RETURNING id`, domain, nullIfEmpty(req.ICP), companyID, taskIDs).Scan(&id)
	return id, err
}

// ErrAssetIPInvalid marks a non-address value in an asset's ip field. Both
// insert_assets and the asset API report it per item with the item index, so one
// bad entry never costs the rest of the batch.
var ErrAssetIPInvalid = errors.New("invalid asset ip")

// ValidateAssetIP keeps hostnames out of assets.ip. Network attribution casts
// that column to inet (see try_inet in schema.sql), so a hostname stored here is
// silently invisible to every IP/CIDR scope rule — the asset simply never gets
// attributed and nobody can tell why. The message states the fix rather than
// just the fault, so an agent can correct the item on its next turn. An empty
// value is accepted: the ip field is optional for service and endpoint assets.
// canonicalAssetIP returns a valid address in the one form assets.ip stores:
// an IPv4-mapped IPv6 address as its IPv4 address, IPv6 in lower case and
// compressed. assets.ip is unique as text, so two spellings of one address
// would be two assets. "" and invalid values are returned unchanged (callers
// validate first).
func canonicalAssetIP(value string) string {
	if ip := net.ParseIP(value); ip != nil {
		return ip.String()
	}
	return value
}

func ValidateAssetIP(value string) error {
	if value == "" || net.ParseIP(value) != nil {
		return nil
	}
	return fmt.Errorf(
		"%w: ip must be an IPv4/IPv6 address, got %q. If this is a hostname, use type=subdomain and fill the domain field instead; "+
			"if you really need to register the address, resolve its A/AAAA records first, then fill ip with the resolved address",
		ErrAssetIPInvalid, value)
}

// =====================================================================
// UpsertIP
// =====================================================================

// UpsertIPReq is the input for UpsertIP.
type UpsertIPReq struct {
	IP           string
	BoundDomains []string
	OpenPorts    []PortService
	TaskID       int64
	// ObservationOnly marks an asynchronous enrichment write: it records
	// observations without changing an existing owner or resetting payloads.
	ObservationOnly bool
	// OriginCompanyID is the company owner captured when the asynchronous
	// observation was queued. It keeps a delayed write bound to its original
	// ownership period even if the task scope was later changed or removed.
	OriginCompanyID *int64
}

// AssetCompanyID returns the current company owner of one asset row, or nil
// when the row is unowned.
func (s *AssetStore) AssetCompanyID(ctx context.Context, id int64) (*int64, error) {
	var cid sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT company_id FROM assets WHERE id=$1`, id).Scan(&cid); err != nil {
		return nil, err
	}
	if !cid.Valid {
		return nil, nil
	}
	v := cid.Int64
	return &v, nil
}

// UpsertIP idempotently inserts or merges an IP asset.
func (s *AssetStore) UpsertIP(req UpsertIPReq) (int64, error) {
	if req.IP == "" {
		return 0, fmt.Errorf("ip is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	req.IP = canonicalAssetIP(req.IP)
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) {
			return scoped.UpsertIP(req)
		})
	}
	cseg := calcCSegment(req.IP)
	companyID, err := s.resolveCompanyForTask("", req.IP, "", req.TaskID)
	if err != nil {
		return 0, err
	}

	taskIDs := taskIDArray(req.TaskID)

	boundDomains := marshalStringArray(req.BoundDomains)
	openPortsJSON, err := marshalPortServices(req.OpenPorts)
	if err != nil {
		return 0, err
	}

	companyUpdate, ownerChanged := upsertCompanyKeepExplicit, upsertOwnerChanged
	observationStale := "FALSE"
	var observationOwner any
	if req.ObservationOnly {
		companyUpdate, ownerChanged = upsertCompanyKeepOwner, "FALSE"
		if req.OriginCompanyID != nil {
			observationOwner = *req.OriginCompanyID
		} else if companyID != nil {
			observationOwner = *companyID
		}
		// An unowned derived IP row may still accept DNS bindings from an
		// approved parent domain; ownership stays NULL (keepOwner above).
		observationStale = "(assets.company_id IS NOT NULL AND assets.company_id IS DISTINCT FROM $7::bigint)"
	}
	var id int64
	ipArgs := []any{req.IP, nullIfEmpty(cseg), boundDomains, openPortsJSON, companyID, taskIDs}
	if req.ObservationOnly {
		ipArgs = append(ipArgs, observationOwner)
	}
	err = s.tx.QueryRow(`
INSERT INTO assets(type, ip, c_segment, bound_domains, open_ports, company_id, company_source, task_ids)
VALUES ('ip', $1, $2::cidr, $3::text[], $4::jsonb[], $5, 'scope', $6::bigint[])
ON CONFLICT (ip) WHERE type = 'ip' DO UPDATE SET
    bound_domains = CASE WHEN `+observationStale+` THEN assets.bound_domains
        WHEN `+ownerChanged+` THEN EXCLUDED.bound_domains
        ELSE (SELECT ARRAY(SELECT DISTINCT unnest(assets.bound_domains || EXCLUDED.bound_domains))) END,
    open_ports    = CASE WHEN `+observationStale+` THEN assets.open_ports
        WHEN `+ownerChanged+` THEN EXCLUDED.open_ports
        ELSE (
            SELECT ARRAY(
                SELECT DISTINCT ON ((elem->>'port')::int) elem
                -- The newest name wins, unless it does not identify the service.
                FROM unnest(assets.open_ports || EXCLUDED.open_ports) WITH ORDINALITY AS t(elem, n)
                ORDER BY (elem->>'port')::int,
                         CASE lower(btrim(COALESCE(elem->>'service', ''), E' \t\r\n')) WHEN '' THEN 2 WHEN 'unknown' THEN 1 WHEN 'tcpwrapped' THEN 1 ELSE 0 END,
                         n DESC
            )
        ) END,
    c_segment  = CASE WHEN `+observationStale+` THEN assets.c_segment
        WHEN `+ownerChanged+` THEN EXCLUDED.c_segment ELSE COALESCE(assets.c_segment, EXCLUDED.c_segment) END,
    `+companyUpdate+`
    task_ids   = CASE WHEN `+observationStale+` THEN assets.task_ids
        ELSE (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))) END,
    last_seen  = CASE WHEN `+observationStale+` THEN assets.last_seen ELSE now() END
RETURNING id`, ipArgs...).Scan(&id)
	return id, err
}

// AppendIPPort appends a {port, service} entry to an existing IP asset's open_ports.
func (s *AssetStore) AppendIPPort(ipStr string, port int, serviceName string) error {
	if ipStr == "" || port == 0 {
		return nil
	}
	entry, _ := json.Marshal(map[string]any{"port": port, "service": serviceName})
	_, err := s.db.Exec(`
UPDATE assets SET
    open_ports = (
        SELECT ARRAY(
            SELECT DISTINCT ON ((elem->>'port')::int) elem
            FROM unnest(open_ports || ARRAY[$1::jsonb]) AS elem
            ORDER BY (elem->>'port')::int,
                     CASE WHEN elem->>'service' IS NOT NULL AND elem->>'service' <> '' THEN 0 ELSE 1 END
        )
    ),
    last_seen = now()
WHERE type = 'ip' AND ip = $2`, string(entry), ipStr)
	return err
}

// AppendIPBoundDomain appends a domain to an existing IP asset's bound_domains.
func (s *AssetStore) AppendIPBoundDomain(ipStr, domain string) error {
	if ipStr == "" || domain == "" {
		return nil
	}
	_, err := s.db.Exec(`
UPDATE assets SET
    bound_domains = (SELECT ARRAY(SELECT DISTINCT unnest(bound_domains || ARRAY[$1::text]))),
    last_seen = now()
WHERE type = 'ip' AND ip = $2`, domain, ipStr)
	return err
}

// =====================================================================
// UpsertSubdomain
// =====================================================================

// UpsertSubdomainReq is the input for UpsertSubdomain.
type UpsertSubdomainReq struct {
	Domain      string
	RecordType  string
	RecordValue []string
	ICP         string
	TaskID      int64
	// ObservationOnly marks an asynchronous enrichment write: it records
	// observations without changing an existing owner or resetting payloads.
	ObservationOnly bool
	// OriginCompanyID is the company owner captured when the observation was
	// queued, preserving its ownership period across later scope changes.
	OriginCompanyID *int64
}

// UpsertSubdomain idempotently inserts or merges a subdomain asset and triggers
// side effects: root_domain upsert + IP bound_domains update.
func (s *AssetStore) UpsertSubdomain(req UpsertSubdomainReq) (id int64, err error) {
	domain := DomainKey(req.Domain)
	if domain == "" {
		return 0, fmt.Errorf("domain is required")
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) {
			return scoped.UpsertSubdomain(req)
		})
	}

	rootDomain, _ := RootDomain(domain)
	if rootDomain == "" {
		rootDomain = domain
	}

	// Extract the first valid A/AAAA address before attribution so a task
	// company matching the IP can take precedence over a global domain rule.
	var ipStr string
	if req.RecordType == "A" || req.RecordType == "AAAA" {
		for _, rv := range req.RecordValue {
			for part := range strings.SplitSeq(rv, ",") {
				candidate := strings.TrimSpace(part)
				if candidate == "" || net.ParseIP(candidate) == nil {
					continue
				}
				if ipStr == "" {
					ipStr = candidate
				}
			}
		}
	}

	// Resolve root domain, resolved IP and normalized ICP together, preferring
	// the writing task's company scope before global fallback.
	companyID, err := s.resolveCompanyForTask(rootDomain, ipStr, req.ICP, req.TaskID)
	if err != nil {
		return 0, err
	}

	if !req.ObservationOnly {
		// side effect 1: ensure root domain exists
		_, _ = s.UpsertRootDomain(UpsertRootDomainReq{
			Domain: rootDomain,
			TaskID: req.TaskID,
		})

		// side effect 2: if A/AAAA record, upsert each IP + bind domain.
		// RecordValue is []string; each element may itself be comma-separated (legacy).
		if req.RecordType == "A" || req.RecordType == "AAAA" {
			for _, rv := range req.RecordValue {
				for part := range strings.SplitSeq(rv, ",") {
					candidate := strings.TrimSpace(part)
					if candidate == "" || net.ParseIP(candidate) == nil {
						continue
					}
					_, _ = s.UpsertIP(UpsertIPReq{
						IP:           candidate,
						BoundDomains: []string{domain},
						TaskID:       req.TaskID,
					})
				}
			}
		}
	}

	cseg := calcCSegment(ipStr)

	taskIDs := taskIDArray(req.TaskID)

	recordType := req.RecordType
	recordValueArr := marshalStringArray(req.RecordValue)

	companyUpdate, ownerChanged := upsertCompanyKeepExplicit, upsertOwnerChanged
	preserveAttribution := "FALSE"
	observationStale := "FALSE"
	var observationOwner any
	if req.ObservationOnly {
		companyUpdate, ownerChanged = upsertCompanyKeepOwner, "FALSE"
		preserveAttribution = "(assets.company_id IS NOT NULL)"
		if req.OriginCompanyID != nil {
			observationOwner = *req.OriginCompanyID
		} else if companyID != nil {
			observationOwner = *companyID
		}
		observationStale = "(assets.company_id IS DISTINCT FROM $10::bigint)"
	}
	subArgs := []any{domain, rootDomain, recordType, recordValueArr, nullIfEmpty(ipStr), nullIfEmpty(cseg), nullIfEmpty(req.ICP), companyID, taskIDs}
	if req.ObservationOnly {
		subArgs = append(subArgs, observationOwner)
	}
	err = s.tx.QueryRow(`
INSERT INTO assets(type, domain, root_domain, record_type, record_value, ip, c_segment, icp, company_id, company_source, task_ids)
VALUES ('subdomain', $1, $2, $3, $4::text[], $5, $6::cidr, $7, $8, 'scope', $9::bigint[])
ON CONFLICT (domain, COALESCE(record_type,'')) WHERE type = 'subdomain' DO UPDATE SET
    ip           = CASE WHEN `+observationStale+` THEN assets.ip WHEN `+preserveAttribution+` THEN COALESCE(assets.ip, EXCLUDED.ip) WHEN `+ownerChanged+` THEN EXCLUDED.ip ELSE COALESCE(EXCLUDED.ip, assets.ip) END,
    c_segment    = CASE WHEN `+observationStale+` THEN assets.c_segment WHEN `+preserveAttribution+` THEN COALESCE(assets.c_segment, EXCLUDED.c_segment) WHEN `+ownerChanged+` THEN EXCLUDED.c_segment ELSE COALESCE(EXCLUDED.c_segment, assets.c_segment) END,
    icp          = CASE WHEN `+observationStale+` THEN assets.icp WHEN `+ownerChanged+` THEN EXCLUDED.icp ELSE COALESCE(EXCLUDED.icp, assets.icp) END,
    `+companyUpdate+`
    task_ids     = CASE WHEN `+observationStale+` THEN assets.task_ids
        ELSE (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))) END,
    record_value = CASE WHEN `+observationStale+` THEN assets.record_value
        WHEN `+ownerChanged+` THEN EXCLUDED.record_value
        ELSE (SELECT ARRAY(SELECT DISTINCT unnest(assets.record_value || EXCLUDED.record_value))) END,
    extra        = CASE WHEN `+observationStale+` THEN assets.extra
        WHEN `+ownerChanged+` THEN EXCLUDED.extra ELSE assets.extra || EXCLUDED.extra END,
    last_seen    = CASE WHEN `+observationStale+` THEN assets.last_seen ELSE now() END
RETURNING id`, subArgs...).Scan(&id)
	return id, err
}

// =====================================================================
// UpsertApp
// =====================================================================

// UpsertAppReq is the input for UpsertApp.
type UpsertAppReq struct {
	Name        string
	BundleID    string
	Category    string
	Description string
	ICP         string
	CompanyID   *int64 // explicit override; nil = exact ICP auto-attribution when available
	TaskID      int64
}

// UpsertApp idempotently inserts or merges an app asset.
func (s *AssetStore) UpsertApp(req UpsertAppReq) (int64, error) {
	if req.Name == "" {
		return 0, fmt.Errorf("app name is required")
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) {
			return scoped.UpsertApp(req)
		})
	}

	taskIDs := taskIDArray(req.TaskID)

	var companyIDVal any
	companySource := "scope"
	if req.CompanyID != nil {
		companyIDVal = *req.CompanyID
		companySource = "explicit"
	} else {
		companyID, err := s.resolveCompanyForTask("", "", req.ICP, req.TaskID)
		if err != nil {
			return 0, err
		}
		if companyID != nil {
			companyIDVal = *companyID
		}
	}

	var id int64
	var err error

	if req.BundleID != "" {
		err = s.tx.QueryRow(`
INSERT INTO assets(type, bundle_id, app_name, category, app_description, app_icp, company_id, company_source, task_ids)
VALUES ('app', $1, $2, $3, $4, $5, $6, $7, $8::bigint[])
ON CONFLICT (bundle_id) WHERE type = 'app' AND bundle_id IS NOT NULL DO UPDATE SET
    app_name        = COALESCE(EXCLUDED.app_name, assets.app_name),
    category        = COALESCE(EXCLUDED.category, assets.category),
    app_description = COALESCE(EXCLUDED.app_description, assets.app_description),
    app_icp         = COALESCE(EXCLUDED.app_icp, assets.app_icp),
    `+upsertCompanyIncomingExplicitWins+`
    task_ids        = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    last_seen       = now()
RETURNING id`, nullIfEmpty(req.BundleID), req.Name, nullIfEmpty(req.Category), nullIfEmpty(req.Description), nullIfEmpty(req.ICP), companyIDVal, companySource, taskIDs).Scan(&id)
	} else {
		err = s.tx.QueryRow(`
INSERT INTO assets(type, bundle_id, app_name, category, app_description, app_icp, company_id, company_source, task_ids)
VALUES ('app', NULL, $1, $2, $3, $4, $5, $6, $7::bigint[])
ON CONFLICT (app_name) WHERE type = 'app' AND bundle_id IS NULL DO UPDATE SET
    category        = COALESCE(EXCLUDED.category, assets.category),
    app_description = COALESCE(EXCLUDED.app_description, assets.app_description),
    app_icp         = COALESCE(EXCLUDED.app_icp, assets.app_icp),
    `+upsertCompanyIncomingExplicitWins+`
    task_ids        = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    last_seen       = now()
RETURNING id`, req.Name, nullIfEmpty(req.Category), nullIfEmpty(req.Description), nullIfEmpty(req.ICP), companyIDVal, companySource, taskIDs).Scan(&id)
	}
	return id, err
}

// =====================================================================
// UpsertHTTPService
// =====================================================================

// UpsertHTTPServiceReq is the input for UpsertHTTPService.
type UpsertHTTPServiceReq struct {
	URL           string
	Technologies  []string
	StatusCode    *int
	ContentLength *int64
	PageTitle     string
	FaviconMMH3   string
	Auth          []map[string]any
	IP            string // optional, from async DNS
	TaskID        int64
	// ObservationOnly marks an asynchronous enrichment probe: it records
	// observations without changing an existing owner or resetting payloads.
	ObservationOnly bool
	// OriginCompanyID is the company owner captured when the probe was queued,
	// keeping a delayed result bound to its original ownership period.
	OriginCompanyID *int64
}

// UpsertHTTPService inserts or merges an HTTP service asset. Domain, port,
// service_name, and root_domain are auto-extracted from URL.
func (s *AssetStore) UpsertHTTPService(req UpsertHTTPServiceReq) (int64, error) {
	if req.URL == "" {
		return 0, fmt.Errorf("url is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	req.IP = canonicalAssetIP(req.IP)
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) {
			return scoped.UpsertHTTPService(req)
		})
	}
	normURL := normalizeURL(req.URL)
	if err := rekeyLegacyDefaultPortAsset(s.tx, "service", normURL, ""); err != nil {
		return 0, err
	}
	domain, port, serviceName := parseURL(normURL)
	rootDomain, _ := RootDomain(domain)
	if rootDomain == "" {
		rootDomain = domain
	}

	cseg := calcCSegment(req.IP)
	companyID, err := s.resolveCompanyForTask(rootDomain, req.IP, "", req.TaskID)
	if err != nil {
		return 0, err
	}

	taskIDs := taskIDArray(req.TaskID)

	techsArr := marshalStringArray(req.Technologies)
	authJSON, err := marshalJSONBArray(req.Auth)
	if err != nil {
		return 0, err
	}

	companyUpdate, ownerChanged := upsertCompanyKeepExplicit, upsertOwnerChanged
	preserveAttribution := "FALSE"
	observationStale := "FALSE"
	var observationOwner any
	if req.ObservationOnly {
		companyUpdate, ownerChanged = upsertCompanyKeepOwner, "FALSE"
		preserveAttribution = "(assets.company_id IS NOT NULL)"
		if req.OriginCompanyID != nil {
			observationOwner = *req.OriginCompanyID
		} else if companyID != nil {
			observationOwner = *companyID
		}
		observationStale = "(assets.company_id IS DISTINCT FROM $16::bigint)"
	}
	var id int64
	svcArgs := []any{
		normURL, serviceName, nullIfEmpty(domain), nullIfEmpty(req.IP), nullableInt(port), rootDomain,
		nullIfEmpty(cseg), nullIfEmpty(req.FaviconMMH3), techsArr, req.StatusCode, req.ContentLength, nullIfEmpty(req.PageTitle),
		authJSON, companyID, taskIDs,
	}
	if req.ObservationOnly {
		svcArgs = append(svcArgs, observationOwner)
	}
	err = s.tx.QueryRow(`
INSERT INTO assets(
    type, url, service_type, service_name, domain, ip, port, root_domain,
    c_segment, favicon_mmh3, technologies, status_code, content_length, page_title,
    auth, company_id, company_source, task_ids
)
VALUES (
    'service', $1, 'http', $2, $3, $4, $5, $6,
    $7::cidr, $8, $9::text[], $10, $11, $12,
    $13::jsonb[], $14, 'scope', $15::bigint[]
)
ON CONFLICT (url) WHERE type = 'service' AND service_type = 'http' DO UPDATE SET
    status_code    = CASE WHEN `+observationStale+` THEN assets.status_code WHEN `+ownerChanged+` THEN EXCLUDED.status_code ELSE COALESCE(EXCLUDED.status_code, assets.status_code) END,
    content_length = CASE WHEN `+observationStale+` THEN assets.content_length WHEN `+ownerChanged+` THEN EXCLUDED.content_length ELSE COALESCE(EXCLUDED.content_length, assets.content_length) END,
    page_title     = CASE WHEN `+observationStale+` THEN assets.page_title WHEN `+ownerChanged+` THEN EXCLUDED.page_title ELSE COALESCE(EXCLUDED.page_title, assets.page_title) END,
    favicon_mmh3   = CASE WHEN `+observationStale+` THEN assets.favicon_mmh3 WHEN `+ownerChanged+` THEN EXCLUDED.favicon_mmh3 ELSE COALESCE(EXCLUDED.favicon_mmh3, assets.favicon_mmh3) END,
    ip             = CASE WHEN `+observationStale+` THEN assets.ip WHEN `+preserveAttribution+` THEN COALESCE(assets.ip, EXCLUDED.ip) WHEN `+ownerChanged+` THEN EXCLUDED.ip ELSE COALESCE(EXCLUDED.ip, assets.ip) END,
    c_segment      = CASE WHEN `+observationStale+` THEN assets.c_segment WHEN `+preserveAttribution+` THEN COALESCE(assets.c_segment, EXCLUDED.c_segment) WHEN `+ownerChanged+` THEN EXCLUDED.c_segment ELSE COALESCE(EXCLUDED.c_segment, assets.c_segment) END,
    technologies   = CASE WHEN `+observationStale+` THEN assets.technologies WHEN `+ownerChanged+` THEN EXCLUDED.technologies
        ELSE (SELECT ARRAY(SELECT DISTINCT unnest(assets.technologies || EXCLUDED.technologies))) END,
    auth           = CASE WHEN `+observationStale+` THEN assets.auth WHEN `+ownerChanged+` THEN EXCLUDED.auth
        ELSE (
            SELECT ARRAY(
                SELECT DISTINCT ON (elem::text) elem
                FROM unnest(assets.auth || EXCLUDED.auth) AS elem
            )
        ) END,
    task_ids       = CASE WHEN `+observationStale+` THEN assets.task_ids
        ELSE (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))) END,
    `+companyUpdate+`
    last_seen      = CASE WHEN `+observationStale+` THEN assets.last_seen ELSE now() END
RETURNING id`, svcArgs...).Scan(&id)
	if err != nil {
		return 0, err
	}

	if req.ObservationOnly {
		return id, nil
	}
	// side effects: register root_domain + subdomain as their own assets too
	s.linkHostAssets(domain, rootDomain, req.TaskID)
	if req.IP != "" {
		var boundDomains []string
		if domain != "" {
			boundDomains = []string{domain}
		}
		var openPorts []PortService
		if port > 0 {
			openPorts = []PortService{{Port: port, Service: serviceName}}
		}
		_, _ = s.UpsertIP(UpsertIPReq{
			IP:           req.IP,
			BoundDomains: boundDomains,
			OpenPorts:    openPorts,
			TaskID:       req.TaskID,
		})
	}
	return id, nil
}

// =====================================================================
// UpsertOtherService
// =====================================================================

// UpsertOtherServiceReq is the input for UpsertOtherService.
type UpsertOtherServiceReq struct {
	Domain      string // domain or ip required
	IP          string
	Port        int
	ServiceName string
	Auth        []map[string]any
	TaskID      int64
}

// UpsertOtherService inserts or merges a non-HTTP service asset.
func (s *AssetStore) UpsertOtherService(req UpsertOtherServiceReq) (int64, error) {
	if req.Domain == "" && req.IP == "" {
		return 0, fmt.Errorf("domain or ip is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	req.IP = canonicalAssetIP(req.IP)
	if req.Port == 0 {
		return 0, fmt.Errorf("port is required")
	}
	if req.ServiceName == "" {
		return 0, fmt.Errorf("service_name is required")
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) {
			return scoped.UpsertOtherService(req)
		})
	}
	// normalize service_name (lowercase) so the (domain,ip,port,service_name)
	// dedup key doesn't split "SSH" and "ssh" into separate rows.
	serviceName := strings.ToLower(strings.TrimSpace(req.ServiceName))

	domain := DomainKey(req.Domain)
	var rootDomain string
	if domain != "" {
		rootDomain, _ = RootDomain(domain)
		if rootDomain == "" {
			rootDomain = domain
		}
	}

	cseg := calcCSegment(req.IP)
	companyID, err := s.resolveCompanyForTask(rootDomain, req.IP, "", req.TaskID)
	if err != nil {
		return 0, err
	}

	taskIDs := taskIDArray(req.TaskID)

	authJSON, err := marshalJSONBArray(req.Auth)
	if err != nil {
		return 0, err
	}

	var id int64
	err = s.tx.QueryRow(`
INSERT INTO assets(
    type, service_type, service_name, domain, ip, port, root_domain,
    c_segment, auth, company_id, company_source, task_ids
)
VALUES ('service', 'other', $1, $2, $3, $4, $5, $6::cidr, $7::jsonb[], $8, 'scope', $9::bigint[])
ON CONFLICT (COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type = 'service' AND service_type = 'other' DO UPDATE SET
    domain     = CASE WHEN `+upsertOwnerChanged+` THEN EXCLUDED.domain ELSE COALESCE(EXCLUDED.domain, assets.domain) END,
    ip         = CASE WHEN `+upsertOwnerChanged+` THEN EXCLUDED.ip ELSE COALESCE(EXCLUDED.ip, assets.ip) END,
    c_segment  = CASE WHEN `+upsertOwnerChanged+` THEN EXCLUDED.c_segment ELSE COALESCE(EXCLUDED.c_segment, assets.c_segment) END,
    auth       = CASE WHEN `+upsertOwnerChanged+` THEN EXCLUDED.auth
        ELSE (
            SELECT ARRAY(
                SELECT DISTINCT ON (elem::text) elem
                FROM unnest(assets.auth || EXCLUDED.auth) AS elem
            )
        ) END,
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    `+upsertCompanyKeepExplicit+`
    last_seen  = now()
RETURNING id`,
		serviceName, nullIfEmpty(domain), nullIfEmpty(req.IP), req.Port, nullIfEmpty(rootDomain),
		nullIfEmpty(cseg), authJSON, companyID, taskIDs,
	).Scan(&id)
	if err != nil {
		return 0, err
	}

	// side effects
	if req.IP != "" && req.Port > 0 {
		var boundDomains []string
		if domain != "" {
			boundDomains = []string{domain}
		}
		_, _ = s.UpsertIP(UpsertIPReq{
			IP:           req.IP,
			BoundDomains: boundDomains,
			OpenPorts:    []PortService{{Port: req.Port, Service: serviceName}},
			TaskID:       req.TaskID,
		})
	}
	s.linkHostAssets(domain, rootDomain, req.TaskID)
	return id, nil
}

// linkHostAssets ensures a service/endpoint's host is also registered as its own
// root_domain and (when it's a real subdomain, not the apex or an IP) subdomain
// asset — so those asset types stay populated and can anchor task scope. An IP
// address is neither: it belongs to the ip assets. Best-effort.
func (s *AssetStore) linkHostAssets(domain, rootDomain string, taskID int64) {
	// RootDomain returns an IP literal unchanged, so rootDomain can be an address.
	if rootDomain != "" && net.ParseIP(rootDomain) == nil {
		_, _ = s.UpsertRootDomain(UpsertRootDomainReq{Domain: rootDomain, TaskID: taskID})
	}
	if domain != "" && domain != rootDomain && net.ParseIP(domain) == nil {
		_, _ = s.UpsertSubdomain(UpsertSubdomainReq{Domain: domain, TaskID: taskID})
	}
}

// =====================================================================
// UpsertEndpoint
// =====================================================================

// UpsertEndpointReq is the input for UpsertEndpoint.
type UpsertEndpointReq struct {
	URL    string
	Method string
	Params []map[string]any
	IP     string // optional
	TaskID int64
}

// UpsertEndpoint inserts or merges an endpoint asset. Domain, port, root_domain
// are auto-extracted from the URL.
func (s *AssetStore) UpsertEndpoint(req UpsertEndpointReq) (int64, error) {
	if req.URL == "" {
		return 0, fmt.Errorf("url is required")
	}
	if req.Method == "" {
		return 0, fmt.Errorf("method is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	req.IP = canonicalAssetIP(req.IP)
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) {
			return scoped.UpsertEndpoint(req)
		})
	}
	method := strings.ToUpper(req.Method)
	normURL := normalizeURL(req.URL)
	if err := rekeyLegacyDefaultPortAsset(s.tx, "endpoint", normURL, method); err != nil {
		return 0, err
	}
	domain, port, _ := parseURL(normURL)
	rootDomain, _ := RootDomain(domain)
	if rootDomain == "" {
		rootDomain = domain
	}

	cseg := calcCSegment(req.IP)
	companyID, err := s.resolveCompanyForTask(rootDomain, req.IP, "", req.TaskID)
	if err != nil {
		return 0, err
	}

	taskIDs := taskIDArray(req.TaskID)

	paramsJSON, err := marshalJSONBArray(req.Params)
	if err != nil {
		return 0, err
	}

	var id int64
	err = s.tx.QueryRow(`
INSERT INTO assets(
    type, url, method, domain, ip, port, root_domain,
    params, company_id, company_source, task_ids, c_segment
)
VALUES ('endpoint', $1, $2, $3, $4, $5, $6, $7::jsonb[], $8, 'scope', $9::bigint[], $10::cidr)
ON CONFLICT (url, method) WHERE type = 'endpoint' DO UPDATE SET
    params     = CASE WHEN `+upsertOwnerChanged+` THEN EXCLUDED.params
        ELSE (
            SELECT ARRAY(
                SELECT DISTINCT ON ((elem->>'location'), (elem->>'name')) elem
                FROM unnest(assets.params || EXCLUDED.params) AS elem
                ORDER BY (elem->>'location'), (elem->>'name'), elem::text DESC
            )
        ) END,
    ip         = CASE WHEN `+upsertOwnerChanged+` THEN EXCLUDED.ip ELSE COALESCE(EXCLUDED.ip, assets.ip) END,
    c_segment  = CASE WHEN `+upsertOwnerChanged+` THEN EXCLUDED.c_segment ELSE COALESCE(EXCLUDED.c_segment, assets.c_segment) END,
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    `+upsertCompanyKeepExplicit+`
    last_seen  = now()
RETURNING id`,
		normURL, method, nullIfEmpty(domain), nullIfEmpty(req.IP), nullableInt(port), nullIfEmpty(rootDomain),
		paramsJSON, companyID, taskIDs, nullIfEmpty(cseg),
	).Scan(&id)
	if err != nil {
		return 0, err
	}
	// side effects: endpoint previously registered none — register its host as
	// root_domain + subdomain(+IP) so those asset types get populated too.
	s.linkHostAssets(domain, rootDomain, req.TaskID)
	if req.IP != "" {
		_, _ = s.UpsertIP(UpsertIPReq{IP: req.IP, TaskID: req.TaskID})
	}
	return id, nil
}

// =====================================================================
// Query helpers
// =====================================================================

// QueryByType returns assets rows of a given type, newest first.
func (s *AssetStore) QueryByType(typ string, limit, offset int) ([]*Asset, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.Query(assetSelectCols+`
WHERE type = $1
ORDER BY last_seen DESC, id DESC
LIMIT $2 OFFSET $3`, typ, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAssets(rows)
}

// CountByType returns the total number of assets of a type (for server-side pagination).
func (s *AssetStore) CountByType(typ string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM assets WHERE type = $1`, typ).Scan(&n)
	return n, err
}

// QueryByCompany returns assets for a company, optionally filtered by type.
// limit <= 0 means no limit.
func (s *AssetStore) QueryByCompany(companyID int64, typ string, limit, offset int) ([]*Asset, error) {
	q := assetSelectCols + ` WHERE company_id = $1`
	args := []any{companyID}
	q += typeClause(&args, typ)
	q += pageClause(&args, limit, offset)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAssets(rows)
}

func (s *AssetStore) CountByCompany(companyID int64, typ string) (int, error) {
	q := `SELECT count(*) FROM assets WHERE company_id = $1`
	args := []any{companyID}
	q += typeClause(&args, typ)
	var n int
	err := s.db.QueryRow(q, args...).Scan(&n)
	return n, err
}

func typeClause(args *[]any, typ string) string {
	if typ == "" {
		return ""
	}
	*args = append(*args, typ)
	return fmt.Sprintf(` AND type = $%d`, len(*args))
}

func pageClause(args *[]any, limit, offset int) string {
	q := ` ORDER BY last_seen DESC, id DESC`
	if limit > 0 {
		*args = append(*args, limit)
		q += fmt.Sprintf(` LIMIT $%d`, len(*args))
	}
	if offset > 0 {
		*args = append(*args, offset)
		q += fmt.Sprintf(` OFFSET $%d`, len(*args))
	}
	return q
}

// taskAssetFilter keeps the assets of the task in param, a placeholder such as
// $1. idx_av2_task_ids serves @> but not "$1 = ANY(task_ids)", which reads the
// whole table.
func taskAssetFilter(param string) string {
	return `task_ids @> ARRAY[` + param + `::bigint]`
}

// QueryByTask returns assets rows that have a given task_id in task_ids.
func (s *AssetStore) QueryByTask(taskID int64, typ string, limit, offset int) ([]*Asset, error) {
	q := assetSelectCols + ` WHERE ` + taskAssetFilter(`$1`)
	args := []any{taskID}
	q += typeClause(&args, typ)
	q += pageClause(&args, limit, offset)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	assets, err := scanAssets(rows)
	if err != nil {
		return nil, err
	}
	if err := s.hydrateTaskAssetSources(taskID, assets); err != nil {
		return nil, err
	}
	return assets, nil
}

func (s *AssetStore) CountByTask(taskID int64, typ string) (int, error) {
	q := `SELECT count(*) FROM assets WHERE ` + taskAssetFilter(`$1`)
	args := []any{taskID}
	q += typeClause(&args, typ)
	var n int
	err := s.db.QueryRow(q, args...).Scan(&n)
	return n, err
}

func (s *AssetStore) CountsByTypeForTask(taskID int64) (map[string]int, error) {
	rows, err := s.db.Query(`SELECT type, COUNT(*) FROM assets WHERE `+taskAssetFilter(`$1`)+` GROUP BY type`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTypeCounts(rows)
}

// DeleteByTaskID removes assets owned only by taskID and detaches taskID from
// assets shared with other tasks. Full task deletion uses the coordinated
// transaction in DeleteTaskCascadePrepared; this method remains for callers
// that explicitly manage only asset associations.
func (s *AssetStore) DeleteByTaskID(taskID int64) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM assets WHERE task_ids = ARRAY[$1]::bigint[]`, taskID)
	if err != nil {
		return 0, err
	}
	deleted, _ := res.RowsAffected()
	if _, err := s.db.Exec(`UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE $1 = ANY(task_ids)`, taskID); err != nil {
		return deleted, err
	}
	return deleted, nil
}

// HostsByTask returns the exact HTTP host candidates attached to a task's
// assets. Domain/IP columns cover root domains, subdomains and non-HTTP
// services; URL covers HTTP services and endpoints.
func (s *AssetStore) HostsByTask(taskID int64) ([]string, error) {
	return s.queryHosts(`
SELECT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,'')
FROM assets WHERE `+taskAssetFilter(`$1`), taskID)
}

func (s *AssetStore) queryHosts(query string, args ...any) ([]string, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	hosts := make(map[string]struct{})
	add := func(host string) {
		host = strings.TrimSpace(strings.ToLower(host))
		if host != "" {
			hosts[host] = struct{}{}
		}
	}
	for rows.Next() {
		var domain, ip, rawURL string
		if err := rows.Scan(&domain, &ip, &rawURL); err != nil {
			return nil, err
		}
		add(domain)
		add(ip)
		if u, err := url.Parse(rawURL); err == nil {
			add(u.Hostname())
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(hosts))
	for host := range hosts {
		out = append(out, host)
	}
	sort.Strings(out)
	return out, nil
}

// HostsForTaskDeletion returns hosts that belong to the task being deleted and
// are not referenced by any other live task. Current-task candidates include
// both task_ids ownership and exploration anchors so legacy seeded assets (which
// were anchor-only) are covered. Protection is host-wide: if another live task
// references any asset for a candidate host, that host's global traffic remains.
// So does the traffic of a host that the task has only because AutoAR knows it.
func (s *AssetStore) HostsForTaskDeletion(taskID, explorationID int64) ([]string, error) {
	return hostsForTaskDeletion(s.db, taskID, explorationID)
}

type rowsQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// hostsForTaskDeletion is shared by the read-only AssetStore API and the task
// deletion transaction. Coordinated traffic deletion must call it through the
// transaction path so asset/anchor writes stay locked until the task delete is
// committed.
func hostsForTaskDeletion(q rowsQuerier, taskID, explorationID int64) ([]string, error) {
	rows, err := q.Query(`
WITH current_assets AS (
  SELECT a.id FROM assets a WHERE $1 = ANY(a.task_ids) AND NOT `+onlyAutoARKnows+`
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
),
other_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  WHERE EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) OR EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
  )
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), true
FROM assets a JOIN current_assets c ON c.id=a.id
UNION ALL
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''), false
FROM assets a JOIN other_assets o ON o.id=a.id`, taskID, explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	candidates := make(map[string]struct{})
	protected := make(map[string]struct{})
	add := func(dst map[string]struct{}, raw string) {
		raw = strings.TrimSpace(strings.ToLower(raw))
		if raw != "" {
			dst[raw] = struct{}{}
		}
	}
	for rows.Next() {
		var domain, ip, rawURL string
		var candidate bool
		if err := rows.Scan(&domain, &ip, &rawURL, &candidate); err != nil {
			return nil, err
		}
		dst := protected
		if candidate {
			dst = candidates
		}
		add(dst, domain)
		add(dst, ip)
		if u, err := url.Parse(rawURL); err == nil {
			add(dst, u.Hostname())
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(candidates))
	for host := range candidates {
		if _, shared := protected[host]; !shared {
			out = append(out, host)
		}
	}
	sort.Strings(out)
	return out, nil
}

const assetSelectCols = `SELECT id, type, company_id, array_to_json(task_ids)::text,
       COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(c_segment::text,''), port,
       COALESCE(icp,''), array_to_json(bound_domains)::text, array_to_json(open_ports)::text, COALESCE(record_type,''),
       array_to_json(record_value)::text, COALESCE(bundle_id,''), COALESCE(app_name,''),
       COALESCE(category,''), COALESCE(app_description,''), COALESCE(app_icp,''),
       COALESCE(url,''), COALESCE(service_type,''), COALESCE(service_name,''),
       COALESCE(favicon_mmh3,''), status_code, content_length,
       COALESCE(page_title,''), array_to_json(technologies)::text, array_to_json(auth)::text,
       COALESCE(method,''), array_to_json(params)::text, extra, last_seen::text
FROM assets`

// GetByIDs returns assets with the given ids (order preserved by id array order).
func (s *AssetStore) GetByIDs(ids []int64) ([]*Asset, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	sql := assetSelectCols + " WHERE id IN (" + strings.Join(placeholders, ",") + ") ORDER BY last_seen DESC"
	rows, err := s.db.Query(sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAssets(rows)
}

// DeleteByCompanyID hard-deletes all assets belonging to a company. Returns rows deleted.
func (s *AssetStore) DeleteByCompanyID(companyID int64) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM assets WHERE company_id = $1`, companyID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteByHost hard-deletes every asset whose host exactly matches the given value:
// root_domain / subdomain / service / endpoint (they carry the host in domain or
// root_domain) plus an ip asset and its services/endpoints (ip column). The host is
// normalized the same way it is stored (DomainKey: lowercase/trim/strip trailing dot)
// so matching is exact, not fuzzy. Passing a root domain also removes its subdomains
// and their services/endpoints (they carry root_domain = that host); passing a
// subdomain/IP removes only that host's own assets. Referencing exploration_anchors
// rows are cleaned by ON DELETE CASCADE. Returns rows deleted, grouped by type.
func (s *AssetStore) DeleteByHost(host string) (map[string]int64, error) {
	h := DomainKey(host)
	if h == "" {
		return nil, fmt.Errorf("host is required")
	}
	rows, err := s.db.Query(`
DELETE FROM assets
WHERE domain = $1 OR root_domain = $1 OR ip = $1
RETURNING type`, h)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[string]int64{}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		counts[t]++
	}
	return counts, rows.Err()
}

// DeleteByIDs hard-deletes assets by their IDs. Returns the number of rows deleted.
func (s *AssetStore) DeleteByIDs(ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	res, err := s.db.Exec("DELETE FROM assets WHERE id IN ("+strings.Join(placeholders, ",")+")", args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CountsByType returns asset counts per type.
func (s *AssetStore) CountsByType() (map[string]int, error) {
	rows, err := s.db.Query(`SELECT type, COUNT(*) FROM assets GROUP BY type`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTypeCounts(rows)
}

func scanTypeCounts(rows *sql.Rows) (map[string]int, error) {
	out := map[string]int{}
	for rows.Next() {
		var typ string
		var cnt int
		if err := rows.Scan(&typ, &cnt); err != nil {
			return nil, err
		}
		out[typ] = cnt
	}
	return out, rows.Err()
}

// scanAssets scans the wide SELECT that covers all type columns.
func scanAssets(rows *sql.Rows) ([]*Asset, error) {
	var out []*Asset
	for rows.Next() {
		a := &Asset{}
		var taskIDsRaw, boundDomainsRaw, openPortsRaw, recordValueRaw, techsRaw, authRaw, paramsRaw, extraRaw []byte
		var port, statusCode sql.NullInt64
		var contentLength sql.NullInt64
		var companyID sql.NullInt64
		if err := rows.Scan(
			&a.ID, &a.Type, &companyID, &taskIDsRaw,
			&a.Domain, &a.RootDomain, &a.IP, &a.CSegment, &port,
			&a.ICP, &boundDomainsRaw, &openPortsRaw, &a.RecordType,
			&recordValueRaw, &a.BundleID, &a.AppName,
			&a.Category, &a.AppDescription, &a.AppICP,
			&a.URL, &a.ServiceType, &a.ServiceName,
			&a.FaviconMMH3, &statusCode, &contentLength,
			&a.PageTitle, &techsRaw, &authRaw,
			&a.Method, &paramsRaw, &extraRaw, &a.LastSeen,
		); err != nil {
			return nil, err
		}
		if companyID.Valid {
			cid := companyID.Int64
			a.CompanyID = &cid
		}
		if port.Valid {
			p := int(port.Int64)
			a.Port = &p
		}
		if statusCode.Valid {
			sc := int(statusCode.Int64)
			a.StatusCode = &sc
		}
		if contentLength.Valid {
			cl := contentLength.Int64
			a.ContentLength = &cl
		}
		// parse arrays
		unmarshalIfPresent(taskIDsRaw, &a.TaskIDs)
		unmarshalIfPresent(boundDomainsRaw, &a.BoundDomains)
		unmarshalIfPresent(openPortsRaw, &a.OpenPorts)
		unmarshalIfPresent(recordValueRaw, &a.RecordValue)
		unmarshalIfPresent(techsRaw, &a.Technologies)
		unmarshalIfPresent(authRaw, &a.Auth)
		unmarshalIfPresent(paramsRaw, &a.Params)
		unmarshalIfPresent(extraRaw, &a.Extra)
		delete(a.Extra, "autoar") // the engine's own mark, see onlyAutoARKnows
		out = append(out, a)
	}
	return out, rows.Err()
}

func unmarshalIfPresent(raw []byte, dst any) {
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, dst)
	}
}

const upsertOwnerChanged = `(assets.company_source <> 'explicit' AND assets.company_id IS NOT NULL AND EXCLUDED.company_id IS NOT NULL AND assets.company_id <> EXCLUDED.company_id)`

// upsertCompanyKeepOwner preserves the existing observation owner exactly.
// Enrichment never assigns or restores company ownership on an existing row;
// attribution belongs to the synchronous insert and recomputation paths.
const upsertCompanyKeepOwner = `company_id = assets.company_id,
    company_source = assets.company_source,`

const upsertCompanyKeepExplicit = `company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,`

const upsertCompanyIncomingExplicitWins = `company_id = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN EXCLUDED.company_id
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN EXCLUDED.company_source = 'explicit' THEN 'explicit'
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope'
        ELSE assets.company_source
    END,`
