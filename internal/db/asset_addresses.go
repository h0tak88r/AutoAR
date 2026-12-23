package db

import (
	"cmp"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/logger"
)

// assetIP returns an address in its usual form, "" when s is none.
func assetIP(s string) string {
	ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]"))
	if err != nil {
		return ""
	}
	return ip.Unmap().WithZone("").String()
}

// assetNet is the network an address is shown in: its C segment, for IPv6 a site's /48.
func assetNet(s string) string {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(ip, bits).Masked().String()
}

// SaveAddresses keeps the addresses that hosts had at a time. Addresses without a name are
// under "". Nothing is taken away: a host that moved has its old addresses too.
func SaveAddresses(hosts map[string][]string, seen int64) error {
	type pair struct{ ip, host string }
	var pairs []pair
	names := map[string]int{} // by address: its hosts that are new
	for host, ips := range hosts {
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		for _, s := range ips {
			ip := assetIP(s)
			if ip == "" {
				continue
			}
			names[ip] = 0
			if host != "" && assetIP(host) == "" {
				pairs = append(pairs, pair{ip, host})
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	if _, err := ensureAssetTables(); err != nil {
		return err
	}
	// Two writers never wait for each other when both go in the same order.
	slices.SortFunc(pairs, func(a, b pair) int { return cmp.Or(strings.Compare(a.ip, b.ip), strings.Compare(a.host, b.host)) })
	pairs = slices.Compact(pairs)
	ips := make([]string, 0, len(names))
	for ip := range names {
		ips = append(ips, ip)
	}
	slices.Sort(ips)
	domainsMu.RLock()
	defer domainsMu.RUnlock()
	return inTx(func(tx triageConn) error {
		// What is seen all day long is written once an hour, so a row that comes back is
		// a new one or one with two different times.
		for part := range slices.Chunk(pairs, 500) {
			var args []any
			for _, p := range part {
				args = append(args, p.ip, p.host, seen, seen)
			}
			if err := tx.query(`INSERT INTO asset_addresses (ip, host, first_seen, last_seen) VALUES (?,?,?,?)`+strings.Repeat(`,(?,?,?,?)`, len(part)-1)+`
				ON CONFLICT (ip, host) DO UPDATE SET last_seen = excluded.last_seen WHERE excluded.last_seen >= asset_addresses.last_seen + 3600
				RETURNING ip, CASE WHEN first_seen = last_seen THEN 1 ELSE 0 END`, func(r rowScanner) error {
				var ip string
				var isNew int
				err := r.Scan(&ip, &isNew)
				names[ip] += isNew
				return err
			}, args...); err != nil {
				return err
			}
		}
		for part := range slices.Chunk(ips, 500) {
			var args []any
			for _, ip := range part {
				args = append(args, ip, assetNet(ip), names[ip], seen, seen)
			}
			if err := tx.exec(`INSERT INTO asset_ips (ip, net, hosts, first_seen, last_seen) VALUES (?,?,?,?,?)`+strings.Repeat(`,(?,?,?,?,?)`, len(part)-1)+`
				ON CONFLICT (ip) DO UPDATE SET hosts = asset_ips.hosts + excluded.hosts,
					last_seen = CASE WHEN excluded.last_seen > asset_ips.last_seen THEN excluded.last_seen ELSE asset_ips.last_seen END
				WHERE excluded.hosts > 0 OR excluded.last_seen >= asset_ips.last_seen + 3600`, args...); err != nil {
				return err
			}
		}
		return nil
	})
}

// KeepAddresses is SaveAddresses for a scan: a scan goes on when it fails, and when there is no
// database.
func KeepAddresses(hosts map[string][]string) {
	if dbInstance == nil && os.Getenv("DB_HOST") == "" && os.Getenv("SAVE_TO_DB") != "true" {
		return
	}
	if err := SaveAddresses(hosts, time.Now().Unix()); err != nil {
		logger.GetLogger().Warnf("[ASSETS] addresses: %v", err)
	}
}

// AddressHost is a live host whose address is not known.
type AddressHost struct {
	ID   int64
	Host string
}

// HostsWithoutAddress returns the live hosts without an address whose id is below one and
// above another, the newest first.
func HostsWithoutAddress(below, above int64, limit int) (hosts []AddressHost, err error) {
	c, err := ensureAssetTables()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT s.id, LOWER(s.subdomain) FROM subdomains s WHERE s.is_live AND s.id < ? AND s.id > ?
		AND NOT EXISTS (SELECT 1 FROM asset_addresses a WHERE a.host = LOWER(s.subdomain)) ORDER BY s.id DESC LIMIT ?`, func(r rowScanner) error {
		var h AddressHost
		err := r.Scan(&h.ID, &h.Host)
		hosts = append(hosts, h)
		return err
	}, below, above, limit)
	return hosts, err
}

// NewestHostID is the highest id in the table of hosts.
func NewestHostID() (id int64, err error) {
	c, err := ensureAssetTables()
	if err != nil {
		return 0, err
	}
	err = c.query(`SELECT COALESCE(MAX(id), 0) FROM subdomains`, func(r rowScanner) error { return r.Scan(&id) })
	return id, err
}

// deleteAssetsOf deletes what the asset tables have of a root domain that is about to go.
// An address goes with its last host, unless its ports are known.
func deleteAssetsOf(tx triageConn, domain string) error {
	const ofHosts = `FROM asset_addresses a WHERE a.host IN
		(SELECT LOWER(s.subdomain) FROM subdomains s JOIN domains d ON d.id = s.domain_id WHERE d.domain = ? UNION ALL SELECT LOWER(?))`
	for _, q := range []string{
		`UPDATE asset_ips SET hosts = hosts - gone.n FROM (SELECT a.ip, COUNT(*) AS n ` + ofHosts + ` GROUP BY a.ip) gone WHERE asset_ips.ip = gone.ip`,
		`DELETE FROM asset_ips WHERE hosts <= 0 AND ip IN (SELECT a.ip ` + ofHosts + `) AND NOT EXISTS (SELECT 1 FROM host_ports p WHERE p.host = asset_ips.ip)`,
		`DELETE ` + strings.Replace(ofHosts, `asset_addresses a WHERE a.host`, `asset_addresses WHERE host`, 1),
		`DELETE FROM asset_endpoints WHERE domain = ?`,
		`DELETE FROM asset_scripts WHERE domain = ?`,
		`DELETE FROM asset_programs WHERE domain = ?`,
	} {
		args := slices.Repeat([]any{domain}, strings.Count(q, "?"))
		if err := tx.exec(q, args...); err != nil {
			return err
		}
	}
	return nil
}
