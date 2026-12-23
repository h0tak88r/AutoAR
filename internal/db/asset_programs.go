package db

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// AssetProgramsVersion changes when the programs of the domains have to be worked out again:
// after a sync of the scopes, which may run in another process, and with a new domain.
func AssetProgramsVersion() (v string, err error) {
	c, err := programScopeAssetsDB()
	if err != nil {
		return "", err
	}
	err = c.query(`SELECT COUNT(*), COALESCE(SUM(present), 0), COALESCE(MAX(id), 0), COALESCE(MAX(updated_at), 0),
		(SELECT COUNT(*) FROM domains), (SELECT COALESCE(MAX(id), 0) FROM domains) FROM program_scope_assets`, func(r rowScanner) error {
		var n [6]int64
		err := r.Scan(&n[0], &n[1], &n[2], &n[3], &n[4], &n[5])
		v = fmt.Sprint(n)
		return err
	})
	return v, err
}

// scopeNames matches a pattern that names something. "*.*" and "a*.*" do not: every domain
// would belong to the program.
var scopeNames = regexp.MustCompile(`^[^/?#]*[A-Za-z0-9][^/?#]*[A-Za-z0-9][^/?#]*\.`)

// RefreshAssetPrograms works out which programs each root domain belongs to: those with the
// domain, a name below it or a wildcard over it in scope. Single addresses in a scope are
// stored as addresses.
func RefreshAssetPrograms() error {
	if _, err := ensureAssetTables(); err != nil {
		return err
	}
	c, err := programScopeAssetsDB()
	if err != nil {
		return err
	}
	list, err := ListDomains()
	if err != nil {
		return err
	}
	type program struct{ platform, handle string }
	domains := map[string]string{} // as they are stored, by the name in small letters
	for _, d := range list {
		domains[strings.ToLower(d)] = d
	}
	names := map[program]string{}
	links := map[string]map[program]bool{}
	wildcards := map[string][]program{}
	addresses := map[string]bool{}
	link := func(domain string, p program) {
		if d := domains[domain]; d != "" {
			if links[d] == nil {
				links[d] = map[program]bool{}
			}
			links[d][p] = true
		}
	}
	if err := c.query(`SELECT platform, handle, program_name, asset FROM program_scope_assets
		WHERE present = 1 AND in_scope = 1 AND type_class IN ('web', 'api', 'ip_range', 'other')`, func(r rowScanner) error {
		var p program
		var name, asset string
		if err := r.Scan(&p.platform, &p.handle, &name, &asset); err != nil {
			return err
		}
		names[p] = max(names[p], name)
		if net, err := netip.ParsePrefix(strings.TrimSpace(asset)); err == nil {
			if net.IsSingleIP() {
				addresses[net.Addr().String()] = true
			}
			return nil
		}
		host := NormalizeCatalogHost(asset)
		if ip := assetIP(host); ip != "" {
			addresses[ip] = true
			return nil
		}
		if _, rest, ok := strings.Cut(strings.TrimSpace(asset), "://"); ok {
			asset = rest // https://*.example.com
		}
		wildcard := strings.HasPrefix(strings.TrimSpace(asset), "*.")
		if re := ScopePattern(asset); re != nil { // api-*.example.com, example.*
			if !scopeNames.MatchString(asset) {
				return nil
			}
			for name := range domains {
				if re.MatchString(name) {
					link(name, p)
				}
			}
			_, host, _ = strings.Cut(asset[strings.LastIndex(asset, "*"):], ".")
			host = NormalizeCatalogHost(host)
		}
		if host == "" {
			return nil
		}
		for _, d := range ParentDomains(host) {
			link(d, p)
		}
		if wildcard {
			wildcards[host] = append(wildcards[host], p)
		}
		return nil
	}); err != nil {
		return err
	}
	for name := range domains {
		for _, d := range ParentDomains(name) {
			for _, p := range wildcards[d] {
				link(name, p)
			}
		}
	}
	ips := []string{}
	for ip := range addresses {
		ips = append(ips, ip)
	}
	if err := SaveAddresses(map[string][]string{"": ips}, time.Now().Unix()); err != nil {
		return err
	}

	return inTx(func(tx triageConn) error {
		type row struct {
			domain string
			program
		}
		var gone [][]any
		if err := tx.query(`SELECT domain, platform, handle, name FROM asset_programs`, func(r rowScanner) error {
			var old row
			var name string
			if err := r.Scan(&old.domain, &old.platform, &old.handle, &name); err != nil {
				return err
			}
			if links[old.domain][old.program] && names[old.program] == name {
				delete(links[old.domain], old.program)
			} else {
				gone = append(gone, []any{old.domain, old.platform, old.handle})
			}
			return nil
		}); err != nil {
			return err
		}
		for _, args := range gone {
			if err := tx.exec(`DELETE FROM asset_programs WHERE domain = ? AND platform = ? AND handle = ?`, args...); err != nil {
				return err
			}
		}
		var args []any
		for domain, programs := range links {
			for p := range programs {
				args = append(args, domain, p.platform, p.handle, names[p])
			}
		}
		for part := range slices.Chunk(args, 2000) {
			if err := tx.exec(`INSERT INTO asset_programs (domain, platform, handle, name) VALUES (?,?,?,?)`+
				strings.Repeat(`,(?,?,?,?)`, len(part)/4-1)+` ON CONFLICT (domain, platform, handle) DO UPDATE SET name = excluded.name`, part...); err != nil {
				return err
			}
		}
		return nil
	})
}
