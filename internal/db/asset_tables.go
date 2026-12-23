package db

// The tables behind the Assets page that hold what no other table has: the routes, the
// addresses of the hosts, and which programs a root domain belongs to.

const assetEndpointsSchema = `CREATE TABLE IF NOT EXISTS asset_endpoints (
	id BIGSERIAL PRIMARY KEY,
	key TEXT NOT NULL UNIQUE,        -- short hash of method|scheme|host|port|path|params
	method TEXT NOT NULL DEFAULT '', -- GET, POST, ...; '' when nobody saw the request (a path found in a script)
	host TEXT NOT NULL,              -- lower case, without port
	domain TEXT NOT NULL,            -- the root domain it belongs to (domains.domain when there is one)
	port INTEGER NOT NULL DEFAULT 0, -- 0 = the scheme's own
	path TEXT NOT NULL,              -- folded: /orders/{id}/items
	params TEXT NOT NULL DEFAULT '', -- names, sorted: "id(query),qty(body)"
	url TEXT NOT NULL,               -- one real address that was seen, without its values
	source TEXT NOT NULL DEFAULT '', -- scan | js | hunt | traffic
	private BOOLEAN NOT NULL DEFAULT FALSE, -- only seen by private scans: members do not get it
	first_seen BIGINT NOT NULL,
	last_seen BIGINT NOT NULL
)`

var assetTables = []string{
	assetEndpointsSchema,
	`CREATE INDEX IF NOT EXISTS idx_asset_endpoints_domain ON asset_endpoints(domain)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_endpoints_host ON asset_endpoints(host)`, // 1 s for a million rows
	`CREATE TABLE IF NOT EXISTS asset_addresses (
	ip TEXT NOT NULL,
	host TEXT NOT NULL,
	first_seen BIGINT NOT NULL,
	last_seen BIGINT NOT NULL,
	PRIMARY KEY (ip, host)
)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_addresses_host ON asset_addresses(host)`,
	// One row per address, kept up to date by whoever writes asset_addresses, or
	// host_ports of an address.
	`CREATE TABLE IF NOT EXISTS asset_ips (
	ip TEXT PRIMARY KEY,
	net TEXT NOT NULL DEFAULT '',
	hosts INTEGER NOT NULL DEFAULT 0,
	first_seen BIGINT NOT NULL,
	last_seen BIGINT NOT NULL
)`,
	// The script files, which are no routes. The address is the newest one.
	`CREATE TABLE IF NOT EXISTS asset_scripts (
	id BIGSERIAL PRIMARY KEY,
	key TEXT NOT NULL UNIQUE, -- short hash of host|port|path
	host TEXT NOT NULL,
	domain TEXT NOT NULL,
	path TEXT NOT NULL,       -- folded: /static/main.{id}.js
	url TEXT NOT NULL,        -- without its query
	source TEXT NOT NULL DEFAULT '',
	private BOOLEAN NOT NULL DEFAULT FALSE,
	first_seen BIGINT NOT NULL,
	last_seen BIGINT NOT NULL
)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_scripts_domain ON asset_scripts(domain)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_scripts_host ON asset_scripts(host)`,
	`CREATE TABLE IF NOT EXISTS asset_programs (
	domain TEXT NOT NULL,
	platform TEXT NOT NULL,
	handle TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (domain, platform, handle)
)`,
}

var assetTablesReady lazyTables

func ensureAssetTables() (triageConn, error) { return assetTablesReady.open("assets", assetTables) }
