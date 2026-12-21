package db

// Asset graph: the "what exists" half of the dual-graph. The exploration graph
// (hunt_nodes/edges) records what the agents DID; this layer records what they
// FOUND exists — domains, subdomains, IPs, endpoints, services, technologies —
// and how those assets relate to each other. Together the two layers give a
// planner a complete picture: "here is the target's surface, and here is what
// we have already tested on it."
//
// Asset nodes are global (not per-run): once an asset is discovered it stays
// in the graph across runs. Edges between assets are typed relationships
// (resolves_to, hosts, serves, runs, exposes). Exploration nodes link to asset
// nodes through the existing host/class fields + a new asset_id on hunt_nodes.
//
// The schema lives alongside hunt_runs (same lazy-init pattern, same DB).

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Asset node types.
const (
	AssetDomain    = "domain"
	AssetSubdomain = "subdomain"
	AssetIP        = "ip"
	AssetPort      = "port"
	AssetEndpoint  = "endpoint"
	AssetService   = "service"
	AssetTech      = "tech"
	AssetParam     = "param"
)

var assetNodeTypes = []string{
	AssetDomain, AssetSubdomain, AssetIP, AssetPort,
	AssetEndpoint, AssetService, AssetTech, AssetParam,
}

// Asset edge types.
const (
	AssetEdgeResolvesTo = "resolves_to" // subdomain → IP
	AssetEdgeHosts      = "hosts"       // IP → port
	AssetEdgeServes     = "serves"      // port → service/endpoint
	AssetEdgeRuns       = "runs"        // service → tech
	AssetEdgeExposes    = "exposes"     // endpoint → param
	AssetEdgeChildOf    = "child_of"    // subdomain → domain
	AssetEdgeLinkedTo   = "linked_to"   // generic cross-reference
)

var assetEdgeTypes = []string{
	AssetEdgeResolvesTo, AssetEdgeHosts, AssetEdgeServes,
	AssetEdgeRuns, AssetEdgeExposes, AssetEdgeChildOf, AssetEdgeLinkedTo,
}

// AssetNode is one discovered asset.
type AssetNode struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Value     string `json:"value"`
	Label     string `json:"label,omitempty"`
	Program   string `json:"program,omitempty"`
	Meta      string `json:"meta,omitempty"` // JSON blob for type-specific data
	Source    string `json:"source,omitempty"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

// AssetEdge links two asset nodes.
type AssetEdge struct {
	ID        string `json:"id"`
	FromID    string `json:"from_id"`
	ToID      string `json:"to_id"`
	Type      string `json:"type"`
	Label     string `json:"label,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

var assetGraphSchemaPG = []string{
	`CREATE TABLE IF NOT EXISTS asset_nodes (
		id TEXT PRIMARY KEY,
		type TEXT NOT NULL DEFAULT '',
		value TEXT NOT NULL DEFAULT '',
		label TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		meta TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_nodes_type ON asset_nodes(type)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_nodes_program ON asset_nodes(program)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_asset_nodes_uniq ON asset_nodes(type, value, program)`,
	`CREATE TABLE IF NOT EXISTS asset_edges (
		id TEXT PRIMARY KEY,
		from_id TEXT NOT NULL DEFAULT '',
		to_id TEXT NOT NULL DEFAULT '',
		type TEXT NOT NULL DEFAULT '',
		label TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_edges_from ON asset_edges(from_id)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_edges_to ON asset_edges(to_id)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_asset_edges_uniq ON asset_edges(from_id, to_id, type)`,
}

var assetGraphSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS asset_nodes (
		id TEXT PRIMARY KEY,
		type TEXT NOT NULL DEFAULT '',
		value TEXT NOT NULL DEFAULT '',
		label TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		meta TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_nodes_type ON asset_nodes(type)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_nodes_program ON asset_nodes(program)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_asset_nodes_uniq ON asset_nodes(type, value, program)`,
	`CREATE TABLE IF NOT EXISTS asset_edges (
		id TEXT PRIMARY KEY,
		from_id TEXT NOT NULL DEFAULT '',
		to_id TEXT NOT NULL DEFAULT '',
		type TEXT NOT NULL DEFAULT '',
		label TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_edges_from ON asset_edges(from_id)`,
	`CREATE INDEX IF NOT EXISTS idx_asset_edges_to ON asset_edges(to_id)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_asset_edges_uniq ON asset_edges(from_id, to_id, type)`,
}

var (
	assetGraphMu      sync.Mutex
	assetGraphReadyOn DB
)

func assetGraphDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	schema := assetGraphSchemaPG
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, schema = sqliteTriage{s: d}, assetGraphSchemaSQLite
	default:
		return nil, errors.New("asset graph: unsupported backend")
	}
	assetGraphMu.Lock()
	defer assetGraphMu.Unlock()
	if assetGraphReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("asset graph schema: %w", err)
			}
		}
		assetGraphReadyOn = dbInstance
	}
	return c, nil
}

const assetNodeCols = `id, type, value, label, program, meta, source, created_at, updated_at`

func scanAssetNode(r rowScanner, a *AssetNode) error {
	return r.Scan(&a.ID, &a.Type, &a.Value, &a.Label, &a.Program, &a.Meta, &a.Source, &a.CreatedAt, &a.UpdatedAt)
}

const assetEdgeCols = `id, from_id, to_id, type, label, created_at`

func scanAssetEdge(r rowScanner, a *AssetEdge) error {
	return r.Scan(&a.ID, &a.FromID, &a.ToID, &a.Type, &a.Label, &a.CreatedAt)
}

// UpsertAssetNode inserts or updates an asset node. On conflict (type+value+program)
// it updates label/meta/source/updated_at. Returns the node with its id.
func UpsertAssetNode(in AssetNode) (*AssetNode, error) {
	in.Type = strings.ToLower(strings.TrimSpace(in.Type))
	in.Value = strings.TrimSpace(in.Value)
	if !inSet(assetNodeTypes, in.Type) {
		return nil, fmt.Errorf("asset node: type %q is not one of %s", in.Type, strings.Join(assetNodeTypes, "/"))
	}
	if in.Value == "" {
		return nil, errors.New("asset node: value is required")
	}
	in.Label = truncateRunes(strings.TrimSpace(in.Label), 500)
	in.Program = strings.TrimSpace(in.Program)
	in.Meta = truncateRunes(strings.TrimSpace(in.Meta), 8000)
	in.Source = truncateRunes(strings.TrimSpace(in.Source), 500)

	c, err := assetGraphDB()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Unix()

	// Check if exists.
	var existing *AssetNode
	err = c.query(`SELECT `+assetNodeCols+` FROM asset_nodes WHERE type = ? AND value = ? AND program = ?`,
		func(r rowScanner) error {
			var a AssetNode
			if err := scanAssetNode(r, &a); err != nil {
				return err
			}
			existing = &a
			return nil
		}, in.Type, in.Value, in.Program)
	if err != nil {
		return nil, err
	}

	if existing != nil {
		if err := c.exec(`UPDATE asset_nodes SET label = ?, meta = ?, source = ?, updated_at = ? WHERE id = ?`,
			in.Label, in.Meta, in.Source, now, existing.ID); err != nil {
			return nil, err
		}
		existing.Label = in.Label
		existing.Meta = in.Meta
		existing.Source = in.Source
		existing.UpdatedAt = now
		return existing, nil
	}

	if in.ID == "" {
		in.ID = randID("a_")
	}
	in.CreatedAt, in.UpdatedAt = now, now
	err = c.exec(`INSERT INTO asset_nodes (`+assetNodeCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
		in.ID, in.Type, in.Value, in.Label, in.Program, in.Meta, in.Source, in.CreatedAt, in.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &in, nil
}

// GetAssetNode returns one asset node by id.
func GetAssetNode(id string) (*AssetNode, error) {
	c, err := assetGraphDB()
	if err != nil {
		return nil, err
	}
	var out *AssetNode
	err = c.query(`SELECT `+assetNodeCols+` FROM asset_nodes WHERE id = ?`, func(r rowScanner) error {
		var a AssetNode
		if err := scanAssetNode(r, &a); err != nil {
			return err
		}
		out = &a
		return nil
	}, id)
	return out, err
}

// AssetNodeFilter narrows ListAssetNodes.
type AssetNodeFilter struct {
	Type    string
	Program string
	Value   string // substring match
	Limit   int
	Offset  int
}

// ListAssetNodes returns matching nodes.
func ListAssetNodes(f AssetNodeFilter) ([]*AssetNode, int, error) {
	c, err := assetGraphDB()
	if err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 500
	}
	where := []string{"1=1"}
	var args []any
	if t := strings.ToLower(strings.TrimSpace(f.Type)); t != "" {
		where = append(where, "type = ?")
		args = append(args, t)
	}
	if p := strings.TrimSpace(f.Program); p != "" {
		where = append(where, "program = ?")
		args = append(args, p)
	}
	if v := strings.TrimSpace(f.Value); v != "" {
		where = append(where, "value LIKE ?")
		args = append(args, "%"+v+"%")
	}
	wsql := strings.Join(where, " AND ")

	var total int
	_ = c.query(`SELECT COUNT(*) FROM asset_nodes WHERE `+wsql, func(r rowScanner) error {
		return r.Scan(&total)
	}, args...)

	var out []*AssetNode
	err = c.query(`SELECT `+assetNodeCols+` FROM asset_nodes WHERE `+wsql+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
		func(r rowScanner) error {
			var a AssetNode
			if err := scanAssetNode(r, &a); err != nil {
				return err
			}
			out = append(out, &a)
			return nil
		}, append(args, f.Limit, f.Offset)...)
	return out, total, err
}

// UpsertAssetEdge inserts an edge, idempotent on (from, to, type).
func UpsertAssetEdge(in AssetEdge) (*AssetEdge, error) {
	in.FromID = strings.TrimSpace(in.FromID)
	in.ToID = strings.TrimSpace(in.ToID)
	in.Type = strings.ToLower(strings.TrimSpace(in.Type))
	if in.FromID == "" || in.ToID == "" {
		return nil, errors.New("asset edge: from_id and to_id are required")
	}
	if in.FromID == in.ToID {
		return nil, errors.New("asset edge: a node cannot link to itself")
	}
	if !inSet(assetEdgeTypes, in.Type) {
		return nil, fmt.Errorf("asset edge: type %q is not one of %s", in.Type, strings.Join(assetEdgeTypes, "/"))
	}
	in.Label = truncateRunes(strings.TrimSpace(in.Label), 500)
	c, err := assetGraphDB()
	if err != nil {
		return nil, err
	}
	if in.ID == "" {
		in.ID = randID("ae_")
	}
	in.CreatedAt = time.Now().UTC().Unix()
	err = c.exec(`INSERT INTO asset_edges (`+assetEdgeCols+`) VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		in.ID, in.FromID, in.ToID, in.Type, in.Label, in.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &in, nil
}

// AssetNeighbors returns all edges from or to a node.
func AssetNeighbors(nodeID string) ([]*AssetEdge, error) {
	c, err := assetGraphDB()
	if err != nil {
		return nil, err
	}
	var out []*AssetEdge
	err = c.query(`SELECT `+assetEdgeCols+` FROM asset_edges WHERE from_id = ? OR to_id = ? ORDER BY created_at ASC`,
		func(r rowScanner) error {
			var a AssetEdge
			if err := scanAssetEdge(r, &a); err != nil {
				return err
			}
			out = append(out, &a)
			return nil
		}, nodeID, nodeID)
	return out, err
}

// ProgramAssetGraph returns the full asset graph for a program.
func ProgramAssetGraph(program string, limit int) ([]*AssetNode, []*AssetEdge, error) {
	if limit <= 0 || limit > 10000 {
		limit = 2000
	}
	nodes, _, err := ListAssetNodes(AssetNodeFilter{Program: program, Limit: limit})
	if err != nil {
		return nil, nil, err
	}
	if len(nodes) == 0 {
		return nodes, nil, nil
	}
	c, err := assetGraphDB()
	if err != nil {
		return nil, nil, err
	}
	nodeIDs := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		nodeIDs[n.ID] = true
	}
	var edges []*AssetEdge
	err = c.query(`SELECT `+assetEdgeCols+` FROM asset_edges ORDER BY created_at ASC`,
		func(r rowScanner) error {
			var a AssetEdge
			if err := scanAssetEdge(r, &a); err != nil {
				return err
			}
			if nodeIDs[a.FromID] || nodeIDs[a.ToID] {
				edges = append(edges, &a)
			}
			return nil
		})
	return nodes, edges, err
}

// DeleteAssetNode removes a node and all its edges.
func DeleteAssetNode(id string) error {
	c, err := assetGraphDB()
	if err != nil {
		return err
	}
	if err := c.exec(`DELETE FROM asset_edges WHERE from_id = ? OR to_id = ?`, id, id); err != nil {
		return err
	}
	return c.exec(`DELETE FROM asset_nodes WHERE id = ?`, id)
}

// AssetGraphStats returns counts by type for a program.
func AssetGraphStats(program string) (map[string]int, error) {
	c, err := assetGraphDB()
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	where := "1=1"
	var args []any
	if p := strings.TrimSpace(program); p != "" {
		where = "program = ?"
		args = append(args, p)
	}
	err = c.query(`SELECT type, COUNT(*) FROM asset_nodes WHERE `+where+` GROUP BY type`,
		func(r rowScanner) error {
			var t string
			var n int
			if err := r.Scan(&t, &n); err != nil {
				return err
			}
			out[t] = n
			return nil
		}, args...)
	return out, err
}
