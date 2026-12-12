package db

// Program policy text, as returned by the platform's program listing (H1 ships
// the full policy markdown on every /v1/hackers/programs page). Stored apart
// from the programs cache so the list payload stays small, and so the detail
// drawer and the "policy mentions" filter work without a live platform call.

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

type ProgramPolicy struct {
	Platform  string `json:"platform"`
	Handle    string `json:"handle"`
	Policy    string `json:"policy"`
	UpdatedAt int64  `json:"updated_at"`
}

var (
	programPoliciesMu      sync.Mutex
	programPoliciesReadyOn DB
)

func programPoliciesDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c = sqliteTriage{s: d}
	default:
		return nil, fmt.Errorf("program policies: unsupported backend %T", dbInstance)
	}
	programPoliciesMu.Lock()
	defer programPoliciesMu.Unlock()
	if programPoliciesReadyOn == dbInstance {
		return c, nil
	}
	if err := c.exec(`CREATE TABLE IF NOT EXISTS program_policies (
		platform TEXT NOT NULL,
		handle TEXT NOT NULL,
		policy TEXT NOT NULL DEFAULT '',
		updated_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (platform, handle)
	)`); err != nil {
		return nil, fmt.Errorf("program policies schema: %w", err)
	}
	programPoliciesReadyOn = dbInstance
	return c, nil
}

// SaveProgramPolicies upserts policy text; rows whose text did not change are
// left alone so updated_at keeps meaning "policy last changed".
func SaveProgramPolicies(list []ProgramPolicy) (int, error) {
	c, err := programPoliciesDB()
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	saved := 0
	for _, p := range list {
		platform := strings.ToLower(strings.TrimSpace(p.Platform))
		handle := strings.ToLower(strings.TrimSpace(p.Handle))
		if platform == "" || handle == "" || strings.TrimSpace(p.Policy) == "" {
			continue
		}
		if err := c.exec(`INSERT INTO program_policies (platform, handle, policy, updated_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (platform, handle) DO UPDATE SET policy = excluded.policy, updated_at = excluded.updated_at
			WHERE program_policies.policy <> excluded.policy`, platform, handle, p.Policy, now); err != nil {
			return saved, err
		}
		saved++
	}
	return saved, nil
}

// GetProgramPolicy returns the stored policy for one program.
func GetProgramPolicy(platform, handle string) (ProgramPolicy, bool, error) {
	c, err := programPoliciesDB()
	if err != nil {
		return ProgramPolicy{}, false, err
	}
	var out ProgramPolicy
	found := false
	err = c.query(`SELECT platform, handle, policy, updated_at FROM program_policies WHERE platform = ? AND handle = ?`,
		func(r rowScanner) error {
			found = true
			return r.Scan(&out.Platform, &out.Handle, &out.Policy, &out.UpdatedAt)
		}, strings.ToLower(strings.TrimSpace(platform)), strings.ToLower(strings.TrimSpace(handle)))
	return out, found, err
}

// SearchProgramPolicies returns "platform|handle" keys whose policy contains
// every whitespace-separated term of q (case-insensitive).
func SearchProgramPolicies(q string) ([]string, error) {
	terms := strings.Fields(strings.ToLower(q))
	if len(terms) == 0 {
		return []string{}, nil
	}
	if len(terms) > 6 {
		terms = terms[:6]
	}
	c, err := programPoliciesDB()
	if err != nil {
		return nil, err
	}
	where := make([]string, 0, len(terms))
	args := make([]any, 0, len(terms))
	for _, t := range terms {
		where = append(where, `LOWER(policy) LIKE ? ESCAPE '!'`)
		args = append(args, "%"+likeEscape(t)+"%")
	}
	keys := []string{}
	err = c.query(`SELECT platform, handle FROM program_policies WHERE `+strings.Join(where, " AND "), func(r rowScanner) error {
		var p, h string
		if err := r.Scan(&p, &h); err != nil {
			return err
		}
		keys = append(keys, p+"|"+h)
		return nil
	}, args...)
	return keys, err
}

// ProgramTypeCounts is the in-scope, currently-present asset count per type
// class for one program in the normalized inventory.
type ProgramTypeCounts struct {
	Platform    string
	Handle      string
	ProgramName string
	Counts      map[string]int
}

// ListProgramTypeCounts groups the inventory by program and type class.
func ListProgramTypeCounts() ([]ProgramTypeCounts, error) {
	c, err := programScopeAssetsDB()
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	out := []ProgramTypeCounts{}
	err = c.query(`SELECT platform, handle, MAX(program_name), type_class, COUNT(*) FROM program_scope_assets
		WHERE in_scope = 1 AND present = 1 GROUP BY platform, handle, type_class`, func(r rowScanner) error {
		var platform, handle, name, class string
		var n int
		if err := r.Scan(&platform, &handle, &name, &class, &n); err != nil {
			return err
		}
		key := strings.ToLower(platform + "|" + handle)
		at, ok := idx[key]
		if !ok {
			out = append(out, ProgramTypeCounts{Platform: platform, Handle: handle, ProgramName: name, Counts: map[string]int{}})
			at = len(out) - 1
			idx[key] = at
		}
		if class == "" {
			class = ProgramAssetOther
		}
		out[at].Counts[class] += n
		return nil
	})
	return out, err
}
