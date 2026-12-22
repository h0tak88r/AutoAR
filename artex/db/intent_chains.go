package db

import (
	"encoding/json"
	"fmt"
)

// SteeredChain is an exploit chain given to an intent after it was created.
type SteeredChain struct {
	ID    string `json:"id"`
	After int64  `json:"after"` // the newest node when the intent was steered
}

// SteeredChains returns the chains AddSteeredChain stored in an intent payload.
func SteeredChains(payload json.RawMessage) []SteeredChain {
	var p struct {
		Chains []SteeredChain `json:"steered_chains"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return nil
	}
	return p.Chains
}

// AddSteeredChain records that an intent of this exploration now also follows the
// chain id. The summary stays as it is. One statement, so a concurrent write to
// the payload is not lost; the same chain given again only moves its mark.
func (s *ExplorationStore) AddSteeredChain(intentID int64, id string) error {
	res, err := s.db.Exec(`UPDATE exploration_nodes
		SET payload = jsonb_set(payload, '{steered_chains}',
			COALESCE((SELECT jsonb_agg(c) FROM jsonb_array_elements(COALESCE(payload->'steered_chains', '[]'::jsonb)) c WHERE c->>'id' <> $3), '[]'::jsonb)
			|| jsonb_build_object('id', $3::text, 'after', (SELECT COALESCE(max(id), 0) FROM exploration_nodes))),
		content_version = content_version + 1
		WHERE id = $1 AND exploration_id = $2 AND kind = 'intent'`, intentID, s.expID, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("intent %d not found in this task (%v)", intentID, err)
	}
	return nil
}
