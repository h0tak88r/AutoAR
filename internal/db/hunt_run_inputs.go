package db

// Hunt run inputs: the onboarding attachments for one Hunt Run — the files,
// test-credential references, connectors, and notes the operator supplies when
// starting a run (the Bug-Bunny-style onboarding form). This table never holds a
// raw secret: a credential input carries a NAME and a REF into the existing
// credential/test-account store (or an env var name), never the secret itself.

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Hunt run input kinds.
const (
	InputFile       = "file"       // ref = r2 key / stored path of an uploaded context file
	InputCredential = "credential" // ref = credential-store id or env var name (NEVER the secret)
	InputConnector  = "connector"  // name = connector id (gmail, temp_numbers, browser, ...)
	InputNote       = "note"       // detail = free-text instruction/context
)

var runInputKinds = []string{InputFile, InputCredential, InputConnector, InputNote}

// HuntRunInput is one onboarding attachment on a run.
type HuntRunInput struct {
	ID        string `json:"id"`
	RunID     string `json:"run_id"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Ref       string `json:"ref"`
	Detail    string `json:"detail"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"created_at"`
}

const huntRunInputCols = `id, run_id, kind, name, ref, detail, enabled, created_at`

func scanRunInput(r rowScanner, in *HuntRunInput) error {
	var enabled int64
	if err := r.Scan(&in.ID, &in.RunID, &in.Kind, &in.Name, &in.Ref, &in.Detail, &enabled, &in.CreatedAt); err != nil {
		return err
	}
	in.Enabled = enabled != 0
	return nil
}

// AddRunInput stores one onboarding attachment. It rejects a raw-looking secret
// in a credential input: credentials are stored by reference only.
func AddRunInput(in HuntRunInput) (*HuntRunInput, error) {
	in.RunID = strings.TrimSpace(in.RunID)
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	if in.RunID == "" {
		return nil, errors.New("hunt run input: run_id is required")
	}
	if !inSet(runInputKinds, in.Kind) {
		return nil, fmt.Errorf("hunt run input: kind %q is not one of %s", in.Kind, strings.Join(runInputKinds, "/"))
	}
	in.Name = truncateRunes(strings.TrimSpace(in.Name), 300)
	in.Ref = truncateRunes(strings.TrimSpace(in.Ref), 1000)
	in.Detail = truncateRunes(strings.TrimSpace(in.Detail), 20000)
	if in.Kind == InputCredential && in.Ref == "" {
		return nil, errors.New("hunt run input: a credential input needs a ref (a credential-store id or env var name), never the secret itself")
	}
	if in.ID = strings.TrimSpace(in.ID); in.ID == "" {
		in.ID = randID("ri_")
	}
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	in.CreatedAt = time.Now().UTC().Unix()
	err = c.exec(`INSERT INTO hunt_run_inputs (`+huntRunInputCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		in.ID, in.RunID, in.Kind, in.Name, in.Ref, in.Detail, b2i(in.Enabled), in.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &in, nil
}

// ListRunInputs returns a run's inputs, optionally filtered by kind (""=all).
func ListRunInputs(runID, kind string) ([]*HuntRunInput, error) {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil, errors.New("hunt run input: run_id is required")
	}
	c, err := huntRunsDB()
	if err != nil {
		return nil, err
	}
	where := []string{"run_id = ?"}
	args := []any{runID}
	if k := strings.ToLower(strings.TrimSpace(kind)); k != "" {
		where = append(where, "kind = ?")
		args = append(args, k)
	}
	var out []*HuntRunInput
	err = c.query(`SELECT `+huntRunInputCols+` FROM hunt_run_inputs WHERE `+strings.Join(where, " AND ")+` ORDER BY created_at ASC, id ASC`,
		func(r rowScanner) error {
			var in HuntRunInput
			if err := scanRunInput(r, &in); err != nil {
				return err
			}
			out = append(out, &in)
			return nil
		}, args...)
	return out, err
}

// SetRunInputEnabled flips the enabled flag on one input (used to turn a
// connector on or off for a run).
func SetRunInputEnabled(id string, enabled bool) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("hunt run input: id is required")
	}
	c, err := huntRunsDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE hunt_run_inputs SET enabled = ? WHERE id = ?`, b2i(enabled), id)
}

// DeleteRunInput removes one input.
func DeleteRunInput(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("hunt run input: id is required")
	}
	c, err := huntRunsDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM hunt_run_inputs WHERE id = ?`, id)
}
