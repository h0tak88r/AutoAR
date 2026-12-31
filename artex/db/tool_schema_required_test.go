package db

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestToolSchemaRequired(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{``, `{}`, `{"required":[]}`, `{"required":["x"," y "],"maximum":1e400}`} {
		if err := ValidateToolSchemaRequired(json.RawMessage(raw)); err != nil {
			t.Errorf("rejected %q: %v", raw, err)
		}
	}
	for _, raw := range []string{
		`{`, `null`, `[]`, `{"required":null}`, `{"required":""}`, `{"required":{}}`,
		`{"required":[null]}`, `{"required":[1e400]}`, `{"required":[true]}`,
		`{"required":["x",""]}`, `{"required":["\t\n\u00a0\u3000"]}`,
	} {
		if err := ValidateToolSchemaRequired(json.RawMessage(raw)); !errors.Is(err, ErrInvalidToolSchema) {
			t.Errorf("%q: got %v, want ErrInvalidToolSchema", raw, err)
		}
	}
}

// The catalog and custom writes are also called without the HTTP handlers.
func TestToolSchemaWritesPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetMaxOpenConns(1)
	if _, err := d.Exec(`CREATE TEMP TABLE tools (LIKE public.tools INCLUDING ALL)`); err != nil {
		t.Fatal(err)
	}
	tool := &Tool{Key: "schema_valid", Kind: "command", Schema: json.RawMessage(`{"required":[]}`), Enabled: true}
	if err := d.CreateCustomTool(tool); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`null`, `{"required":null}`, `{"required":["x",false]}`, `{`} {
		bad := &Tool{Key: tool.Key, Kind: tool.Kind, Schema: json.RawMessage(raw)}
		if err := d.UpdateCustomTool(bad); !errors.Is(err, ErrInvalidToolSchema) {
			t.Errorf("custom update %s: %v", raw, err)
		}
		if err := d.UpdateTool(tool.Key, "", bad.Schema, nil, false); !errors.Is(err, ErrInvalidToolSchema) {
			t.Errorf("catalog update %s: %v", raw, err)
		}
		bad.Key = "schema_invalid"
		if err := d.CreateCustomTool(bad); !errors.Is(err, ErrInvalidToolSchema) {
			t.Errorf("create %s: %v", raw, err)
		}
	}
	var intact bool
	if err := d.QueryRow(`SELECT count(*)=1 AND bool_and(enabled AND schema='{"required":[]}'::jsonb) FROM tools`).Scan(&intact); err != nil || !intact {
		t.Fatalf("invalid write reached the catalog: intact=%v err=%v", intact, err)
	}
}

// A concurrent correction is invisible to a plain SELECT until it commits.
// Wait for the stale save to reach the row lock before committing the fix.
func TestToolSchemaOverlappingSavePG(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, path := range []string{"catalog", "custom"} {
		t.Run(path, func(t *testing.T) {
			key := "schema_overlap_" + path
			const stale = `{"required":""}`
			if _, err := d.Exec(`INSERT INTO tools(key,system,kind,schema) VALUES ($1,false,'command',$2::jsonb)`, key, stale); err != nil {
				t.Fatal(err)
			}
			defer d.DeleteCustomTool(key)
			tx, err := d.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.Exec(`UPDATE tools SET schema='{"required":["x"]}' WHERE key=$1`, key); err != nil {
				t.Fatal(err)
			}
			other, pid := openSingleConnectionTestDB(t, dsn)
			done := make(chan error, 1)
			go func() {
				if path == "custom" {
					done <- other.UpdateCustomTool(&Tool{Key: key, Kind: "command", Schema: json.RawMessage(stale)})
				} else {
					done <- other.UpdateTool(key, "", json.RawMessage(stale), nil, false)
				}
			}()
			if err := waitForBackendBlock(d, pid, done); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := waitForMutationResult(done); !errors.Is(err, ErrInvalidToolSchema) {
				t.Errorf("stale save: got %v, want ErrInvalidToolSchema", err)
			}
			var intact bool
			if err := d.QueryRow(`SELECT enabled AND schema='{"required":["x"]}' FROM tools WHERE key=$1`, key).Scan(&intact); err != nil || !intact {
				t.Fatalf("stale save overwrote the correction: intact=%v err=%v", intact, err)
			}
		})
	}
}
