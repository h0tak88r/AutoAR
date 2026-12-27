package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

// Shadow the catalog so the startup repair cannot touch other tests' rows.
func schemaTestServer(t *testing.T) *Server {
	t.Helper()
	pg := openToolsPG(t)
	pg.SetMaxOpenConns(1)
	if _, err := pg.Exec(`CREATE TEMP TABLE tools (LIKE public.tools INCLUDING ALL)`); err != nil {
		t.Fatal(err)
	}
	return &Server{m: &Manager{pg: pg}}
}

func TestToolSchemaUpdatesPG(t *testing.T) {
	s := schemaTestServer(t)
	pg := s.m.pg
	for _, path := range []string{"catalog", "custom", "http", "agent"} {
		t.Run(path, func(t *testing.T) {
			kind := "command"
			if path == "http" {
				kind = "http"
			}
			if _, err := pg.Exec(`INSERT INTO tools(key,system,kind,schema,agents,description)
				VALUES ($1,false,$2,'[]','["a","b"]','original')`, path, kind); err != nil {
				t.Fatal(err)
			}
			save := func(schema, agents string, enabled bool, want int) {
				t.Helper()
				body := fmt.Sprintf(`{"key":%q,"kind":%q,"schema":%s,"agents":%s,"enabled":%t}`, path, kind, schema, agents, enabled)
				if path == "agent" {
					res, err := s.toolUpdateCustomTool().Call(t.Context(), json.RawMessage(body), nil)
					if err != nil || res.IsError != (want != 200) {
						t.Errorf("%s: agent result %s, err=%v", body, res.Flatten(), err)
					}
					return
				}
				r := httptest.NewRequest("PUT", "/", strings.NewReader(body))
				r.SetPathValue("key", path)
				w := httptest.NewRecorder()
				if path == "catalog" {
					s.pgUpdateTool(w, r)
				} else {
					s.pgUpdateCustomTool(w, r)
				}
				if w.Code != want {
					t.Errorf("%s: HTTP %d, want %d: %s", body, w.Code, want, w.Body.String())
				}
			}
			save(`{"properties":{"x":{}},"required":null}`, `[]`, false, 400)
			save(`null`, `[]`, false, 400)
			save(`[ ]`, `["a"]`, true, 200) // unbind b; JSONB equality ignores formatting
			save(`[]`, `["b"]`, true, 400)  // cannot rebind
			save(`[]`, `["a"]`, false, 200) // disable
			save(`[]`, `[]`, true, 400)     // cannot re-enable, even while unbinding
			var restricted bool
			if err := pg.QueryRow(`SELECT NOT enabled AND agents='["a"]' AND schema='[]' AND description='original'
				FROM tools WHERE key=$1`, path).Scan(&restricted); err != nil || !restricted {
				t.Errorf("access-only update: restricted=%v err=%v", restricted, err)
			}
			if path == "http" {
				save(`{}`, `[]`, false, 400) // replacement HTTP schemas still need properties
			}
			save(`{"properties":{"x":{}},"required":[]}`, `["b"]`, true, 200)
			save(`[]`, `[]`, false, 400) // stale save after repair
		})
	}
}

func TestToolSchemaHealPG(t *testing.T) {
	s := schemaTestServer(t)
	pg := s.m.pg
	cases := []struct{ key, before, after string }{
		{"mixed", `{"required":["b",7,"\t","\n",null,true,"\u00a0"," a "],"maximum":1e400}`, `{"required":["b"," a "],"maximum":1e400}`},
		{"blank", `{"required":[" \r\n\t\u0085\u3000",""]}`, `{}`},
		{"scalar", `{"required":"","type":"object"}`, `{"type":"object"}`},
		{"null", `{"required":null}`, `{}`},
		{"empty", `{"required":[]}`, `{"required":[]}`},
		{"valid", `{"required":["x"]}`, `{"required":["x"]}`},
		{"omitted", `{"type":"object"}`, `{"type":"object"}`},
	}
	for _, tc := range cases {
		if _, err := pg.Exec(`INSERT INTO tools(key,schema,enabled,agents) VALUES ($1,$2,false,'["a"]')`, tc.key, tc.before); err != nil {
			t.Fatal(err)
		}
	}
	for pass := 1; pass <= 2; pass++ {
		if _, err := pg.Exec(`UPDATE tools SET updated_at='epoch'`); err != nil {
			t.Fatal(err)
		}
		s.healToolSchemaRequired()
		for _, tc := range cases {
			var got string
			var ok, touched bool
			err := pg.QueryRow(`SELECT schema::text, schema=$2::jsonb AND NOT enabled AND agents='["a"]', updated_at <> 'epoch'
				FROM tools WHERE key=$1`, tc.key, tc.after).Scan(&got, &ok, &touched)
			if err != nil || !ok || touched != (pass == 1 && tc.before != tc.after) {
				t.Errorf("pass %d, %s: schema=%s ok=%v touched=%v err=%v", pass, tc.key, got, ok, touched, err)
			}
		}
	}
}
