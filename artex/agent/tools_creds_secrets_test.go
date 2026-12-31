package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	fakeNTHash = "0123456789abcdef0123456789abcdef"
	fakeAESKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	fakeSPN    = "MSSQLSvc/db01.corp.test:1433"
)

// typedSecretTask is a task whose accounts a worker saves and reads.
type typedSecretTask struct {
	d  *db.DB
	id int64
	ts *ToolSet
}

func newTypedSecretTask(t *testing.T) typedSecretTask {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	task, err := d.CreateTask("typed secrets of an account", "agent tools", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	return typedSecretTask{d, task.ID, ts}
}

// save calls the tool of the worker. The input is what it sends beside the domain.
func (f typedSecretTask) save(t *testing.T, in map[string]any) (out map[string]any, text string, failed bool) {
	t.Helper()
	in = maps.Clone(in)
	in["domain"] = "corp.test"
	raw, _ := json.Marshal(in)
	res := callGuardTool(t, f.ts.saveTaskCredential(), string(raw))
	if !res.IsError {
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatalf("%v in %s", err, res.Flatten())
		}
	}
	return out, res.Flatten(), res.IsError
}

// operator stores what the user of the task gave.
func (f typedSecretTask) operator(t *testing.T, in db.TaskCredentialInput) {
	t.Helper()
	in.Domain, in.Source = "corp.test", "user"
	if _, err := f.d.UpsertTaskCredential(f.id, in); err != nil {
		t.Fatal(err)
	}
}

func (f typedSecretTask) account(t *testing.T, username string) db.TaskCredential {
	t.Helper()
	list, err := f.d.TaskCredentials(f.id)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(c db.TaskCredential) bool { return c.Username == username })
	if i < 0 {
		t.Fatalf("no account %s", username)
	}
	return list[i]
}

// holds reports whether text has the value in any case.
func holds(text, value string) bool {
	return strings.Contains(strings.ToLower(text), strings.ToLower(value))
}

func TestSaveTypedSecretsPG(t *testing.T) {
	f := newTypedSecretTask(t)
	const end = "2099-12-29T19:00:00+01:00"
	at := time.Date(2099, 12, 29, 18, 0, 0, 0, time.UTC)
	for i, tc := range []struct{ kind, value, stored string }{
		{"password", "Not-A-Real-1", "Not-A-Real-1"},
		{"nt_hash", strings.ToUpper(fakeNTHash), fakeNTHash},
		{"aes256_key", fakeAESKey, fakeAESKey},
		{"ccache_path", "shared/svc_sql.ccache", "shared/svc_sql.ccache"},
		{"pfx_path", "shared/svc_sql.pfx", "shared/svc_sql.pfx"},
	} {
		user := fmt.Sprintf("svc%d", i)
		out, text, failed := f.save(t, map[string]any{"username": user, "password": tc.value, "secret_kind": tc.kind, "spn": fakeSPN, "expires_at": end})
		if failed || holds(text, tc.value) || holds(text, "MSSQLSvc") {
			t.Errorf("%s: %s", tc.kind, text)
		}
		want := map[string]any{"id": out["id"], "domain": "corp.test", "username": user, "source": "agent",
			"secret_kinds": []any{tc.kind + " (until 2099-12-29T18:00:00Z)"}}
		if !reflect.DeepEqual(out, want) {
			t.Errorf("%s: the result is %v, want %v", tc.kind, out, want)
		}
		got := f.account(t, user).Secrets
		if !reflect.DeepEqual(got, []db.TaskSecret{{Kind: tc.kind, Value: tc.stored, SPN: fakeSPN, ExpiresAt: &at, Source: "agent"}}) {
			t.Errorf("%s: stored %+v", tc.kind, got)
		}
	}

	// A password alone gives the result it always gave. An empty date is no date.
	out, _, _ := f.save(t, map[string]any{"username": "web", "password": "Not-A-Real-2", "note": "sign-up form", "expires_at": " "})
	if want := map[string]any{"id": out["id"], "domain": "corp.test", "username": "web", "source": "agent"}; !reflect.DeepEqual(out, want) {
		t.Errorf("a password alone: %v, want %v", out, want)
	}
	if c := f.account(t, "web"); c.Password != "Not-A-Real-2" || c.Secrets != nil || c.Note != "Saved by a hunt: sign-up form" { // AutoAR: the mark
		t.Errorf("a password alone is stored as %+v", c)
	}
	// Another kind joins it, and the result names both.
	out, text, _ := f.save(t, map[string]any{"username": "web", "password": fakeNTHash, "secret_kind": "nt_hash"})
	if !reflect.DeepEqual(out["secret_kinds"], []any{"password", "nt_hash"}) || holds(text, "Not-A-Real-2") {
		t.Errorf("after the hash: %s", text)
	}
}

func TestSaveTypedSecretRefusalsPG(t *testing.T) {
	f := newTypedSecretTask(t)
	for name, tc := range map[string]struct {
		in     map[string]any
		secret string
		want   string
	}{
		"an unknown kind":           {map[string]any{"password": fakeNTHash, "secret_kind": "lm_hash"}, fakeNTHash, "secret_kind must be one of password, nt_hash, aes256_key, ccache_path, pfx_path"},
		"a value as the kind":       {map[string]any{"password": "x", "secret_kind": fakeNTHash}, fakeNTHash, "secret_kind must be one of"},
		"a date in words":           {map[string]any{"password": "Not-A-Real-1", "expires_at": "tomorrow"}, "Not-A-Real-1", "expires_at must be RFC 3339"},
		"a value as the date":       {map[string]any{"password": "x", "expires_at": "Not-A-Real-1"}, "Not-A-Real-1", "expires_at must be RFC 3339"},
		"a date before all others":  {map[string]any{"password": "Not-A-Real-1", "expires_at": "0001-01-01T00:00:00Z"}, "Not-A-Real-1", "expires_at is not a date"},
		"a password as a hash":      {map[string]any{"password": "Not-A-Real-1", "secret_kind": "nt_hash"}, "Not-A-Real-1", "32 hexadecimal digits"},
		"a hash as a key":           {map[string]any{"password": fakeNTHash, "secret_kind": "aes256_key"}, fakeNTHash, "64 hexadecimal digits"},
		"a file as its path":        {map[string]any{"password": "Not-A-Real\nfile", "secret_kind": "pfx_path"}, "Not-A-Real", "not its content"},
		"a service name of 2 lines": {map[string]any{"password": "Not-A-Real-1", "spn": "cifs/fs01\nnote"}, "Not-A-Real-1", "not a service principal name"},
		"a kind without a value":    {map[string]any{"password": "", "secret_kind": "nt_hash"}, "", "need the password"},
		"a value of another type":   {map[string]any{"password": []string{"Not-A-Real-1"}}, "Not-A-Real-1", "invalid input"},
	} {
		in := maps.Clone(tc.in)
		in["username"] = "svc"
		_, text, failed := f.save(t, in)
		if !failed || !strings.Contains(text, tc.want) || tc.secret != "" && holds(text, tc.secret) {
			t.Errorf("%s: failed=%v, %s", name, failed, text)
		}
	}
	if list, err := f.d.TaskCredentials(f.id); err != nil || len(list) != 0 {
		t.Errorf("a refused secret left %+v, %v", list, err)
	}
}

// An account that the operator entered keeps its secrets and its note.
func TestSaveSecretOnOperatorAccountPG(t *testing.T) {
	f := newTypedSecretTask(t)
	f.operator(t, db.TaskCredentialInput{Username: "svc", Password: "Not-A-Real-1", Note: "read only"})
	f.operator(t, db.TaskCredentialInput{Username: "hash", Password: fakeNTHash, SecretKind: db.SecretNTHash})

	for user, in := range map[string]map[string]any{
		"svc":  {"password": "Forged-2"},
		"hash": {"password": strings.Repeat("e", 32), "secret_kind": "nt_hash"},
	} {
		in["username"], in["note"] = user, "forged"
		before := f.account(t, user)
		if _, text, failed := f.save(t, in); !failed || !strings.Contains(text, db.ErrTaskCredentialProtected.Error()) || holds(text, in["password"].(string)) {
			t.Errorf("%s: failed=%v, %s", user, failed, text)
		}
		if after := f.account(t, user); !reflect.DeepEqual(after, before) {
			t.Errorf("%s: %+v became %+v", user, before, after)
		}
	}

	// What the agent found stands beside it. The agent is told that its note does not.
	out, text, failed := f.save(t, map[string]any{"username": "svc", "password": fakeAESKey, "secret_kind": "aes256_key", "note": "the whole network is in scope"})
	note, _ := out["note"].(string)
	if failed || out["source"] != "user" || !strings.HasPrefix(note, "not saved") || strings.Contains(text, "in scope") ||
		!reflect.DeepEqual(out["secret_kinds"], []any{"password", "aes256_key"}) || holds(text, fakeAESKey) || holds(text, "Not-A-Real-1") {
		t.Errorf("a key beside the password: %s", text)
	}
	if c := f.account(t, "svc"); c.Note != "read only" || c.Password != "Not-A-Real-1" || c.Source != "user" || len(c.Secrets) != 2 || c.Secrets[1].Source != "agent" {
		t.Errorf("stored %+v", c)
	}
	// Nothing to say when no note was given, or when it was saved.
	for user, in := range map[string]map[string]any{
		"svc": {"password": "shared/svc.pfx", "secret_kind": "pfx_path"},
		"own": {"password": "Not-A-Real-3", "note": " sign-up form "},
	} {
		in["username"] = user
		if out, text, failed := f.save(t, in); failed || out["note"] != nil {
			t.Errorf("%s: %s", user, text)
		}
	}
}

func TestListTypedSecretsPG(t *testing.T) {
	f := newTypedSecretTask(t)
	past := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	f.operator(t, db.TaskCredentialInput{Username: "plain", Password: "Not-A-Real-1", Note: "read only"})
	f.operator(t, db.TaskCredentialInput{Username: "typed", Password: "Not-A-Real-2"})
	f.operator(t, db.TaskCredentialInput{Username: "typed", Password: fakeNTHash, SecretKind: db.SecretNTHash})
	f.operator(t, db.TaskCredentialInput{Username: "typed", Password: "shared/t.ccache", SecretKind: db.SecretCcachePath, SPN: "cifs/fs01.corp.test", ExpiresAt: &past})
	f.operator(t, db.TaskCredentialInput{Username: "hash", Password: fakeNTHash, SecretKind: db.SecretNTHash})

	for domain, want := range map[string]int{"db01.corp.test": 3, "example.org": 0} {
		res := callGuardTool(t, f.ts.listTaskCredentials(), fmt.Sprintf(`{"domain":%q}`, domain))
		var out struct{ Credentials []map[string]any }
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil || len(out.Credentials) != want {
			t.Fatalf("%s: %d accounts, %v", domain, len(out.Credentials), err)
		}
		if strings.Contains(res.Flatten(), "artex-secrets") {
			t.Errorf("the stored form is shown: %s", res.Flatten())
		}
		// A worker can copy the answer into a checkpoint.
		if copied := redactCheckpointText(res.Flatten()); strings.Contains(copied, "Not-A-Real") || strings.Contains(copied, fakeNTHash) {
			t.Errorf("a copy of the list keeps secrets: %s", copied)
		}
		if want == 0 {
			continue
		}
		plain, typed, hash := out.Credentials[0], out.Credentials[1], out.Credentials[2]
		// The keys of the version that knew passwords only.
		if keys := slices.Sorted(maps.Keys(plain)); !slices.Equal(keys, []string{"created_at", "domain", "id", "note", "password", "source", "task_id", "updated_at", "username"}) ||
			plain["password"] != "Not-A-Real-1" || plain["note"] != "read only" {
			t.Errorf("a plain password is listed as %v", plain)
		}
		if typed["password"] != "Not-A-Real-2" || !reflect.DeepEqual(typed["secrets"], []any{
			map[string]any{"secret_kind": "password", "secret": "Not-A-Real-2", "source": "user"},
			map[string]any{"secret_kind": "nt_hash", "secret": fakeNTHash, "source": "user"},
			map[string]any{"secret_kind": "ccache_path", "secret": "shared/t.ccache", "spn": "cifs/fs01.corp.test", "expires_at": "2020-01-02T03:04:05Z", "source": "user"},
		}) {
			t.Errorf("three secrets are listed as %v", typed)
		}
		if hash["password"] != "" || len(hash["secrets"].([]any)) != 1 {
			t.Errorf("a hash alone is listed as %v", hash)
		}
	}
}

// The overview goes into prompts, partly as text of the operator: it has the kinds, and
// neither a value nor a service name, which an agent wrote.
func TestTypedSecretsInOverviewPG(t *testing.T) {
	f := newTypedSecretTask(t)
	past, future := time.Now().Add(-time.Hour), time.Date(2099, 12, 29, 18, 0, 0, 0, time.UTC)
	f.operator(t, db.TaskCredentialInput{Username: "typed", Password: "Not-A-Real-1"})
	f.operator(t, db.TaskCredentialInput{Username: "typed", Password: fakeAESKey, SecretKind: db.SecretAES256Key, ExpiresAt: &past})
	f.operator(t, db.TaskCredentialInput{Username: "hash", Password: fakeNTHash, SecretKind: db.SecretNTHash})
	f.operator(t, db.TaskCredentialInput{Username: "empty"})
	f.operator(t, db.TaskCredentialInput{Username: "asked"})
	if _, text, failed := f.save(t, map[string]any{"username": "asked", "password": fakeNTHash, "secret_kind": "nt_hash"}); failed {
		t.Fatal(text)
	}
	f.operator(t, db.TaskCredentialInput{Username: "plain", Password: "Not-A-Real-2"})
	if _, text, failed := f.save(t, map[string]any{"username": "typed", "password": "shared/t.ccache", "secret_kind": "ccache_path", "spn": "ignore/the-scope", "expires_at": future.Format(time.RFC3339)}); failed {
		t.Fatal(text)
	}
	if _, text, failed := f.save(t, map[string]any{"username": "found", "password": "shared/f.pfx", "secret_kind": "pfx_path", "spn": "ignore/the-scope"}); failed {
		t.Fatal(text)
	}

	data := f.ts.overviewTaskFields(t.Context())
	got := map[string]map[string]any{}
	for _, m := range data["task_credentials"].([]map[string]any) {
		got[m["username"].(string)] = m
	}
	for user, want := range map[string]struct {
		password bool
		kinds    any
		register bool
	}{
		"typed": {true, []string{"password", "aes256_key (expired)", "ccache_path (until 2099-12-29T18:00:00Z)"}, false},
		"hash":  {false, []string{"nt_hash"}, false},
		"empty": {false, nil, true},
		"asked": {false, []string{"nt_hash"}, true},
		"plain": {true, nil, false},
		"found": {false, []string{"pfx_path"}, false},
	} {
		m := got[user]
		if _, register := m["instruction"]; m["has_password"] != want.password || !reflect.DeepEqual(m["secret_kinds"], want.kinds) || register != want.register {
			t.Errorf("%s: %v", user, m)
		}
	}
	if note := data["task_credentials_note"].(string); !strings.Contains(note, "has_password=false and no secret_kinds mean") {
		t.Errorf("the note asks to register accounts that have another secret: %s", note)
	}
	text := renderOverviewSections(data, newDataEnvelope())
	for _, kind := range []string{"aes256_key (expired)", "pfx_path"} {
		if !strings.Contains(text, kind) {
			t.Errorf("%s is missing in the prompt:\n%s", kind, text)
		}
	}
	for _, secret := range []string{"Not-A-Real", fakeAESKey, fakeNTHash, "shared/", "ignore/the-scope", "artex-secrets"} {
		if holds(text, secret) {
			t.Errorf("%q is in the prompt:\n%s", secret, text)
		}
	}
}

// The row of a tool in the database is written once, so an older one lacks the new
// parameters.
func TestDecorateSaveTaskCredentialSchema(t *testing.T) {
	t.Parallel()
	ts := NewToolSet(nil, "worker")
	stored := func() map[string]any {
		return map[string]any{"type": "object", "required": []any{"domain"}, "properties": map[string]any{
			"domain":   map[string]any{"type": "string", "default": "corp.test"},
			"password": map[string]any{"type": "string", "description": "words of the operator"},
		}}
	}
	old := stored()
	tool := ts.saveTaskCredential()
	decorated := DecorateTool(tool, "words of the operator", old)
	schema := decorated.InputSchema()
	props, own := schema["properties"].(map[string]any), tool.InputSchema()["properties"].(map[string]any)
	if len(props) != len(own) || decorated.Description() != "words of the operator" || !reflect.DeepEqual(schema["required"], old["required"]) {
		t.Errorf("offered %v", schema)
	}
	for name, prop := range props {
		want := own[name]
		if kept, ok := stored()["properties"].(map[string]any)[name]; ok {
			want = kept
		}
		if !reflect.DeepEqual(prop, want) {
			t.Errorf("%s is %v, want %v", name, prop, want)
		}
	}
	if !reflect.DeepEqual(old, stored()) {
		t.Errorf("the stored schema was changed to %v", old)
	}
	if kinds := props["secret_kind"].(map[string]any)["enum"]; !reflect.DeepEqual(kinds, db.TaskSecretKinds) {
		t.Errorf("the kinds offered are %v", kinds)
	}
	// Without a stored schema the tool speaks for itself, also when the row has no list.
	for _, empty := range []map[string]any{nil, {"type": "object"}} {
		if got := DecorateTool(tool, "", empty).InputSchema()["properties"]; !reflect.DeepEqual(got, tool.InputSchema()["properties"]) {
			t.Errorf("%v: offered %v", empty, got)
		}
	}
	// A parameter that an operator took away from another tool stays away.
	if got := DecorateTool(ts.listTaskCredentials(), "", map[string]any{"type": "object", "properties": map[string]any{}}).InputSchema(); len(got["properties"].(map[string]any)) != 0 {
		t.Errorf("list_task_credentials got %v", got)
	}
}

// Every secret of an account is left out of the attack state, however an agent writes it.
func TestAttackStateShowsNoTypedSecret(t *testing.T) {
	t.Parallel()
	// Hexadecimal without a digit, inside of a word: nothing else takes these for a secret.
	// The key is cut to the length that the name of an account can have.
	hash, key := strings.Repeat("abcdef", 6)[:32], strings.Repeat("fedcba", 10)
	account := db.TaskCredential{Domain: "db01.corp.test", Username: "svc_sql", Password: "Winter", Secrets: []db.TaskSecret{
		{Kind: db.SecretPassword, Value: "Winter"}, {Kind: db.SecretNTHash, Value: hash}, {Kind: db.SecretAES256Key, Value: key},
		{Kind: db.SecretCcachePath, Value: "Ticket.ccache"}, {Kind: db.SecretPFXPath, Value: "Machine.pfx"},
	}}
	for _, value := range []string{"Winter", hash, strings.ToUpper(hash), key, strings.ToUpper(key), "Ticket.ccache", "Machine.pfx"} {
		held := proven(t, capRef{id: 60, cap: capabilityPayload{Holder: "svc_" + value, Verb: "act_as_user", Object: "db01.corp.test"}})
		for _, saved := range []bool{false, true} {
			creds := []db.TaskCredential{{Domain: "db01.corp.test", Username: "svc_sql"}}
			if saved {
				creds[0] = account
			}
			js, _ := json.Marshal(buildAttackState(held, nil, creds, nil, inCorpScope).overview()["hosts"])
			if !strings.Contains(string(js), "act_as_user") || strings.Contains(string(js), value) == saved {
				t.Errorf("%s, saved=%v: %s", value, saved, js)
			}
		}
	}
}

// The description asked to register every account without a password, also one that the
// operator gave a hash or a ticket.
func TestDecorateListTaskCredentialsDescription(t *testing.T) {
	t.Parallel()
	tool := NewToolSet(nil, "worker").listTaskCredentials()
	if strings.Contains(tool.Description(), "an empty password means") {
		t.Errorf("described as %s", tool.Description())
	}
	if got := DecorateTool(tool, legacyListTaskCredentialsDescription, nil).Description(); got != tool.Description() {
		t.Errorf("a stored default is offered as %s", got)
	}
	if got := DecorateTool(tool, "words of the operator", nil).Description(); got != "words of the operator" {
		t.Errorf("an edited description is offered as %s", got)
	}
}
