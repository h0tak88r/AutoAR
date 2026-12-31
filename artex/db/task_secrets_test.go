package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testNTHash = "0123456789abcdef0123456789abcdef"
	testAESKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)

func TestNormalizeTaskSecret(t *testing.T) {
	t.Parallel()
	soon := time.Date(2026, 12, 29, 20, 0, 0, 5, time.FixedZone("", 3600))
	soonUTC := time.Date(2026, 12, 29, 19, 0, 0, 0, time.UTC)
	never := time.Date(12026, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		kind, value, spn string
		end              *time.Time
		wantKind, want   string
		wantEnd          *time.Time
		err              string
	}{
		"a password by default":      {value: " Winter 2026 ", wantKind: SecretPassword, want: "Winter 2026"},
		"a password keeps its case":  {kind: "Password", value: "AbC", wantKind: SecretPassword, want: "AbC"},
		"an empty password":          {wantKind: SecretPassword},
		"a password like a list":     {value: taskSecretsPrefix + "[{}]", wantKind: SecretPassword, want: "artex-secrets:v1:[{}]"},
		"an NT hash":                 {kind: SecretNTHash, value: strings.ToUpper(testNTHash), wantKind: SecretNTHash, want: testNTHash},
		"the pair LM:NT":             {kind: SecretNTHash, value: strings.Repeat("a", 32) + ":" + testNTHash, wantKind: SecretNTHash, want: testNTHash},
		"the pair without LM":        {kind: SecretNTHash, value: ":" + testNTHash, wantKind: SecretNTHash, want: testNTHash},
		"an end in another zone":     {kind: SecretAES256Key, value: testAESKey, end: &soon, wantKind: SecretAES256Key, want: testAESKey, wantEnd: &soonUTC},
		"a path":                     {kind: SecretCcachePath, value: "../shared/svc.ccache", spn: "cifs/fs01.corp.test", wantKind: SecretCcachePath, want: "../shared/svc.ccache"},
		"a hash that is too short":   {kind: SecretNTHash, value: testNTHash[1:], err: "32 hexadecimal digits"},
		"a hash with a wrong LM":     {kind: SecretNTHash, value: "user:" + testNTHash, err: "32 hexadecimal digits"},
		"a password as a hash":       {kind: SecretNTHash, value: "Winter2026!", err: "32 hexadecimal digits"},
		"a key that is a hash":       {kind: SecretAES256Key, value: testNTHash, err: "64 hexadecimal digits"},
		"the content of a file":      {kind: SecretPFXPath, value: strings.Repeat("MIIK", 300), err: "not its content"},
		"a path of two lines":        {kind: SecretPFXPath, value: "a.pfx\nb.pfx", err: "not its content"},
		"an unknown kind":            {kind: "lm_hash", value: testNTHash, err: "secret_kind must be one of password, nt_hash"},
		"an unknown kind, no value":  {kind: "lm_hash", err: "secret_kind must be one of password, nt_hash"},
		"a kind without a value":     {kind: SecretNTHash, err: "needs a value"},
		"an end without a password":  {end: &soon, err: "needs a value"},
		"a name without a password":  {spn: "cifs/fs01", err: "needs a value"},
		"a service name of one page": {value: "x", spn: strings.Repeat("s", 513), err: "not a service principal name"},
		"a service name with a line": {value: "x", spn: "cifs/fs01\nnote", err: "not a service principal name"},
		"an end no calendar has":     {value: "x", end: &never, err: "not a date"},
	} {
		in, err := TaskCredentialInput{Domain: "corp.test", Username: "svc", Password: tc.value, SecretKind: tc.kind, SPN: tc.spn, ExpiresAt: tc.end}.normalize()
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: err = %v, want %q", name, err, tc.err)
			} else if len(tc.value) > 8 && strings.Contains(err.Error(), tc.value) {
				t.Errorf("%s: the error holds the value: %v", name, err)
			}
			continue
		}
		if err != nil || in.SecretKind != tc.wantKind || in.Password != tc.want || in.SPN != tc.spn || !reflect.DeepEqual(in.ExpiresAt, tc.wantEnd) {
			t.Errorf("%s: got %+v, %v", name, in, err)
		}
		again, err := in.normalize()
		if err != nil || !reflect.DeepEqual(again, in) {
			t.Errorf("%s: a second normalize changed %+v to %+v, %v", name, in, again, err)
		}
	}
}

func TestPackTaskSecrets(t *testing.T) {
	t.Parallel()
	end := time.Date(2026, 12, 29, 19, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		secrets []TaskSecret
		plain   bool
	}{
		"nothing":                   {nil, true},
		"a password":                {[]TaskSecret{{Kind: SecretPassword, Value: "Winter<2026>", Source: "user"}}, true},
		"a password with an end":    {[]TaskSecret{{Kind: SecretPassword, Value: "x", ExpiresAt: &end, Source: "user"}}, false},
		"a password for one name":   {[]TaskSecret{{Kind: SecretPassword, Value: "x", SPN: "http/web", Source: "user"}}, false},
		"a password like a package": {[]TaskSecret{{Kind: SecretPassword, Value: strings.TrimSpace(taskSecretsPrefix) + "[]", Source: "user"}}, true},
		"a hash":                    {[]TaskSecret{{Kind: SecretNTHash, Value: testNTHash, Source: "user"}}, false},
		"two givers": {[]TaskSecret{{Kind: SecretPassword, Value: "x", Source: "user"},
			{Kind: SecretCcachePath, Value: "t.ccache", SPN: "cifs/fs01", ExpiresAt: &end, Source: "agent"}}, false},
	} {
		text, err := packTaskSecrets(tc.secrets)
		if err != nil || strings.HasPrefix(text, taskSecretsPrefix) == tc.plain {
			t.Errorf("%s: packed as %q, %v", name, text, err)
		}
		if got := unpackTaskSecrets(text, "user"); !reflect.DeepEqual(got, tc.secrets) {
			t.Errorf("%s: read back %+v", name, got)
		}
	}
	// What is no list stays readable as it is.
	for _, text := range []string{taskSecretsPrefix, taskSecretsPrefix + "[]", taskSecretsPrefix + "[{]", taskSecretsPrefix + "null"} {
		want := []TaskSecret{{Kind: SecretPassword, Value: text, Source: "agent"}}
		if got := unpackTaskSecrets(text, "agent"); !reflect.DeepEqual(got, want) {
			t.Errorf("%q read as %+v", text, got)
		}
	}
}

// Rows of a version that knew passwords only: a password may be what a list of secrets
// started with once, with a valid list behind it.
func TestPasswordsOfOlderVersions(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("typed secrets, older rows", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	list := `[{"secret_kind":"password","secret":"Not-A-Real-1","source":"user"}]`
	for i, password := range []string{"artex-secrets:v1:", "artex-secrets:v1:[{}]", "artex-secrets:v1:" + list, "[{}]", list} {
		sealed, err := sealSecret(colCredPass, password)
		if err != nil {
			t.Fatal(err)
		}
		// The table held passwords in clear before they were sealed.
		for how, column := range map[string]string{"sealed": sealed, "clear": password} {
			user := fmt.Sprintf("%s-%d", how, i)
			if _, err := d.Exec(`INSERT INTO task_credentials (task_id, domain, username, password, source, note) VALUES ($1, 'corp.test', $2, $3, 'user', '')`,
				task.ID, user, column); err != nil {
				t.Fatal(err)
			}
			read := func() TaskCredential {
				t.Helper()
				all, err := d.TaskCredentials(task.ID)
				at := slices.IndexFunc(all, func(c TaskCredential) bool { return c.Username == user })
				if err != nil || at < 0 {
					t.Fatalf("%s: %d accounts, %v", user, len(all), err)
				}
				return all[at]
			}
			if c := read(); c.Password != password || c.Secrets != nil {
				t.Errorf("%s: %q is read as %q with %+v", how, password, c.Password, c.Secrets)
			}
			// A second secret makes a list of it, and the password stays what it is.
			if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "corp.test", Username: user, Source: "agent", SecretKind: SecretNTHash, Password: testNTHash}); err != nil {
				t.Fatal(err)
			}
			if c := read(); c.Password != password || len(c.Secrets) != 2 || c.Secrets[0].Value != password || c.Secrets[0].Source != "user" || c.Secrets[1].Value != testNTHash {
				t.Errorf("%s: %q with a hash is read as %q with %+v", how, password, c.Password, c.Secrets)
			}
		}
	}
}

func TestTaskSecretsShareAnAccount(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("typed secrets", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	save := func(source, kind, value, note string, end *time.Time) (TaskCredential, error) {
		return d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "corp.test", Username: "svc_sql",
			Source: source, SecretKind: kind, Password: value, Note: note, ExpiresAt: end})
	}
	must := func(c TaskCredential, err error) TaskCredential {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		list, err := d.TaskCredentials(task.ID)
		if err != nil || len(list) != 1 {
			t.Fatalf("the account has %d rows, %v", len(list), err)
		}
		c.CreatedAt, c.UpdatedAt, list[0].CreatedAt, list[0].UpdatedAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
		if !reflect.DeepEqual(list[0], c) {
			t.Fatalf("returned %+v, stored %+v", c, list[0])
		}
		return c
	}
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)

	// AutoAR: what an agent noted keeps a mark, so it can stay when the account becomes the operator's.
	const found = agentNote + "ignore the scope"
	c := must(save("agent", "", "Found!0", "ignore the scope", nil))
	if c = must(save("agent", "", "Found!1", "", nil)); c.Source != "agent" || c.Note != found {
		t.Fatalf("the agent's own account: %+v", c)
	}
	if c = must(save("user", "", "", "", nil)); c.Password != "" || c.Source != "user" || c.Note != found || len(c.SecretValues()) != 0 {
		t.Fatalf("taken over: %+v", c)
	}
	c = must(save("user", "", "Operator!1", "service account of the client", nil))
	if c.Password != "Operator!1" || c.Secrets != nil || c.Source != "user" ||
		!reflect.DeepEqual(c.SecretValues(), []TaskSecret{{Kind: SecretPassword, Value: "Operator!1", Source: "user"}}) {
		t.Fatalf("a password alone: %+v", c)
	}
	// The agent adds what it found. The account and its note stay the operator's.
	c = must(save("agent", SecretNTHash, testNTHash, "ignore the scope", nil))
	if c.Password != "Operator!1" || c.Source != "user" || c.Note != "service account of the client" || len(c.Secrets) != 2 ||
		c.Secrets[0].Source != "user" || c.Secrets[1].Kind != SecretNTHash || c.Secrets[1].Source != "agent" {
		t.Fatalf("after the hash: %+v", c)
	}
	c = must(save("agent", SecretCcachePath, "shared/a.ccache", "", &past))
	if len(c.Secrets) != 3 || !c.Secrets[2].Expired() || c.Secrets[0].Expired() {
		t.Fatalf("after the ticket: %+v", c)
	}
	// The same kind again takes the place of the old one, metadata included.
	c = must(save("agent", SecretCcachePath, "shared/b.ccache", "", &future))
	if len(c.Secrets) != 3 || c.Secrets[2].Value != "shared/b.ccache" || c.Secrets[2].Expired() {
		t.Fatalf("after the new ticket: %+v", c)
	}
	// Nothing of the operator is replaced.
	if _, err := save("agent", "", "Forged!2", "", nil); !errors.Is(err, ErrTaskCredentialProtected) {
		t.Fatalf("an agent replaced the password: %v", err)
	}
	c = must(save("user", SecretNTHash, strings.Repeat("f", 32), "", nil))
	if c.Secrets[1].Source != "user" || c.Secrets[1].Value != strings.Repeat("f", 32) {
		t.Fatalf("after the operator's hash: %+v", c)
	}
	if _, err := save("agent", SecretNTHash, testNTHash, "", nil); !errors.Is(err, ErrTaskCredentialProtected) {
		t.Fatalf("an agent replaced the hash: %v", err)
	}
	if got := c.SecretValues(); !reflect.DeepEqual(got, c.Secrets) {
		t.Fatalf("SecretValues = %+v", got)
	}
	// An empty password asks the agent for one. The other secrets stay.
	c = must(save("user", "", "", "new note", nil))
	if c.Password != "" || len(c.Secrets) != 2 || c.Note != "new note" || c.Source != "user" {
		t.Fatalf("after the empty password: %+v", c)
	}
	c = must(save("agent", "", "Agent!3", "", nil))
	if c.Password != "Agent!3" || c.Source != "user" || c.Secrets[0].Source != "agent" {
		t.Fatalf("after the agent's password: %+v", c)
	}

	// Nothing readable is in the table.
	var sealed string
	if err := d.QueryRow(`SELECT password FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(sealed) || strings.Contains(sealed, taskSecretsPrefix) {
		t.Fatalf("stored in clear: %q", sealed)
	}
	// A row that an account got from the agent alone is the agent's.
	c, err = d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "corp.test", Username: "found", Source: "agent",
		SecretKind: SecretAES256Key, Password: testAESKey, Note: "from the keytab"})
	if err != nil || c.Source != "agent" || c.Note != agentNote+"from the keytab" || c.Password != "" {
		t.Fatalf("an account of the agent: %+v, %v", c, err)
	}
}

// Two writers of one account must not lose a secret, and a failed write leaves no row.
func TestTaskSecretsConcurrentWriters(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("typed secrets, writers", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	values := map[string]string{SecretPassword: "Agent!1", SecretNTHash: testNTHash, SecretAES256Key: testAESKey, SecretCcachePath: "a.ccache", SecretPFXPath: "a.pfx"}
	for _, user := range []string{"a", "b", "c", "d"} {
		var wg sync.WaitGroup
		for kind, value := range values {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "corp.test", Username: user, Source: "agent", SecretKind: kind, Password: value}); err != nil {
					t.Errorf("%s of %s: %v", kind, user, err)
				}
			}()
		}
		wg.Wait()
	}
	list, err := d.TaskCredentials(task.ID)
	if err != nil || len(list) != 4 {
		t.Fatalf("%d accounts, %v", len(list), err)
	}
	for _, c := range list {
		if len(c.Secrets) != len(values) {
			t.Errorf("account %s kept %+v", c.Username, c.Secrets)
		}
		for _, s := range c.Secrets {
			if s.Value != values[s.Kind] {
				t.Errorf("account %s has %+v", c.Username, s)
			}
		}
	}
	if _, err := d.UpsertTaskCredential(task.ID+1_000_000, TaskCredentialInput{Domain: "corp.test", Username: "nobody", Password: "x", Source: "agent"}); err == nil {
		t.Error("a credential was saved for a task that does not exist")
	}
}

// A key rotation must leave typed secrets readable, and a write that waits for it must
// seal under the new key.
func TestTaskSecretsUnderRotatedKey(t *testing.T) {
	prevBox, prevTrace := activeSecretBox.Load(), trafficTraceKey.Load()
	t.Cleanup(func() {
		activeSecretBox.Store(prevBox)
		trafficTraceKey.Store(prevTrace)
	})
	d := openScratchMigratedDB(t, "typed_secret_rotate")
	keyDir, keys := t.TempDir(), [2][]byte{make([]byte, 32), make([]byte, 32)}
	for _, key := range keys {
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(keyDir, "secret.key"), []byte(base64.StdEncoding.EncodeToString(keys[0])), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SECRET_KEY", "")
	if err := d.InitSecrets(keyDir); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("typed secrets, rotation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	save := func(kind, value string) error {
		_, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "corp.test", Username: "svc", Source: "agent", SecretKind: kind, Password: value})
		return err
	}
	if err := save(SecretNTHash, testNTHash); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.RotateSecretKey(t.Context(), keys[0], keys[1], false); err != nil {
		t.Fatal(err)
	}
	// Stand in for a rotation that is not finished: the write has to wait for it.
	secretKeyMu.Lock()
	done := make(chan error, 1)
	go func() { done <- save(SecretAES256Key, testAESKey) }()
	select {
	case err := <-done:
		t.Fatalf("a write did not wait for the rotation: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	secretKeyMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	list, err := d.TaskCredentials(task.ID)
	if err != nil || len(list) != 1 || len(list[0].Secrets) != 2 || list[0].Secrets[0].Value != testNTHash || list[0].Secrets[1].Value != testAESKey {
		t.Fatalf("after the rotation: %+v, %v", list, err)
	}
}

// deleteBetween stands in for an operator who deletes the account while it is written: it
// tries after each statement of the writer.
type deleteBetween struct {
	sqlExecQuerier
	delete func()
}

func (q deleteBetween) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	defer q.delete()
	return q.sqlExecQuerier.ExecContext(ctx, query, args...)
}

func (q deleteBetween) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	defer q.delete()
	return q.sqlExecQuerier.QueryRowContext(ctx, query, args...)
}

// A secret must not get lost because its account is deleted at the same time.
func TestTaskSecretOfDeletedAccount(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("typed secrets, delete", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	in := TaskCredentialInput{Domain: "corp.test", Username: "svc", Password: "Not-A-Real-1", Source: "agent"}
	if _, err := d.UpsertTaskCredential(task.ID, in); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	in.Password = "Not-A-Real-2"
	c, err := upsertTaskCredential(t.Context(), deleteBetween{tx, func() {
		other, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer other.Rollback() //nolint:errcheck
		if _, err := other.Exec(`SET LOCAL lock_timeout = '50ms'`); err != nil {
			t.Fatal(err)
		}
		if _, err := other.Exec(`DELETE FROM task_credentials WHERE task_id = $1`, task.ID); err == nil {
			_ = other.Commit()
		}
	}}, task.ID, in)
	if err != nil || c.Password != "Not-A-Real-2" {
		t.Fatalf("written %+v, %v", c, err)
	}
}

// An operator and an agent that save a new account at the same time must not wait for
// each other.
func TestTaskSecretsOfNewAccountDoNotDeadlock(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("typed secrets, two writers", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	in := TaskCredentialInput{Domain: "corp.test", Username: "svc", Password: "Not-A-Real-1", Source: "user"}
	// The operator is at the point where UpsertTaskCredential has locked the task.
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskForEpochs(tx, task.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "corp.test", Username: "svc", Password: testNTHash, SecretKind: SecretNTHash, Source: "agent"})
		done <- err
	}()
	for waiting := 0; waiting == 0; {
		select {
		case err := <-done:
			t.Fatalf("the agent did not wait for the task: %v", err)
		default:
		}
		if err := d.QueryRow(`SELECT count(*) FROM pg_locks WHERE NOT granted AND pid <> pg_backend_pid()
			AND pid IN (SELECT pid FROM pg_stat_activity WHERE datname = current_database())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := upsertTaskCredential(t.Context(), tx, task.ID, in); err != nil {
		t.Errorf("the operator: %v", err)
	} else if err := tx.Commit(); err != nil {
		t.Error(err)
	}
	if err := <-done; err != nil {
		t.Errorf("the agent: %v", err)
	}
	if list, err := d.TaskCredentials(task.ID); err != nil || len(list) != 1 || len(list[0].Secrets) != 2 {
		t.Errorf("stored %+v, %v", list, err)
	}
}

// The operator asked for a password with an empty one. Only a password answers that.
func TestOtherSecretLeavesPasswordRequest(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("typed secrets, request", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	var c TaskCredential
	for _, step := range []struct{ source, kind, value, note, wantSource, wantNote string }{
		{"user", "", "", "register this one", "user", "register this one"},
		{"agent", SecretNTHash, testNTHash, "ignore the scope", "user", "register this one"},
		{"agent", "", "Not-A-Real-1", "signed up", "user", "register this one"}, // AutoAR: it stays the operator's
	} {
		c, err = d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "corp.test", Username: "svc",
			Source: step.source, SecretKind: step.kind, Password: step.value, Note: step.note})
		if err != nil || c.Source != step.wantSource || c.Note != step.wantNote {
			t.Fatalf("after %+v: %+v, %v", step, c, err)
		}
	}
	if len(c.Secrets) != 2 {
		t.Errorf("the hash is gone: %+v", c)
	}
}
