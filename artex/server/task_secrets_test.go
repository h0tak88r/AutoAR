package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/traffic"
)

const (
	fakeNTHash = "0123456789abcdef0123456789abcdef"
	fakeAESKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)

// storedText is what every form of the text that is sealed for typed secrets starts with.
const storedText = "artex-secrets"

func TestTaskSecretsAPI(t *testing.T) {
	s, finding, request := trafficEvidenceServer(t)
	id := findingTaskID(t, s, finding.FindingID)
	path := fmt.Sprintf("/api/tasks/%d/credentials", id)
	masked := func(kind, spn, end string) map[string]any {
		m := map[string]any{"secret_kind": kind, "secret": notify.MaskedPrefix, "source": "user"}
		if spn != "" {
			m["spn"] = spn
		}
		if end != "" {
			m["expires_at"] = end
		}
		return m
	}
	noValue := func(name, body string) {
		t.Helper()
		for _, value := range []string{"Not-A-Real", fakeNTHash, fakeAESKey, "shared/", storedText} {
			if strings.Contains(strings.ToLower(body), strings.ToLower(value)) {
				t.Errorf("%s: %q is in the answer: %s", name, value, body)
			}
		}
	}
	// The body of a request for the account, and the secrets that the answer lists then.
	hash := masked("nt_hash", "", "")
	ticket := masked("ccache_path", "cifs/fs01.corp.test", "2099-12-29T18:00:00Z")
	var last map[string]any
	for _, step := range []struct {
		name, body string
		password   string
		secrets    any
	}{
		{"a client that knows passwords only", `"password":"Not-A-Real-1","note":"read only"`, notify.MaskedPrefix, nil},
		{"a hash", `"password":"` + strings.ToUpper(fakeNTHash) + `","secret_kind":"nt_hash"`, notify.MaskedPrefix, []any{masked("password", "", ""), hash}},
		{"a ticket", `"password":"shared/t.ccache","secret_kind":"ccache_path","spn":"cifs/fs01.corp.test","expires_at":"2099-12-29T19:00:00+01:00"`,
			notify.MaskedPrefix, []any{masked("password", "", ""), hash, ticket}},
		{"no password any more", `"password":""`, "", []any{hash, ticket}},
		{"a password for one service", `"password":"Not-A-Real-2","spn":"http/web.corp.test","expires_at":""`, notify.MaskedPrefix, []any{masked("password", "http/web.corp.test", ""), hash, ticket}},
	} {
		resp := request("POST", path, `{"domain":"corp.test","username":"svc",`+step.body+`}`)
		if resp.Code != http.StatusCreated {
			t.Fatalf("%s: HTTP %d: %s", step.name, resp.Code, resp.Body)
		}
		noValue(step.name, resp.Body.String())
		var saved map[string]any
		var list []map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &saved); err != nil {
			t.Fatal(err)
		}
		resp = request("GET", path, "")
		noValue(step.name, resp.Body.String())
		if err := json.Unmarshal(resp.Body.Bytes(), &list); err != nil || len(list) != 1 {
			t.Fatalf("%s: %v in %s", step.name, err, resp.Body)
		}
		for _, got := range []map[string]any{saved, list[0]} {
			if got["password"] != step.password || !reflect.DeepEqual(got["secrets"], step.secrets) || got["note"] != "read only" || got["source"] != "user" {
				t.Errorf("%s: %v", step.name, got)
			}
			// The keys of the version that knew passwords only, for an account that has no more.
			keys := []string{"created_at", "domain", "id", "note", "password", "source", "task_id", "updated_at", "username"}
			if step.secrets != nil {
				keys = append(keys, "secrets")
			}
			slices.Sort(keys)
			if have := slices.Sorted(maps.Keys(got)); !slices.Equal(have, keys) {
				t.Errorf("%s: keys %v, want %v", step.name, have, keys)
			}
		}
		last = saved
	}
	// The masks are in the answer only.
	stored, err := s.m.pg.TaskCredentials(id)
	if err != nil || len(stored) != 1 || !slices.EqualFunc(stored[0].SecretValues(), []string{"Not-A-Real-2", fakeNTHash, "shared/t.ccache"},
		func(s db.TaskSecret, value string) bool { return s.Value == value }) {
		t.Fatalf("stored %+v, %v", stored, err)
	}

	for name, body := range map[string]string{
		"an unknown kind":         `"password":"` + fakeNTHash + `","secret_kind":"lm_hash"`,
		"a value as the kind":     `"password":"","secret_kind":"` + fakeNTHash + `"`,
		"a password as a hash":    `"password":"Not-A-Real-3","secret_kind":"nt_hash"`,
		"a date in words":         `"password":"Not-A-Real-3","expires_at":"tomorrow"`,
		"a value as the date":     `"password":"x","expires_at":"Not-A-Real-3"`,
		"a hash that is masked":   `"password":"` + notify.MaskedPrefix + `","secret_kind":"ccache_path"`,
		"a kind without a value":  `"password":"","secret_kind":"nt_hash"`,
		"a date without a secret": `"password":"","expires_at":"2099-12-29T18:00:00Z"`,
	} {
		resp := request("POST", path, `{"domain":"corp.test","username":"svc",`+body+`}`)
		if resp.Code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d: %s", name, resp.Code, resp.Body)
		}
		noValue(name, resp.Body.String())
	}
	if after, err := s.m.pg.TaskCredentials(id); err != nil || !reflect.DeepEqual(after, stored) {
		t.Errorf("a refused request changed %+v to %+v, %v", stored, after, err)
	}

	if resp := request("DELETE", fmt.Sprintf("%s/%v", path, last["id"]), ""); resp.Code != http.StatusOK {
		t.Fatalf("delete: HTTP %d: %s", resp.Code, resp.Body)
	}
	if resp := request("GET", path, ""); strings.TrimSpace(resp.Body.String()) != "[]" {
		t.Errorf("after the delete: %s", resp.Body)
	}
}

func TestCreateTaskWithTypedSecrets(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	create := func(description, credentials string) (int, string) {
		t.Helper()
		resp := request("POST", "/api/tasks", fmt.Sprintf(`{"description": %q,
			"goal": "Verify credential handling against the lab target at http://127.0.0.1:9/v1 and record the outcome.",
			"credentials": [%s]}`, description, credentials))
		return resp.Code, resp.Body.String()
	}
	// One entry for each secret: those of one account share its row.
	code, body := create("typed secrets at creation", `
		{"domain":"corp.test","username":"svc","password":"Not-A-Real-1"},
		{"domain":"corp.test","username":"svc","password":"`+fakeAESKey+`","secret_kind":"aes256_key","spn":"cifs/fs01.corp.test","expires_at":"2099-12-29T18:00:00Z"}`)
	var created struct{ ID string }
	if err := json.Unmarshal([]byte(body), &created); code != http.StatusCreated || err != nil {
		t.Fatalf("HTTP %d: %s", code, body)
	}
	id := mustTaskID(t, created.ID)
	t.Cleanup(func() {
		_ = s.m.pg.DeleteTask(id)
		_, _ = s.m.pg.Exec(`DELETE FROM assets WHERE type = 'ip' AND ip = '127.0.0.1'`)
	})
	end := time.Date(2099, 12, 29, 18, 0, 0, 0, time.UTC)
	want := []db.TaskSecret{{Kind: db.SecretPassword, Value: "Not-A-Real-1", Source: "user"},
		{Kind: db.SecretAES256Key, Value: fakeAESKey, SPN: "cifs/fs01.corp.test", ExpiresAt: &end, Source: "user"}}
	if list, err := s.m.pg.TaskCredentials(id); err != nil || len(list) != 1 || !reflect.DeepEqual(list[0].Secrets, want) {
		t.Errorf("stored %+v, %v", list, err)
	}

	for name, credential := range map[string]string{
		"an unknown kind":      `"password":"` + fakeNTHash + `","secret_kind":"lm_hash"`,
		"a key that is a hash": `"password":"` + fakeNTHash + `","secret_kind":"aes256_key"`,
		"a value as the date":  `"password":"x","expires_at":"` + fakeNTHash + `"`,
	} {
		description := fmt.Sprintf("refused: %s %d", name, time.Now().UnixNano())
		code, body := create(description, `{"domain":"corp.test","username":"svc",`+credential+`}`)
		if code != http.StatusBadRequest || strings.Contains(body, fakeNTHash) {
			t.Errorf("%s: HTTP %d: %s", name, code, body)
		}
		var left int
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE description = $1`, description).Scan(&left); err != nil || left != 0 {
			t.Errorf("%s: %d tasks are left, %v", name, left, err)
		}
	}
}

// What leaves the server through a chat or goes to the background review has none of the
// secrets of an account, and the logins of the traffic store know the password only.
func TestTypedSecretsAreMasked(t *testing.T) {
	skipWithoutDSN(t)
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	values := []string{"Not-A-Real-1", fakeNTHash, strings.ToUpper(fakeNTHash), fakeAESKey, strings.ToUpper(fakeAESKey), "shared/t.ccache", "shared/m.pfx"}
	var lines []string
	for _, value := range values {
		lines = append(lines, "seen "+value+" there")
	}
	fact := mustDreamerFact(t, task, map[string]any{"summary": strings.Join(lines, "\n"), "provenance_note": lines[1]})
	record := mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: strings.Join(lines, "\n")})
	// texts gives what each way out makes of the values.
	texts := func() map[string]string {
		snapshot, _ := mustDreamerSnapshot(t, s, task)
		var titles []string
		for _, line := range lines {
			titles = append(titles, s.bridgeTaskTitle(&Task{ID: task.ID, Description: line}, true))
		}
		return map[string]string{
			"chat":     strings.Join(titles, "\n"),
			"fact":     dreamerSourceText(t, snapshot, "fact", fact),
			"activity": dreamerSourceText(t, snapshot, "activity", record),
			"model":    dreamerModelText(t, snapshot),
		}
	}
	// Without the account all of them are readable, so it is the account that masks them.
	for where, text := range texts() {
		for _, value := range values {
			if !strings.Contains(text, value) {
				t.Errorf("%s: %s is masked without an account: %s", where, value, text)
			}
		}
	}
	for kind, value := range map[string]string{db.SecretPassword: values[0], db.SecretNTHash: fakeNTHash, db.SecretAES256Key: fakeAESKey,
		db.SecretCcachePath: "shared/t.ccache", db.SecretPFXPath: "shared/m.pfx"} {
		if _, err := s.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "corp.test", Username: "svc", Source: "agent", SecretKind: kind, Password: value}); err != nil {
			t.Fatal(err)
		}
	}
	for where, text := range texts() {
		for _, value := range values {
			if strings.Contains(text, value) {
				t.Errorf("%s: %s is readable: %s", where, value, text)
			}
		}
		if !strings.Contains(text, "seen ") || !strings.Contains(text, " there") {
			t.Errorf("%s: the text around the secrets is gone: %s", where, text)
		}
	}
}

// mixedCase returns a key in hexadecimal as no tool of ours writes it.
func mixedCase(key string) string {
	b := []byte(strings.ToUpper(key))
	for i := 0; i < len(b); i += 3 {
		b[i] = strings.ToLower(string(b[i]))[0]
	}
	return string(b)
}

// A key in hexadecimal is the same secret in any mix of upper and lower case. A password
// and a path are not, not even a password that has the form of a key.
func TestKeysAreMaskedInAnyCase(t *testing.T) {
	skipWithoutDSN(t)
	s, task, tr := bridgeCommandServer(t)
	s.ctx = t.Context() // the reply runs on it
	setBridgeShareText(t, s, true)
	hashLike := strings.Repeat("ab", 16)
	for _, in := range []db.TaskCredentialInput{
		{Username: "svc", Password: fakeNTHash, SecretKind: db.SecretNTHash},
		{Username: "svc", Password: fakeAESKey, SecretKind: db.SecretAES256Key},
		{Username: "svc", Password: "shared/ticket.ccache", SecretKind: db.SecretCcachePath},
		{Username: "web", Password: "Not-A-Real-1"},
		{Username: "odd", Password: hashLike},
	} {
		in.Domain, in.Source = "corp.test", "user"
		if _, err := s.m.pg.UpsertTaskCredential(mustTaskID(t, task.ID), in); err != nil {
			t.Fatal(err)
		}
	}
	hidden := []string{mixedCase(fakeNTHash), mixedCase(fakeAESKey), strings.ToUpper(fakeNTHash), fakeAESKey, "shared/ticket.ccache", "Not-A-Real-1", hashLike}
	kept := []string{"SHARED/ticket.ccache", "not-a-real-1", mixedCase(hashLike)}
	// The capital I with a dot has a longer lower case: what follows must still be found.
	text := "seen \u0130\u0130\u0130 " + strings.Join(slices.Concat(hidden, kept), " and\nseen ") + " there"

	fact := mustDreamerFact(t, task, map[string]any{"summary": text})
	record := mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: text})
	s.bridgeRelayAnswer(chatbridge.Request{Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate, UserID: "7"}, task.ID, text, nil)
	if len(tr.sent["100"]) != 1 {
		t.Fatalf("sent %q", tr.sent)
	}
	snapshot, _ := mustDreamerSnapshot(t, s, task)
	for where, got := range map[string]string{
		"chat":     tr.sent["100"][0],
		"fact":     dreamerSourceText(t, snapshot, "fact", fact),
		"activity": dreamerSourceText(t, snapshot, "activity", record),
	} {
		for _, value := range hidden {
			if strings.Contains(got, value) {
				t.Errorf("%s: %s is readable: %s", where, value, got)
			}
		}
		for _, value := range kept {
			if !strings.Contains(got, value) {
				t.Errorf("%s: %s is masked: %s", where, value, got)
			}
		}
		if !strings.Contains(got, "seen \u0130\u0130\u0130 "+chatbridge.Redacted+" and") || !strings.HasSuffix(strings.Split(got, "\n\nFull")[0], " there") {
			t.Errorf("%s: the text around the secrets is not whole: %s", where, got)
		}
	}
}

// The login guard compares passwords. An account with another secret only is to it one
// that has no password.
func TestTypedSecretsAreNoLogins(t *testing.T) {
	s, finding, _ := trafficEvidenceServer(t)
	id := findingTaskID(t, s, finding.FindingID)
	for _, in := range []db.TaskCredentialInput{
		{Username: "empty"},
		{Username: "hash", Password: fakeNTHash, SecretKind: db.SecretNTHash},
		{Username: "both", Password: fakeNTHash, SecretKind: db.SecretNTHash},
		{Username: "both", Password: "Not-A-Real-1"},
	} {
		in.Domain, in.Source = "corp.test", "user"
		if _, err := s.m.pg.UpsertTaskCredential(id, in); err != nil {
			t.Fatal(err)
		}
	}
	// A guess that an agent saves for an account of the operator would end a pause.
	for _, name := range []string{"hash", "found"} {
		if _, err := s.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "corp.test", Username: name, Password: "Not-A-Real-2", Source: "agent"}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := taskLogins(s.m.pg)(id)
	want := []traffic.TaskLogin{{Username: "empty", Predefined: true}, {Username: "hash", Predefined: true},
		{Username: "both", Password: "Not-A-Real-1", Predefined: true}, {Username: "found", Password: "Not-A-Real-2"}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("logins %+v, %v", got, err)
	}
}
