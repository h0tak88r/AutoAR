package db

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"regexp"
	"strings"
	"time"
)

// TaskCredential is a per-task test account (#3): either declared by the user at
// task creation (source=user, e.g. a program-provided alias account) or registered
// by the agent itself and recorded so it is not forgotten (source=agent).
//
// Passwords are encrypted at rest (secrets.go) and masked by the HTTP API; the
// agent tools read them decrypted. Anything injected into agent context transits to the LLM
// provider, so only dedicated test accounts belong here.
type TaskCredential struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Domain    string    `json:"domain"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Source    string    `json:"source"` // "user" | "agent"
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TaskCredentialInput validates and normalizes one upsert. Empty username or
// domain is rejected; an empty password is allowed only for source=user (the
// "agent generates and records it later" mode from #3).
type TaskCredentialInput struct {
	Domain   string
	Username string
	Password string
	Source   string
	Note     string
}

var (
	ErrTaskCredentialInvalid   = errors.New("credential domain and username are required")
	ErrTaskCredentialProtected = errors.New("cannot overwrite operator-provided credential")
)

func (in TaskCredentialInput) normalize() (TaskCredentialInput, error) {
	in.Domain = strings.TrimSpace(in.Domain)
	in.Username = strings.TrimSpace(in.Username)
	in.Password = strings.TrimSpace(in.Password)
	in.Note = strings.TrimSpace(in.Note)
	if in.Source != "agent" {
		in.Source = "user"
	}
	if in.Domain == "" || in.Username == "" {
		return in, ErrTaskCredentialInvalid
	}
	if in.Source == "agent" {
		if in.Password == "" {
			return in, errors.New("agent-recorded credentials need the password that was set")
		}
		if in.Note = strings.Join(strings.Fields(in.Note), " "); in.Note != "" && !strings.HasPrefix(in.Note, agentNote) {
			in.Note = agentNote + in.Note
		}
	}
	return in, nil
}

// agentNote stands before what an agent writes about an account, in one line. AutoAR keeps it
// when it copies the account, so OperatorNotes knows the line again in the next hunt.
const agentNote = "Saved by a hunt: "

// UpsertTaskCredential inserts or updates the (task, domain, username) entry: an
// agent re-registering the same account overwrites the password in place instead
// of piling up a second row. An account the user declared stays declared, with the
// note the user gave it, and an agent changes its password only when an agent had set it. What an agent saves is also kept for AutoAR (SavedAccounts).
// Updating a user credential also resets persisted coverage epochs atomically because
// an in-place update preserves the row ID.
func (d *DB) UpsertTaskCredential(taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	in, err := in.normalize()
	if err != nil {
		return TaskCredential{}, err
	}
	if in.Source != "user" {
		return upsertTaskCredential(context.Background(), d, taskID, in)
	}
	tx, err := d.Begin()
	if err != nil {
		return TaskCredential{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskForEpochs(tx, taskID); err != nil {
		return TaskCredential{}, err
	}
	c, err := upsertTaskCredential(context.Background(), tx, taskID, in)
	if err != nil {
		return TaskCredential{}, err
	}
	if err := deleteCoverageEpochs(tx, taskID); err != nil {
		return TaskCredential{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskCredential{}, err
	}
	return c, nil
}

func upsertTaskCredential(ctx context.Context, q sqlExecQuerier, taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	in, err := in.normalize()
	if err != nil {
		return TaskCredential{}, err
	}
	pass, err := sealSecret(colCredPass, in.Password)
	if err != nil {
		return TaskCredential{}, err
	}
	kept, had := pass, "" // what the history keeps, and the password that may be replaced
	if in.Source == "agent" {
		var protected bool
		// A password an agent saved stands in the history in the very same sealed form.
		err := q.QueryRowContext(ctx, `
			SELECT c.password, c.source = 'user' AND c.password <> '' AND NOT EXISTS (
				SELECT 1 FROM task_credential_history h
				WHERE h.task_id = c.task_id AND h.domain = c.domain AND h.username = c.username AND h.password = c.password)
			FROM task_credentials c WHERE c.task_id = $1 AND c.domain = $2 AND c.username = $3`,
			taskID, in.Domain, in.Username).Scan(&had, &protected)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return TaskCredential{}, err
		}
		if protected {
			// An agent may save again the password that a person gave, but no other one. The
			// history gets it in another sealed form, so that it stays the person's.
			if old, err := openSecret(colCredPass, had); err != nil {
				return TaskCredential{}, err
			} else if old != in.Password {
				return TaskCredential{}, ErrTaskCredentialProtected
			}
			if kept, err = sealSecret(colCredPass, in.Password); err != nil {
				return TaskCredential{}, err
			}
		}
	}
	var c TaskCredential
	err = q.QueryRowContext(ctx, `
		WITH saved AS (
			INSERT INTO task_credentials (task_id, domain, username, password, source, note)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (task_id, domain, username) DO UPDATE
			SET password = EXCLUDED.password,
			    source   = CASE WHEN task_credentials.source = 'user' THEN 'user' ELSE EXCLUDED.source END,
			    note     = CASE WHEN EXCLUDED.note = '' OR task_credentials.source = 'user' AND EXCLUDED.source = 'agent' THEN task_credentials.note ELSE EXCLUDED.note END,
			    updated_at = now()
			WHERE EXCLUDED.source = 'user' OR task_credentials.source <> 'user' OR task_credentials.password IN ('', $7::text)
			RETURNING id, task_id, domain, username, password, source, note, created_at, updated_at),
		history AS (INSERT INTO task_credential_history (task_id, domain, username, password, note)
			SELECT task_id, domain, username, $8::text, $6::text FROM saved WHERE $5::text = 'agent')
		SELECT id, task_id, domain, username, password, source, note, created_at, updated_at FROM saved`,
		taskID, in.Domain, in.Username, pass, in.Source, in.Note, had, kept).
		Scan(&c.ID, &c.TaskID, &c.Domain, &c.Username, &c.Password, &c.Source, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		if in.Source == "agent" && errors.Is(err, sql.ErrNoRows) { // a person changed it meanwhile
			return TaskCredential{}, ErrTaskCredentialProtected
		}
		return TaskCredential{}, err
	}
	c.Password = in.Password
	return c, nil
}

// TaskCredentials lists a task's credentials, oldest first (the user-declared
// ones keep their position ahead of agent-discovered ones).
func (d *DB) TaskCredentials(taskID int64) ([]TaskCredential, error) {
	return d.TaskCredentialsContext(context.Background(), taskID)
}

func (d *DB) TaskCredentialsContext(ctx context.Context, taskID int64) ([]TaskCredential, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT id, task_id, domain, username, password, source, note, created_at, updated_at
		FROM task_credentials WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskCredential
	for rows.Next() {
		var c TaskCredential
		if err := rows.Scan(&c.ID, &c.TaskID, &c.Domain, &c.Username, &c.Password, &c.Source, &c.Note, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		if c.Password, err = openSecret(colCredPass, c.Password); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// OperatorNotes returns the lines that a person wrote into the notes of a task's test accounts.
// The delete guard takes an id in them for a workspace of the hunt, and an agent may write down
// anybody's: in this hunt, in an earlier one before agentNote was there, or as part of the
// address that AutoAR puts in front.
func (d *DB) OperatorNotes(taskID int64) (out []string, err error) {
	rows, err := d.Query(`
		SELECT line FROM task_credentials c,
			regexp_split_to_table(regexp_replace(c.note, '^Test account, role [\w-]*(, sign in at \S+|\.)\s*', ''), '\n') line
		WHERE c.task_id = $1 AND c.source = 'user' AND strpos(line, $2) = 0 AND NOT EXISTS (
			SELECT 1 FROM task_credential_history h, regexp_split_to_table(h.note, '\n') old
			WHERE lower(h.username) = lower(c.username) AND old = line)`, taskID, agentNote)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return nil, err
		}
		out = append(out, line)
	}
	return out, rows.Err()
}

// TaskSecret is a password of a task's test account, in use or replaced.
type TaskSecret struct {
	TaskID   int64
	Username string
	Password string
}

// TaskSecrets returns the passwords of every task's test accounts, with the ones
// that were changed or deleted since: recorded commands and traffic keep them.
// So are the values that release 7.0 stored as leaked by a target, and a token in the
// note of an account: one with a password and a token has no other place for it.
func (d *DB) TaskSecrets(ctx context.Context) ([]TaskSecret, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT task_id, username, password, note FROM task_credentials WHERE password <> '' OR note <> ''
		UNION SELECT task_id, username, password, '' FROM task_credential_history`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskSecret
	for rows.Next() {
		var c TaskSecret
		var note string
		if err := rows.Scan(&c.TaskID, &c.Username, &c.Password, &note); err != nil {
			return nil, err
		}
		for _, token := range noteTokens(note) {
			out = append(out, TaskSecret{TaskID: c.TaskID, Username: c.Username, Password: token})
		}
		if c.Password == "" {
			continue
		}
		if c.Password, err = openSecret(colCredPass, c.Password); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	leaked, err := d.QueryContext(ctx, `SELECT task_id, login, secret FROM leaked_secrets`)
	if err != nil {
		return nil, err
	}
	defer leaked.Close()
	for leaked.Next() {
		var l TaskSecret
		if err := leaked.Scan(&l.TaskID, &l.Username, &l.Password); err != nil {
			return nil, err
		}
		if l.Password, err = openSecret(colLeaked, l.Password); err != nil {
			log.Printf("[autoar] a leaked secret of task %d cannot be read: %v", l.TaskID, err)
			continue
		}
		out = append(out, l)
	}
	return out, leaked.Err()
}

var (
	noteWord = regexp.MustCompile(`[A-Za-z0-9_][A-Za-z0-9_.~+/-]{15,}={0,2}`)
	noteHost = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(/|$)`)
	// What stands in front of a word that is an id and no key: "accountId", "user uuid:".
	noteID = regexp.MustCompile(`(?i)(?:^|[^A-Za-z])(?:(?:account|user|org|organi[sz]ation|tenant|workspace|team|company|customer|member|project|profile|group)[ _-]?(?:id|uid|uuid|guid|identifier)|uuid|guid|canary)\W{0,4}$`)
)

// Secrets are what signs the account in: its password and the tokens in its note.
func (c TaskCredential) Secrets() []string {
	out := noteTokens(c.Note)
	if c.Password != "" {
		out = append(out, c.Password)
	}
	return out
}

// noteTokens are the words of a note that look like a key: long, with letters and
// digits, no address, and nothing the note itself calls the id of an account.
func noteTokens(note string) []string {
	var out []string
	for _, at := range noteWord.FindAllStringIndex(note, -1) {
		w := strings.TrimRight(note[at[0]:at[1]], ".")
		mail := at[1] < len(note) && note[at[1]] == '@' || at[0] > 0 && note[at[0]-1] == '@'
		if len(w) >= 16 && !mail && strings.ContainsAny(w, "0123456789") && strings.ContainsAny(strings.ToLower(w), "abcdefghijklmnopqrstuvwxyz") && !noteHost.MatchString(w) && !noteID.MatchString(note[max(0, at[0]-40):at[0]]) {
			out = append(out, w)
		}
	}
	return out
}

// DeleteTaskCredential removes one entry; taskID scopes the delete so a stale
// request cannot cross tasks. Deleting a user credential also resets persisted
// coverage epochs atomically.
func (d *DB) DeleteTaskCredential(taskID, id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskForEpochs(tx, taskID); err != nil {
		return err
	}
	var source string
	err = tx.QueryRow(`DELETE FROM task_credentials WHERE id = $1 AND task_id = $2 RETURNING source`, id, taskID).Scan(&source)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("credential not found")
	}
	if err != nil {
		return err
	}
	if source == "user" {
		if err := deleteCoverageEpochs(tx, taskID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Thin wrappers on ExplorationStore: the ToolSet already holds the task's
// exploration store, so credential tools need no extra wiring.

func (s *ExplorationStore) UpsertTaskCredential(taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	return s.db.UpsertTaskCredential(taskID, in)
}

func (s *ExplorationStore) TaskCredentials(taskID int64) ([]TaskCredential, error) {
	return s.db.TaskCredentials(taskID)
}
