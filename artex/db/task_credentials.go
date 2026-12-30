package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"regexp"
	"slices"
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
	ID        int64        `json:"id"`
	TaskID    int64        `json:"task_id"`
	Domain    string       `json:"domain"`
	Username  string       `json:"username"`
	Password  string       `json:"password"`
	Secrets   []TaskSecret `json:"secrets,omitempty"` // every secret, when there is more than a password
	Source    string       `json:"source"`            // "user" | "agent"
	Note      string       `json:"note,omitempty"`
	CreatedAt time.Time    `json:"created_at"`
	UpdatedAt time.Time    `json:"updated_at"`
}

// TaskCredentialInput validates and normalizes one upsert. Empty username or
// domain is rejected; an empty password is allowed only for source=user (the
// "agent generates and records it later" mode from #3).
type TaskCredentialInput struct {
	Domain   string
	Username string
	Password string // the value of the secret, whatever its kind
	Source   string
	Note     string

	SecretKind string // one of TaskSecretKinds; empty means a password
	SPN        string
	ExpiresAt  *time.Time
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
	if err := in.normalizeSecret(); err != nil {
		return in, fmt.Errorf("%w: %w", ErrTaskSecretInvalid, err)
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
	// The row is read and sealed again: see CreateTaskWithContext for a key rotation
	// that runs at the same time.
	secretKeyMu.RLock()
	defer secretKeyMu.RUnlock()
	tx, err := d.Begin()
	if err != nil {
		return TaskCredential{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	// For an agent too: the row of a new account refers to the task, and an operator who
	// saves the same account has the task locked and waits for that row.
	if err := lockTaskForEpochs(tx, taskID); err != nil {
		return TaskCredential{}, err
	}
	c, err := upsertTaskCredential(context.Background(), tx, taskID, in)
	if err != nil {
		return TaskCredential{}, err
	}
	if in.Source == "user" {
		if err := deleteCoverageEpochs(tx, taskID); err != nil {
			return TaskCredential{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return TaskCredential{}, err
	}
	return c, nil
}

// upsertTaskCredential adds one secret to an account inside the transaction q. The row is
// locked while its secrets are merged, so that two writers never lose one.
func upsertTaskCredential(ctx context.Context, q sqlExecQuerier, taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	in, err := in.normalize()
	if err != nil {
		return TaskCredential{}, err
	}
	// The row is found or made and locked by one statement: a delete between two would
	// lose the secret. It also takes the table lock that a key rotation waits for.
	var c TaskCredential
	var sealed string
	var byAgent bool // an agent set the password: it stands in the history in the very same sealed form
	if err := q.QueryRowContext(ctx, `
		INSERT INTO task_credentials AS c (task_id, domain, username, source) VALUES ($1, $2, $3, $4)
		ON CONFLICT (task_id, domain, username) DO UPDATE SET source = c.source
		RETURNING id, password, source, note, password <> '' AND EXISTS (
			SELECT 1 FROM task_credential_history h
			WHERE h.task_id = c.task_id AND h.domain = c.domain AND h.username = c.username AND h.password = c.password)`,
		taskID, in.Domain, in.Username, in.Source).Scan(&c.ID, &sealed, &c.Source, &c.Note, &byAgent); err != nil {
		return TaskCredential{}, err
	}
	stored, err := openSecret(colCredPass, sealed)
	if err != nil {
		return TaskCredential{}, err
	}
	secrets := unpackTaskSecrets(stored, c.Source)
	if byAgent && len(secrets) == 1 {
		secrets[0].Source = "agent"
	}
	// An agent may fill an empty-password operator placeholder or update an
	// agent-recorded secret, but must never overwrite a populated
	// operator-provided one. The very same one it may save again: that changes nothing.
	again := in.Source == "agent" && slices.ContainsFunc(secrets, func(s TaskSecret) bool {
		return s.Kind == in.SecretKind && s.Source != "agent" && s.Value == in.Password
	})
	if !again {
		if secrets, err = withSecret(secrets, in); err != nil {
			return TaskCredential{}, err
		}
	}
	// An account the operator declared stays declared, with the operator's note: the delete
	// guard goes by both. What an agent noted has a mark of its own (agentNote).
	source, note := in.Source, in.Note
	if c.Source == "user" {
		source = "user"
	}
	if note == "" || source == "user" && in.Source == "agent" {
		note = c.Note
	}
	text, err := packTaskSecrets(secrets)
	if err != nil {
		return TaskCredential{}, err
	}
	if sealed, err = sealSecret(colCredPass, text); err != nil {
		return TaskCredential{}, err
	}
	if err := q.QueryRowContext(ctx, `
		UPDATE task_credentials SET password = $2, source = $3, note = $4, updated_at = now()
		WHERE id = $1
		RETURNING task_id, domain, username, source, note, created_at, updated_at`,
		c.ID, sealed, source, note).
		Scan(&c.TaskID, &c.Domain, &c.Username, &c.Source, &c.Note, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return TaskCredential{}, err
	}
	if in.Source == "agent" && in.SecretKind == SecretPassword {
		// The history gets a password in the sealed form of the row, which says that an agent
		// set it, and one that the operator gave in another form, so that it stays theirs.
		kept := sealed
		if again || text != in.Password {
			if kept, err = sealSecret(colCredHistory, in.Password); err != nil {
				return TaskCredential{}, err
			}
		}
		if _, err := q.ExecContext(ctx, `INSERT INTO task_credential_history (task_id, domain, username, password, note) VALUES ($1, $2, $3, $4, $5)`,
			taskID, in.Domain, in.Username, kept, in.Note); err != nil {
			return TaskCredential{}, err
		}
	}
	c.setSecrets(secrets)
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
		text, err := openSecret(colCredPass, c.Password)
		if err != nil {
			return nil, err
		}
		c.setSecrets(unpackTaskSecrets(text, c.Source))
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

// AccountSecret is a secret of a task's test account, in use or replaced.
type AccountSecret struct {
	TaskID   int64
	Username string
	Password string
}

// AccountSecrets returns the passwords and other secrets of every task's test accounts, with the ones
// that were changed or deleted since: recorded commands and traffic keep them.
// So are the values that release 7.0 stored as leaked by a target, and a token in the
// note of an account: one with a password and a token has no other place for it.
func (d *DB) AccountSecrets(ctx context.Context) ([]AccountSecret, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT task_id, username, password, note FROM task_credentials WHERE password <> '' OR note <> ''
		UNION SELECT task_id, username, password, '' FROM task_credential_history`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccountSecret
	for rows.Next() {
		var c AccountSecret
		var note string
		if err := rows.Scan(&c.TaskID, &c.Username, &c.Password, &note); err != nil {
			return nil, err
		}
		for _, token := range noteTokens(note) {
			out = append(out, AccountSecret{TaskID: c.TaskID, Username: c.Username, Password: token})
		}
		if c.Password == "" {
			continue
		}
		text, err := openSecret(colCredPass, c.Password)
		if err != nil {
			return nil, err
		}
		for _, s := range unpackTaskSecrets(text, "") {
			c.Password = s.Value
			out = append(out, c)
			if s.AnyCase() { // tools print a key in capitals, too
				c.Password = strings.ToUpper(s.Value)
				out = append(out, c)
			}
		}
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
		var l AccountSecret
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

// SignInSecrets are what signs the account in: its password and the tokens in its note.
func (c TaskCredential) SignInSecrets() []string {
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

func (s *ExplorationStore) TaskCredentialsContext(ctx context.Context, taskID int64) ([]TaskCredential, error) {
	return s.db.TaskCredentialsContext(ctx, taskID)
}
