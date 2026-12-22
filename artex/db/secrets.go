package db

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// Secrets at rest: AES-256-GCM, a random nonce per value, AAD "<table>.<column>"
// ("settings.<key>" for the secret settings).
// TEXT stores "enc:v1:<base64(nonce||ciphertext)>"; JSONB stores
// {"__artex_enc":"enc:v1:..."} over the canonical JSON. Empty values stay empty.
// A value that fails to decrypt is an error, never returned as-is.

const (
	secretPrefix  = "enc:v1:"
	sealedJSONKey = "__artex_enc"
	secretKeyEnv  = "ARTEX_SECRET_KEY"
	secretKeyFile = "secret.key"
)

type secretColumn struct {
	table, col string
	json       bool
	setting    string // a settings row: its key; "" for a table column
}

func (c secretColumn) aad() string {
	if c.setting != "" {
		return "settings." + c.setting
	}
	if c == colCredHistory {
		return colCredPass.aad() // a trigger copies the sealed value
	}
	return c.table + "." + c.col
}

// rowFilter limits a settings entry to its own row; the key is a code-owned
// constant from secretSettingKeys, never input. tools.exec covers the
// user-created tools only: the seeds rewrite the built-in rows in clear.
func (c secretColumn) rowFilter() string {
	if c.setting != "" {
		return ` AND key='` + c.setting + `'`
	}
	if c == colToolExec {
		return ` AND system=false`
	}
	return ""
}

// idCol names the row key: settings and tools rows are keyed by name, the rest by id.
func (c secretColumn) idCol() string {
	if c.setting != "" || c == colToolExec {
		return "key"
	}
	return "id"
}

// valueExpr is the SQL text that holds the ciphertext, if any.
func (c secretColumn) valueExpr() string {
	if c.json {
		return c.col + "->>'" + sealedJSONKey + "'"
	}
	return c.col
}

var (
	colLLMKey      = secretColumn{"llm_profiles", "api_key", false, ""}
	colLLMProxy    = secretColumn{"llm_profiles", "proxy", false, ""} // may carry user:pass
	colLLMHeaders  = secretColumn{"llm_profiles", "custom_headers", false, ""}
	colMCPEnv      = secretColumn{"mcp_servers", "env", true, ""}
	colCredPass    = secretColumn{"task_credentials", "password", false, ""}
	colCredHistory = secretColumn{"task_credential_history", "password", false, ""}
	colLeaked      = secretColumn{"leaked_secrets", "secret", false, ""}
	colNotifConfig = secretColumn{"notification_channels", "config", true, ""}
	// Inbound chat bridges: the config carries the bot token.
	colChatBridgeConfig = secretColumn{"chat_bridges", "config", true, ""}
	colToolExec         = secretColumn{"tools", "exec", true, ""} // system=false rows: headers, proxy, body, code, command
	// Evidence head blocks carry the captured Cookie and Authorization headers.
	colEvReqHead  = secretColumn{"traffic_evidence_snapshots", "req_head", false, ""}
	colEvRespHead = secretColumn{"traffic_evidence_snapshots", "resp_head", false, ""}

	// Capture-proxy rewrite rules: an action may carry a token, a matcher a header value.
	colRewriteMatchers = secretColumn{"traffic_rewrite_rules", "matchers", true, ""}
	colRewriteActions  = secretColumn{"traffic_rewrite_rules", "actions", true, ""}
	// Capture-proxy tampering hooks and their version history: source may carry hardcoded secrets.
	colHookMatchers    = secretColumn{"traffic_tamper_hooks", "matchers", true, ""}
	colHookSource      = secretColumn{"traffic_tamper_hooks", "source", false, ""}
	colHookVerMatchers = secretColumn{"traffic_tamper_hook_versions", "matchers", true, ""}
	colHookVerSource   = secretColumn{"traffic_tamper_hook_versions", "source", false, ""}
	secretColumns      = append([]secretColumn{colLLMKey, colLLMProxy, colLLMHeaders, colMCPEnv, colCredPass, colCredHistory, colLeaked, colNotifConfig, colChatBridgeConfig, colToolExec, colEvReqHead, colEvRespHead, colRewriteMatchers, colRewriteActions, colHookMatchers, colHookSource, colHookVerMatchers, colHookVerSource, colProxyPoolAddress}, secretSettingColumns()...)
)

// secretSettingKeys are the settings stored encrypted, AAD "settings.<key>".
// Every other setting stays in clear.
var secretSettingKeys = []string{"dnslog_config", "brave_search_api_key", "tavily_search_api_key", "keenable_search_api_key", "web_search_proxy", "global_proxy", "proxy_check_url", "autoar_typed_keys"}

func secretSettingColumns() []secretColumn {
	out := make([]secretColumn, 0, len(secretSettingKeys))
	for _, k := range secretSettingKeys {
		out = append(out, secretColumn{"settings", "value", false, k})
	}
	return out
}

// secretSetting returns the secret column of a settings key, ok=false when the
// key is stored in clear.
func secretSetting(key string) (secretColumn, bool) {
	for _, c := range secretColumns {
		if c.setting != "" && c.setting == key {
			return c, true
		}
	}
	return secretColumn{}, false
}

// secretBox seals and opens secrets with one key, and carries the keys derived
// from it, so a box can never be installed without them.
type secretBox struct {
	aead cipher.AEAD
	// proxyPoolHashKey keys the proxy pool's address uniqueness hash.
	proxyPoolHashKey []byte
}

var activeSecretBox atomic.Pointer[secretBox]

// trafficTraceDomain separates the rewrite-trace fingerprint key from the
// secret key it is derived from.
const trafficTraceDomain = "artex-traffic-trace"

var trafficTraceKey atomic.Pointer[[]byte]

// TrafficTraceKey returns the instance sub-key that fingerprints the sensitive
// values of the capture proxy's rewrite trace: HMAC-SHA256 of the domain under
// the secret key. Nil until InitSecrets ran. It lives in memory only: it is
// never written to the database, the trace or an archive.
func TrafficTraceKey() []byte {
	if k := trafficTraceKey.Load(); k != nil {
		return *k
	}
	return nil
}

func deriveSubKey(key []byte, domain string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(domain))
	return m.Sum(nil)
}

func newSecretBox(key []byte) (*secretBox, error) { // key: 32 bytes, see parseSecretKey
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	return &secretBox{aead: aead, proxyPoolHashKey: deriveSubKey(key, proxyPoolHashDomain)}, err
}

func isEncrypted(v string) bool { return strings.HasPrefix(v, secretPrefix) }

func (b *secretBox) encrypt(aad, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return secretPrefix + base64.StdEncoding.EncodeToString(b.aead.Seal(nonce, nonce, []byte(plain), []byte(aad))), nil
}

func (b *secretBox) decrypt(aad, v string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, secretPrefix))
	n := b.aead.NonceSize()
	if err != nil || len(raw) < n {
		return "", fmt.Errorf("decrypt %s: malformed ciphertext", aad)
	}
	plain, err := b.aead.Open(nil, raw[:n], raw[n:], []byte(aad))
	if err != nil {
		return "", fmt.Errorf("decrypt %s: authentication failed (wrong key or altered value)", aad)
	}
	return string(plain), nil
}

// sealedJSON returns the ciphertext of a {"__artex_enc":"enc:v1:..."} envelope.
func sealedJSON(raw string) (string, bool) {
	if !strings.Contains(raw, `"`+sealedJSONKey+`"`) {
		return "", false
	}
	var m map[string]json.RawMessage
	var s string
	if json.Unmarshal([]byte(raw), &m) != nil || len(m) != 1 || json.Unmarshal(m[sealedJSONKey], &s) != nil || !isEncrypted(s) {
		return "", false
	}
	return s, true
}

func isSealed(c secretColumn, v string) bool {
	if c.json {
		_, ok := sealedJSON(v)
		return ok
	}
	return isEncrypted(v)
}

// seal encrypts one column value. JSON is canonicalized first; an empty object
// or null stays as is, and a top-level key named like the envelope is refused.
func (b *secretBox) seal(c secretColumn, v string) (string, error) {
	if !c.json {
		return b.encrypt(c.aad(), v)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(v)))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return "", fmt.Errorf("%s: invalid JSON", c.aad())
	}
	m, isObject := parsed.(map[string]any)
	if _, reserved := m[sealedJSONKey]; reserved {
		return "", fmt.Errorf("%s: key %q is reserved", c.aad(), sealedJSONKey)
	}
	if parsed == nil || (isObject && len(m) == 0) {
		return v, nil // {} or null: nothing to hide
	}
	canon, err := json.Marshal(parsed)
	if err != nil {
		return "", err
	}
	enc, err := b.encrypt(c.aad(), string(canon))
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(map[string]string{sealedJSONKey: enc})
	return string(out), err
}

func (b *secretBox) open(c secretColumn, v string) (string, error) {
	if c.json {
		v, _ = sealedJSON(v)
	}
	return b.decrypt(c.aad(), v)
}

var errNoSecretKey = errors.New("secrets at rest: key not initialized")

// sealSecret encrypts a value before it is written to column c.
func sealSecret(c secretColumn, v string) (string, error) {
	if b := activeSecretBox.Load(); b != nil {
		return b.seal(c, v)
	}
	return "", errNoSecretKey
}

// openSecret decrypts a value read from column c. A value that is not sealed is
// a legacy plaintext row (the startup backfill encrypts those) and passes through.
func openSecret(c secretColumn, v string) (string, error) {
	if !isSealed(c, v) {
		return v, nil
	}
	if b := activeSecretBox.Load(); b != nil {
		return b.open(c, v)
	}
	return "", errNoSecretKey
}

// parseSecretKey accepts 32 bytes encoded as base64 or hex.
func parseSecretKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if k, err := base64.StdEncoding.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	if k, err := hex.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	return nil, errors.New("must be 32 bytes, base64 or hex encoded")
}

// InitSecrets loads the key (ARTEX_SECRET_KEY, else keyDir/secret.key, else a new
// one, refused when encrypted data exists) and encrypts legacy plaintext, under
// the schema advisory lock so concurrent instances backfill once.
func (d *DB) InitSecrets(keyDir string) error {
	ctx := context.Background()
	return withSchemaMigrationLock(ctx, d.DB, func(conn *sql.Conn) error {
		key, err := loadSecretKey(ctx, conn, keyDir)
		if err != nil {
			return err
		}
		box, err := newSecretBox(key)
		if err != nil {
			return err
		}
		// A key other than the one that sealed the data fails here, at startup.
		if err := checkSecretKey(ctx, conn, box); err != nil {
			return err
		}
		n, err := backfillSecrets(ctx, conn, box)
		if err != nil {
			return err
		}
		slog.Info("[secrets] at-rest encryption ready", "backfilled_plaintext_values", n)
		activeSecretBox.Store(box)
		sub := deriveSubKey(key, trafficTraceDomain)
		trafficTraceKey.Store(&sub)
		return nil
	})
}

// checkSecretKey opens every sealed value once, so a key that cannot read any
// row fails at startup. Checking only the first value per column is not enough:
// an interrupted rotation can leave one column sealed under two keys, and the
// sampled row may be the one the current key still opens.
func checkSecretKey(ctx context.Context, conn *sql.Conn, box *secretBox) error {
	for _, c := range secretColumns {
		if err := checkSecretColumn(ctx, conn, box, c); err != nil {
			return fmt.Errorf("secret key check: %w", err)
		}
	}
	return nil
}

func checkSecretColumn(ctx context.Context, conn *sql.Conn, box *secretBox, c secretColumn) error {
	rows, err := conn.QueryContext(ctx, `SELECT `+c.valueExpr()+` FROM `+c.table+` WHERE `+c.valueExpr()+` LIKE 'enc:v1:%'`+c.rowFilter())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		if _, err := box.decrypt(c.aad(), v); err != nil {
			return err
		}
	}
	return rows.Err()
}

func loadSecretKey(ctx context.Context, conn *sql.Conn, keyDir string) ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv(secretKeyEnv)); v != "" {
		k, err := parseSecretKey(v)
		if err != nil {
			return nil, fmt.Errorf("%s %w", secretKeyEnv, err)
		}
		return k, nil
	}
	path := filepath.Join(keyDir, secretKeyFile)
	if data, err := os.ReadFile(path); err == nil {
		// A key file restored from a backup or copied by hand may still be
		// group- or world-readable: tighten it to 0600 before using it.
		// An owner-only file (0400 on a read-only mount, say) is already
		// safe, and chmod would fail there with EROFS, so only change the
		// mode when it actually exposes the key.
		if fi, statErr := os.Stat(path); statErr != nil {
			return nil, fmt.Errorf("stat secret key: %w", statErr)
		} else if perm := fi.Mode().Perm(); perm&0o077 != 0 || perm&0o400 == 0 {
			if err := os.Chmod(path, 0o600); err != nil {
				return nil, fmt.Errorf("chmod secret key: %w", err)
			}
		}
		k, err := parseSecretKey(string(data))
		if err != nil {
			return nil, fmt.Errorf("secret key %s %w", path, err)
		}
		return k, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read secret key: %w", err)
	}
	var parts []string
	for _, c := range secretColumns {
		parts = append(parts, `(SELECT count(*) FROM `+c.table+` WHERE `+c.valueExpr()+` LIKE 'enc:v1:%'`+c.rowFilter()+`)`)
	}
	var n int64
	if err := conn.QueryRowContext(ctx, `SELECT `+strings.Join(parts, "+")).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, fmt.Errorf("the database holds %d encrypted secret(s) but no key is available: set %s or restore %s (refusing to generate a new key over encrypted data)", n, secretKeyEnv, path)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create secret key dir: %w", err)
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod secret key dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never overwrite a key
	if err != nil {
		return nil, fmt.Errorf("write secret key: %w", err)
	}
	if _, err = f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n"); err == nil {
		err = f.Close()
	}
	if err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("write secret key: %w", err)
	}
	slog.Info("[secrets] new secret key written", "path", path)
	return key, nil
}

// backfillSecrets encrypts every plaintext value once; sealed values are
// skipped, so it is idempotent. Each UPDATE matches the value it read, so a
// concurrent write is never overwritten.
func backfillSecrets(ctx context.Context, conn *sql.Conn, box *secretBox) (int, error) {
	total := 0
	for _, c := range secretColumns {
		var ids []any // int64 ids, or the settings key
		var olds, news []string
		rows, err := conn.QueryContext(ctx, `SELECT `+c.idCol()+`, `+c.col+`::text FROM `+c.table+` WHERE `+c.col+` IS NOT NULL`+c.rowFilter())
		if err != nil {
			return total, err
		}
		for rows.Next() {
			var id any
			var old string
			if err = rows.Scan(&id, &old); err != nil {
				break
			}
			if isSealed(c, old) {
				continue
			}
			nv, serr := box.seal(c, old)
			if serr != nil {
				err = fmt.Errorf("backfill %s id=%v: %w", c.aad(), id, serr)
				break
			}
			if isSealed(c, nv) { // empty values stay as they are
				ids, olds, news = append(ids, id), append(olds, old), append(news, nv)
			}
		}
		rows.Close()
		if err == nil {
			err = rows.Err()
		}
		if err != nil {
			return total, err
		}
		cast := ""
		if c.json {
			cast = "::jsonb"
		}
		for i, id := range ids {
			res, err := conn.ExecContext(ctx, `UPDATE `+c.table+` SET `+c.col+`=$1`+cast+` WHERE `+c.idCol()+`=$2 AND `+c.col+`::text=$3`, news[i], id, olds[i])
			if err != nil {
				return total, fmt.Errorf("backfill %s id=%v: %w", c.aad(), id, err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				total++
			}
		}
	}
	return total, nil
}

// ParseSecretKey parses a 32-byte base64- or hex-encoded secret key.
func ParseSecretKey(s string) ([]byte, error) {
	return parseSecretKey(s)
}

// RotateSecretKey decrypts every sealed secret across all secretColumns with
// oldKey, re-encrypts them under newKey with fresh nonces, and optionally
// increments auth.password_version to invalidate all existing JWT sessions, all
// inside one atomic database transaction under the schema advisory lock.
func (d *DB) RotateSecretKey(ctx context.Context, oldKey, newKey []byte, invalidateSessions bool) (rotated int, newPwdVersion int64, err error) {
	oldBox, err := newSecretBox(oldKey)
	if err != nil {
		return 0, 0, fmt.Errorf("old secret key: %w", err)
	}
	newBox, err := newSecretBox(newKey)
	if err != nil {
		return 0, 0, fmt.Errorf("new secret key: %w", err)
	}
	// Held until the new box is published: a seal-under-active-key write in this
	// process (proxy pool, creation-time task credentials) waits for it, so it
	// never seals or hashes under the old key after the rotation commits
	// (see proxyPoolTx and CreateTaskWithContext).
	secretKeyMu.Lock()
	defer secretKeyMu.Unlock()
	err = withSchemaMigrationLock(ctx, d.DB, func(conn *sql.Conn) error {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck

		// Hold off proxy pool writers from before the addresses are sealed
		// again until commit: the uniqueness hashes are rehashed below, and a
		// write in between would be sealed or hashed under the old key.
		if _, err := tx.ExecContext(ctx, `LOCK TABLE proxy_pool IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock proxy_pool: %w", err)
		}
		// Wait for pending task creations before scanning their encrypted
		// credentials. A plain SELECT would skip uncommitted inserts.
		if _, err := tx.ExecContext(ctx, `LOCK TABLE task_credentials IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock task_credentials: %w", err)
		}

		for _, c := range secretColumns {
			type rowUpdate struct {
				id       any
				oldRaw   string
				newValue string
			}
			var updates []rowUpdate
			rows, err := tx.QueryContext(ctx, `SELECT `+c.idCol()+`, `+c.col+`::text FROM `+c.table+` WHERE `+c.col+` IS NOT NULL`+c.rowFilter())
			if err != nil {
				return fmt.Errorf("scan %s: %w", c.aad(), err)
			}
			for rows.Next() {
				var id any
				var raw string
				if err := rows.Scan(&id, &raw); err != nil {
					rows.Close()
					return fmt.Errorf("scan %s: %w", c.aad(), err)
				}
				var plain string
				if isSealed(c, raw) {
					plain, err = oldBox.open(c, raw)
					if err != nil {
						rows.Close()
						return fmt.Errorf("decrypt %s id=%v with old key: %w", c.aad(), id, err)
					}
				} else {
					plain = raw
				}
				resealed, err := newBox.seal(c, plain)
				if err != nil {
					rows.Close()
					return fmt.Errorf("re-encrypt %s id=%v with new key: %w", c.aad(), id, err)
				}
				if isSealed(c, resealed) {
					updates = append(updates, rowUpdate{id: id, oldRaw: raw, newValue: resealed})
				}
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return fmt.Errorf("iterate %s: %w", c.aad(), err)
			}
			rows.Close()

			cast := ""
			if c.json {
				cast = "::jsonb"
			}
			for _, u := range updates {
				res, err := tx.ExecContext(ctx, `UPDATE `+c.table+` SET `+c.col+`=$1`+cast+` WHERE `+c.idCol()+`=$2 AND `+c.col+`::text=$3`, u.newValue, u.id, u.oldRaw)
				if err != nil {
					return fmt.Errorf("update %s id=%v: %w", c.aad(), u.id, err)
				}
				if n, _ := res.RowsAffected(); n > 0 {
					rotated++
				}
			}
		}

		// The proxy pool's uniqueness hashes are keyed too: recompute them
		// under the new key in the same transaction.
		if err := rehashProxyPool(ctx, tx, newBox); err != nil {
			return err
		}

		if invalidateSessions {
			var rawVer string
			var cur int64
			err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='auth.password_version'`).Scan(&rawVer)
			if err != nil && err != sql.ErrNoRows {
				return fmt.Errorf("read auth.password_version: %w", err)
			}
			if err == nil {
				_, _ = fmt.Sscan(strings.TrimSpace(rawVer), &cur)
			}
			newPwdVersion = cur + 1
			if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES ('auth.password_version', $1) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, fmt.Sprintf("%d", newPwdVersion)); err != nil {
				return fmt.Errorf("bump auth.password_version: %w", err)
			}
			// The version bump already rejects every token; this also marks
			// the session rows revoked, so they read as signed out.
			if _, err := tx.ExecContext(ctx, `UPDATE user_sessions SET revoked_at=now() WHERE revoked_at IS NULL`); err != nil {
				return fmt.Errorf("revoke sessions: %w", err)
			}
		}

		if err := tx.Commit(); err != nil {
			return err
		}
		activeSecretBox.Store(newBox)
		sub := deriveSubKey(newKey, trafficTraceDomain)
		trafficTraceKey.Store(&sub)
		return nil
	})
	return rotated, newPwdVersion, err
}
