package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Settings is a tiny key-value store for global app config the UI toggles at
// runtime (e.g. traffic_capture). Missing keys fall back to caller defaults.

// GetSetting returns the stored value and ok=false when the key is unset. A
// secret setting (secretSettingKeys) is decrypted.
func (d *DB) GetSetting(key string) (value string, ok bool, err error) {
	err = d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if c, secret := secretSetting(key); secret {
		if value, err = openSecret(c, value); err != nil {
			return "", false, err
		}
	}
	return value, true, nil
}

// sealSetting encrypts the value of a secret setting; other values pass as is.
func sealSetting(key, value string) (string, error) {
	if c, secret := secretSetting(key); secret {
		return sealSecret(c, value)
	}
	return value, nil
}

const (
	insertSettings = "INSERT INTO settings(key, value) VALUES "
	updateSettings = " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = CURRENT_TIMESTAMP"
)

// SetSetting upserts a setting value.
func (d *DB) SetSetting(key, value string) error {
	value, err := sealSetting(key, value)
	if err != nil {
		return err
	}
	_, err = d.Exec(insertSettings+"($1, $2)"+updateSettings, key, value)
	return err
}

// SetSettingsAtomic upserts a group of settings in one statement. Omitted
// keys are left untouched. Sort keys so concurrent updates lock rows in order.
func (d *DB) SetSettingsAtomic(ctx context.Context, values map[string]string) error {
	return upsertSettings(ctx, d, values)
}

// SaveSettings upserts values as SetSettingsAtomic does. When globalProxy is
// not nil it also sets it by hand (SetManualGlobalProxy), in one transaction.
func (d *DB) SaveSettings(ctx context.Context, values map[string]string, globalProxy *string) error {
	if globalProxy == nil {
		return d.SetSettingsAtomic(ctx, values)
	}
	return d.proxyPoolTx(func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE proxy_pool SET active=false WHERE active`); err != nil {
			return err
		}
		all := map[string]string{GlobalProxySetting: *globalProxy}
		maps.Copy(all, values)
		return upsertSettings(ctx, tx, all)
	})
}

func upsertSettings(ctx context.Context, q sqlExecQuerier, values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	var query strings.Builder
	query.WriteString(insertSettings)
	args := make([]any, 0, 2*len(values))
	for i, key := range slices.Sorted(maps.Keys(values)) {
		value, err := sealSetting(key, values[key])
		if err != nil {
			return err
		}
		if i > 0 {
			query.WriteString(", ")
		}
		fmt.Fprintf(&query, "($%d, $%d)", 2*i+1, 2*i+2)
		args = append(args, key, value)
	}
	query.WriteString(updateSettings)
	_, err := q.ExecContext(ctx, query.String(), args...)
	return err
}

// InsertSettingIfAbsent writes only when the key does not exist yet; an existing key is
// kept as-is and inserted=false is returned.
// For keys like auth.password_hash that "may only be set on first run": the judgment rests
// on the database primary-key constraint. A caller doing GetSetting-then-write is just a
// fast-fail path — on a read error or a concurrent race, the existing value will not be
// silently overwritten by ON CONFLICT DO UPDATE.
func (d *DB) InsertSettingIfAbsent(key, value string) (inserted bool, err error) {
	if value, err = sealSetting(key, value); err != nil {
		return false, err
	}
	res, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING`, key, value)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RotatePassword stores hash as the password of the local user userID,
// increments the monotonic password version, revokes every session of the
// user, and records legacyKey="1" to refuse no-jti tokens, all in one
// transaction. A failure leaves all of it unchanged. The returned version is
// the value new sessions must carry. ErrUserInvalid: no such local user.
func (d *DB) RotatePassword(userID int64, hash, versionKey, legacyKey string) (int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET password_hash=$2, updated_at=now() WHERE id=$1 AND source='local'`, userID, hash)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if n == 0 {
		return 0, fmt.Errorf("%w: no local user %d", ErrUserInvalid, userID)
	}
	n, err := bumpPasswordVersion(tx, versionKey)
	if err != nil {
		return 0, err
	}
	if err := revokeSessionsOf(tx, userID); err != nil {
		return 0, err
	}
	if err := refuseLegacyTokens(tx, legacyKey); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// InsertPassword sets the password of the local user username (any letter
// case) only when it has none, and in the same transaction increments the
// password version, revokes the user's sessions, and records legacyKey="1" so
// fresh installs permanently refuse no-jti tokens. The version is 1 on a new
// install, or the stored version plus one when a version row is left from an
// earlier password (its hash was removed, for example by hand to run the
// first-time setup again). The version never goes back, so a token bound to an
// earlier password, which may have no session row to revoke, is not accepted
// again. inserted is false when the user already has a password; nothing is
// written then. ErrUserInvalid: no such local user.
func (d *DB) InsertPassword(username, hash, versionKey, legacyKey string) (version int64, inserted bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	var id int64
	var has bool
	err = tx.QueryRow(`SELECT id, COALESCE(password_hash, '') <> '' FROM users
WHERE lower(username)=lower($1) AND source='local' FOR UPDATE`, username).Scan(&id, &has)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, fmt.Errorf("%w: no local user %q", ErrUserInvalid, username)
	}
	if err != nil || has {
		return 0, false, err
	}
	// The row is locked, and the update checks again that it has no hash.
	res, err := tx.Exec(`UPDATE users SET password_hash=$2, updated_at=now() WHERE id=$1 AND COALESCE(password_hash, '') = ''`, id, hash)
	if err != nil {
		return 0, false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return 0, false, err
	}
	if version, err = bumpPasswordVersion(tx, versionKey); err != nil {
		return 0, false, err
	}
	if err := revokeSessionsOf(tx, id); err != nil {
		return 0, false, err
	}
	if err := refuseLegacyTokens(tx, legacyKey); err != nil {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return version, true, nil
}

// MovePasswordSetting moves a password hash from the setting hashKey onto the
// local user username (any letter case) and deletes the setting, in one
// transaction. Releases before the users table kept the ARTEX password there,
// and only those releases, or a reset-password.sh from them, write it. When
// the user already has a different hash (the setting was written after an
// earlier move, for example after a rollback), the setting's hash still
// replaces it, and in the same transaction the password version goes up by
// one, the user's sessions are revoked, as for a password change, and the
// setting legacyKey is set to "1". The version alone is not enough there: an
// earlier release's first-time setup sets it back to 1, so the new value can
// be one a token from before the rollback still carries; legacyKey makes the
// server refuse every token without a session row instead. A first move onto
// a user without a hash changes none of it, so the upgrade signs no one out;
// when cutoffKey is non-empty, it records an immutable Unix timestamp cutoff
// in the same transaction (unless legacyKey is already "1" or cutoffKey already
// exists), so startup recovery after transient read errors retains the
// pre-upgrade migration window.
// moved is false when the setting is absent, or empty (it is deleted then).
// ErrUserInvalid: no such local user; the setting is kept.
func (d *DB) MovePasswordSetting(hashKey, versionKey, legacyKey, cutoffKey, username string) (moved bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var hash string
	err = tx.QueryRow(`DELETE FROM settings WHERE key=$1 RETURNING value`, hashKey).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if hash != "" {
		var id int64
		var replaces bool
		err := tx.QueryRow(`SELECT id, COALESCE(password_hash, '') NOT IN ('', $2) FROM users
WHERE lower(username)=lower($1) AND source='local' FOR UPDATE`, username, hash).Scan(&id, &replaces)
		if errors.Is(err, sql.ErrNoRows) {
			return false, fmt.Errorf("%w: no local user %q", ErrUserInvalid, username)
		}
		if err != nil {
			return false, err
		}
		if _, err := tx.Exec(`UPDATE users SET password_hash=$2, updated_at=now() WHERE id=$1`, id, hash); err != nil {
			return false, err
		}
		if replaces {
			if _, err := bumpPasswordVersion(tx, versionKey); err != nil {
				return false, err
			}
			if err := revokeSessionsOf(tx, id); err != nil {
				return false, err
			}
			if err := refuseLegacyTokens(tx, legacyKey); err != nil {
				return false, err
			}
		} else {
			if err := recordLegacyCutoff(tx, cutoffKey, legacyKey); err != nil {
				return false, err
			}
		}
	}
	return hash != "", tx.Commit()
}

// recordLegacyCutoff persists cutoffKey with the current UTC Unix timestamp
// inside tx when cutoffKey is non-empty, unless cutoffKey already exists or
// legacyKey is already set to "1".
func recordLegacyCutoff(tx *sql.Tx, cutoffKey, legacyKey string) error {
	if cutoffKey == "" {
		return nil
	}
	cutoffUnix := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	if legacyKey != "" {
		if _, err := tx.Exec(`INSERT INTO settings(key, value)
SELECT $1, $2
WHERE NOT EXISTS (SELECT 1 FROM settings WHERE key=$3 AND value='1')
ON CONFLICT (key) DO NOTHING`, cutoffKey, cutoffUnix, legacyKey); err != nil {
			return fmt.Errorf("record legacy cutoff: %w", err)
		}
		return nil
	}
	if _, err := tx.Exec(`INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING`, cutoffKey, cutoffUnix); err != nil {
		return fmt.Errorf("record legacy cutoff: %w", err)
	}
	return nil
}

// refuseLegacyTokens records legacyKey="1" inside tx when legacyKey is non-empty.
func refuseLegacyTokens(tx *sql.Tx, legacyKey string) error {
	if legacyKey == "" {
		return nil
	}
	if _, err := tx.Exec(`INSERT INTO settings(key, value) VALUES ($1, '1')
ON CONFLICT (key) DO UPDATE SET value = '1', updated_at = now()`, legacyKey); err != nil {
		return fmt.Errorf("refuse legacy tokens: %w", err)
	}
	return nil
}

// bumpPasswordVersion increments the password version in tx, starting at 1,
// and returns the new value.
func bumpPasswordVersion(tx *sql.Tx, versionKey string) (int64, error) {
	var raw string
	if err := tx.QueryRow(`
INSERT INTO settings(key, value) VALUES ($1, '1')
ON CONFLICT (key) DO UPDATE
SET value = (settings.value::bigint + 1)::text, updated_at = now()
RETURNING value`, versionKey).Scan(&raw); err != nil {
		return 0, err
	}
	return strconv.ParseInt(raw, 10, 64)
}

// revokeSessionsOf revokes every active session of the user inside tx.
func revokeSessionsOf(tx *sql.Tx, userID int64) error {
	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID); err != nil {
		return fmt.Errorf("revoke sessions: %w", err)
	}
	return nil
}

// GetBool returns the boolean setting, or def when unset/unparseable.
func (d *DB) GetBool(key string, def bool) bool {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return v == "true" || v == "1"
}

// SetBool stores a boolean setting as "true"/"false".
func (d *DB) SetBool(key string, val bool) error {
	if val {
		return d.SetSetting(key, "true")
	}
	return d.SetSetting(key, "false")
}
