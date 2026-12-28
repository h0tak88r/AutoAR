package db

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// InsertSettingIfAbsent is the fallback guarantee for auth.password_hash: the caller's
// GetSetting check may be defeated by a database error, or preempted by a concurrent
// request (bcrypt takes tens of milliseconds), so the "settable only once" guarantee must
// rest on the primary-key constraint, not on an upper-layer if.
func TestInsertSettingIfAbsentDoesNotOverwrite(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	// Use a test-only key; never touch the real auth.password_hash in the dev database.
	key := fmt.Sprintf("test.insert_if_absent.%d", time.Now().UnixNano())
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key) }()

	inserted, err := d.InsertSettingIfAbsent(key, "first")
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("first write should return inserted=true")
	}

	inserted, err = d.InsertSettingIfAbsent(key, "second")
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("an existing key should return inserted=false")
	}

	got, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		t.Fatalf("GetSetting: ok=%v err=%v", ok, err)
	}
	if got != "first" {
		t.Fatalf("value was overwritten to %q, should stay %q", got, "first")
	}
}

// testPasswordUser creates a local user with a unique name for a password
// test, deleted at the end with its sessions.
func testPasswordUser(t *testing.T, d *DB, name string) *User {
	t.Helper()
	u, err := d.CreateUser(NewUser{Username: fmt.Sprintf("%s-%d", name, time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	return u
}

func userHash(t *testing.T, d *DB, id int64) string {
	t.Helper()
	u, err := d.GetUserByID(id)
	if err != nil || u == nil {
		t.Fatalf("user %d: %v, %v", id, u, err)
	}
	return u.PasswordHash
}

// A version row that cannot increment must roll the hash write back with it.
func TestRotatePasswordRollsBackHashWhenVersionCannotIncrement(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	u := testPasswordUser(t, d, "rotate")
	stamp := time.Now().UnixNano()
	versionKey := fmt.Sprintf("test.rotate_version.%d", stamp)
	freshKey := fmt.Sprintf("test.rotate_fresh.%d", stamp)
	legacyKey := fmt.Sprintf("test.rotate_legacy.%d", stamp)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM settings WHERE key IN ($1, $2, $3)`, versionKey, freshKey, legacyKey)
	})
	if _, err := d.SetUserPassword(u.ID, "old-hash"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(versionKey, "not-a-number"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RotatePassword(u.ID, "new-hash", versionKey, legacyKey); err == nil {
		t.Fatal("increment of a non-numeric version should fail")
	}
	if got := userHash(t, d, u.ID); got != "old-hash" {
		t.Fatalf("hash=%q, want the previous hash", got)
	}
	ver, _, err := d.GetSetting(versionKey)
	if err != nil || ver != "not-a-number" {
		t.Fatalf("version=%q err=%v, want the previous value", ver, err)
	}
	if _, ok, err := d.GetSetting(legacyKey); err != nil || ok {
		t.Fatalf("failed rotation must roll back legacyKey write: ok=%v err=%v", ok, err)
	}

	n, err := d.RotatePassword(u.ID, "new-hash", freshKey, legacyKey)
	if err != nil || n != 1 || userHash(t, d, u.ID) != "new-hash" {
		t.Fatalf("first rotation: version=%d err=%v, want 1 and the new hash", n, err)
	}
	if v, ok, err := d.GetSetting(legacyKey); err != nil || !ok || v != "1" {
		t.Fatalf("rotation must set legacyKey=1: val=%q ok=%v err=%v", v, ok, err)
	}
	n, err = d.RotatePassword(u.ID, "newer-hash", freshKey, legacyKey)
	if err != nil || n != 2 {
		t.Fatalf("second version=%d err=%v, want 2", n, err)
	}
	if _, err := d.RotatePassword(-1, "x", freshKey, legacyKey); !errors.Is(err, ErrUserInvalid) {
		t.Errorf("RotatePassword of a missing user: %v, want ErrUserInvalid", err)
	}
}

// RotatePassword and InsertPassword revoke the user's sessions in their
// transaction, and no one else's; InsertPassword finds the user in any
// letter case.
func TestPasswordWritesRevokeUserSessions(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	u := testPasswordUser(t, d, "Rotate-User")
	other := testPasswordUser(t, d, "Rotate-Other")
	stamp := time.Now().UnixNano()
	versionKey := fmt.Sprintf("test.revoke_version.%d", stamp)
	legacyKey := fmt.Sprintf("test.revoke_legacy.%d", stamp)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, versionKey, legacyKey) })

	newSession := func(userID int64, id string) {
		t.Helper()
		if _, err := d.CreateSession(id, userID, time.Now().Add(time.Hour), "", ""); err != nil {
			t.Fatal(err)
		}
	}
	revoked := func(id string) bool {
		t.Helper()
		s, err := d.GetSession(t.Context(), id)
		if err != nil || s == nil {
			t.Fatalf("session %s: %v, %v", id, s, err)
		}
		return s.RevokedAt != nil
	}

	newSession(u.ID, fmt.Sprintf("init-mine-%d", stamp))
	newSession(other.ID, fmt.Sprintf("init-other-%d", stamp))
	if _, inserted, err := d.InsertPassword(strings.ToLower(u.Username), "h1", versionKey, legacyKey); err != nil || !inserted {
		t.Fatalf("InsertPassword: inserted=%v err=%v", inserted, err)
	}
	if v, ok, err := d.GetSetting(legacyKey); err != nil || !ok || v != "1" {
		t.Errorf("InsertPassword did not persist legacyKey=1: val=%q ok=%v err=%v", v, ok, err)
	}
	if userHash(t, d, u.ID) != "h1" || userHash(t, d, other.ID) != "" {
		t.Error("InsertPassword did not set exactly the user's password")
	}
	if !revoked(fmt.Sprintf("init-mine-%d", stamp)) || revoked(fmt.Sprintf("init-other-%d", stamp)) {
		t.Error("InsertPassword did not revoke exactly the user's sessions")
	}

	newSession(u.ID, fmt.Sprintf("rot-mine-%d", stamp))
	newSession(other.ID, fmt.Sprintf("rot-other-%d", stamp))
	if _, err := d.RotatePassword(u.ID, "h2", versionKey, legacyKey); err != nil {
		t.Fatal(err)
	}
	if !revoked(fmt.Sprintf("rot-mine-%d", stamp)) || revoked(fmt.Sprintf("rot-other-%d", stamp)) {
		t.Error("RotatePassword did not revoke exactly the user's sessions")
	}
}

// InsertPassword writes only while the user has no password, and never moves
// the version back: after the hash is removed (to run the first-time setup
// again), the next insert continues from the stored version.
func TestInsertPasswordKeepsVersionIncreasing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	u := testPasswordUser(t, d, "reinit")
	stamp := time.Now().UnixNano()
	versionKey := fmt.Sprintf("test.reinit_version.%d", stamp)
	legacyKey := fmt.Sprintf("test.reinit_legacy.%d", stamp)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, versionKey, legacyKey) })

	if v, inserted, err := d.InsertPassword(u.Username, "h1", versionKey, legacyKey); err != nil || !inserted || v != 1 {
		t.Fatalf("first InsertPassword = %d, %v, %v; want 1", v, inserted, err)
	}
	if v, err := d.RotatePassword(u.ID, "h2", versionKey, legacyKey); err != nil || v != 2 {
		t.Fatalf("RotatePassword = %d, %v; want 2", v, err)
	}
	if _, inserted, err := d.InsertPassword(u.Username, "h3", versionKey, legacyKey); err != nil || inserted || userHash(t, d, u.ID) != "h2" {
		t.Fatalf("InsertPassword over a hash: inserted=%v err=%v; want false and the hash kept", inserted, err)
	}
	if _, err := d.SetUserPassword(u.ID, ""); err != nil {
		t.Fatal(err)
	}
	if v, inserted, err := d.InsertPassword(u.Username, "h4", versionKey, legacyKey); err != nil || !inserted || v != 3 {
		t.Fatalf("InsertPassword after the hash was removed = %d, %v, %v; want 3", v, inserted, err)
	}
	if _, _, err := d.InsertPassword(u.Username+"-missing", "h5", versionKey, legacyKey); !errors.Is(err, ErrUserInvalid) {
		t.Errorf("InsertPassword of a missing user: %v, want ErrUserInvalid", err)
	}
	// An empty hash is no password, as login and the status check read it.
	if _, err := d.Exec(`UPDATE users SET password_hash='' WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if v, inserted, err := d.InsertPassword(u.Username, "h6", versionKey, legacyKey); err != nil || !inserted || v != 4 || userHash(t, d, u.ID) != "h6" {
		t.Fatalf("InsertPassword over an empty hash = %d, %v, %v; want 4, the hash set", v, inserted, err)
	}
}

// Concurrent first-time setups: exactly one sets the password.
func TestInsertPasswordOnlyOnce(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	u := testPasswordUser(t, d, "once")
	stamp := time.Now().UnixNano()
	versionKey := fmt.Sprintf("test.once_version.%d", stamp)
	legacyKey := fmt.Sprintf("test.once_legacy.%d", stamp)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, versionKey, legacyKey) })
	var wg sync.WaitGroup
	var inserted atomic.Int32
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := d.InsertPassword(u.Username, fmt.Sprintf("h%d", i), versionKey, legacyKey)
			if err != nil {
				t.Error(err)
			}
			if ok {
				inserted.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := inserted.Load(); n != 1 {
		t.Errorf("%d setups set the password, want 1", n)
	}
}

// MovePasswordSetting moves a hash from the old setting onto the user and
// deletes the setting in the same transaction. A first move onto a user
// without a hash keeps the version and the sessions; a move over a different
// hash also raises the version, revokes the user's sessions and sets the
// legacy refusal. An empty
// setting is deleted; a missing user keeps the setting.
func TestMovePasswordSetting(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	u := testPasswordUser(t, d, "Move")
	other := testPasswordUser(t, d, "Move-Other")
	stamp := time.Now().UnixNano()
	hashKey := fmt.Sprintf("test.move_hash.%d", stamp)
	versionKey := fmt.Sprintf("test.move_version.%d", stamp)
	legacyKey := fmt.Sprintf("test.move_legacy.%d", stamp)
	cutoffKey := fmt.Sprintf("test.move_cutoff.%d", stamp)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM settings WHERE key IN ($1, $2, $3, $4)`, hashKey, versionKey, legacyKey, cutoffKey)
	})
	setting := func(key string) (string, bool) {
		t.Helper()
		v, ok, err := d.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		return v, ok
	}
	newSession := func(userID int64, id string) string {
		t.Helper()
		id = fmt.Sprintf("%s-%d", id, stamp)
		if _, err := d.CreateSession(id, userID, time.Now().Add(time.Hour), "", ""); err != nil {
			t.Fatal(err)
		}
		return id
	}
	revoked := func(id string) bool {
		t.Helper()
		s, err := d.GetSession(t.Context(), id)
		if err != nil || s == nil {
			t.Fatalf("session %s: %v, %v", id, s, err)
		}
		return s.RevokedAt != nil
	}

	if moved, err := d.MovePasswordSetting(hashKey, versionKey, legacyKey, cutoffKey, u.Username); moved || err != nil {
		t.Fatalf("no setting: moved=%v err=%v", moved, err)
	}
	if err := d.SetSetting(hashKey, "first-hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.MovePasswordSetting(hashKey, versionKey, legacyKey, cutoffKey, u.Username+"-missing"); !errors.Is(err, ErrUserInvalid) {
		t.Fatalf("missing user: %v, want ErrUserInvalid", err)
	}
	if v, ok := setting(hashKey); !ok || v != "first-hash" {
		t.Fatalf("setting after a failed move = %q, %v; want it kept", v, ok)
	}
	if v, ok := setting(cutoffKey); ok {
		t.Fatalf("failed move must not persist cutoffKey: %q", v)
	}

	// Upgrade: the user has no hash yet. Nothing is signed out, and cutoffKey
	// is persisted in the same transaction.
	first := newSession(u.ID, "move-first")
	if moved, err := d.MovePasswordSetting(hashKey, versionKey, legacyKey, cutoffKey, strings.ToUpper(u.Username)); !moved || err != nil {
		t.Fatalf("move: moved=%v err=%v", moved, err)
	}
	if got := userHash(t, d, u.ID); got != "first-hash" {
		t.Errorf("hash after the move = %q, want the setting's", got)
	}
	if _, ok := setting(hashKey); ok {
		t.Error("the setting is still there after the move")
	}
	if v, ok := setting(versionKey); ok {
		t.Errorf("a first move set the version to %q", v)
	}
	if revoked(first) {
		t.Error("a first move revoked the user's session")
	}
	if v, ok := setting(legacyKey); ok {
		t.Errorf("a first move set the legacy refusal to %q", v)
	}
	firstCutoff, ok := setting(cutoffKey)
	if !ok {
		t.Fatalf("a first move did not persist cutoffKey")
	}
	if sec, err := strconv.ParseInt(firstCutoff, 10, 64); err != nil || sec <= 0 {
		t.Fatalf("invalid persisted cutoffKey = %q (err=%v)", firstCutoff, err)
	}

	// The same hash again (a copy of the moved setting): no change either, and
	// the existing cutoff is preserved rather than overwritten.
	if err := d.SetSetting(cutoffKey, "1700000000"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(hashKey, "first-hash"); err != nil {
		t.Fatal(err)
	}
	if moved, err := d.MovePasswordSetting(hashKey, versionKey, legacyKey, cutoffKey, u.Username); !moved || err != nil {
		t.Fatalf("same hash: moved=%v err=%v", moved, err)
	}
	if _, ok := setting(versionKey); ok || revoked(first) {
		t.Error("moving the hash the user already has changed the version or the sessions")
	}
	if _, ok := setting(legacyKey); ok {
		t.Error("moving the hash the user already has set the legacy refusal")
	}
	if v, ok := setting(cutoffKey); !ok || v != "1700000000" {
		t.Errorf("cutoffKey overwritten on repeat move: got %q (ok=%v), want 1700000000", v, ok)
	}

	// A setting written after the move (an older reset-password.sh, or a
	// rollback) replaces the user's hash like a password change.
	mine, theirs := newSession(u.ID, "move-mine"), newSession(other.ID, "move-theirs")
	if err := d.SetSetting(hashKey, "later-hash"); err != nil {
		t.Fatal(err)
	}
	if moved, err := d.MovePasswordSetting(hashKey, versionKey, legacyKey, cutoffKey, u.Username); !moved || err != nil {
		t.Fatalf("move over a hash: moved=%v err=%v", moved, err)
	}
	if got := userHash(t, d, u.ID); got != "later-hash" {
		t.Errorf("hash after the second move = %q, want the setting's", got)
	}
	if v, _ := setting(versionKey); v != "1" {
		t.Errorf("version after a move over a hash = %q, want 1", v)
	}
	if !revoked(mine) || !revoked(first) || revoked(theirs) {
		t.Error("a move over a hash must revoke exactly the user's sessions")
	}
	if v, _ := setting(legacyKey); v != "1" {
		t.Errorf("legacy refusal after a move over a hash = %q, want 1", v)
	}

	if err := d.SetSetting(hashKey, ""); err != nil {
		t.Fatal(err)
	}
	if moved, err := d.MovePasswordSetting(hashKey, versionKey, legacyKey, cutoffKey, u.Username); moved || err != nil {
		t.Fatalf("empty setting: moved=%v err=%v", moved, err)
	}
	if _, ok := setting(hashKey); ok || userHash(t, d, u.ID) != "later-hash" {
		t.Error("an empty setting must be deleted and leave the user's hash")
	}
}
