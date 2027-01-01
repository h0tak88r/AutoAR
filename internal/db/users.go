package db

import (
	"database/sql"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Package-level wrappers for dashboard user CRUD, mirroring accounts.go.

// ListUsers returns every dashboard user, ordered by username.
func ListUsers() ([]User, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.ListUsers()
}

// GetUserByID returns one user by row id.
func GetUserByID(id int64) (*User, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.GetUserByID(id)
}

// GetUserByUsername returns one user by username (used by the login path).
func GetUserByUsername(username string) (*User, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.GetUserByUsername(username)
}

// CreateUser inserts a new user with a pre-computed bcrypt hash and role.
func CreateUser(username, passwordHash, role string) (int64, error) {
	if err := Init(); err != nil {
		return 0, err
	}
	return dbInstance.CreateUser(username, passwordHash, role)
}

// UpdateUserPassword replaces a user's bcrypt hash.
func UpdateUserPassword(id int64, passwordHash string) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.UpdateUserPassword(id, passwordHash)
}

// UpdateUserRole changes a user's role ("admin" or "viewer").
func UpdateUserRole(id int64, role string) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.UpdateUserRole(id, role)
}

// SetUserDisabled enables/disables a user (a disabled user cannot log in and
// existing sessions are rejected on the next request).
func SetUserDisabled(id int64, disabled bool) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetUserDisabled(id, disabled)
}

// SetUserPlatformNames keeps the usernames a user has on the platforms: at most 20, each once.
func SetUserPlatformNames(id int64, names []string) error {
	if err := Init(); err != nil {
		return err
	}
	var keep []string
	for _, n := range names {
		if n = submissionName(n); n != "" && !hasName(keep, n) && len(keep) < 20 {
			keep = append(keep, n)
		}
	}
	return dbInstance.SetUserPlatformNames(id, keep)
}

// TouchUserLogin records the last successful login time.
func TouchUserLogin(id int64) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.TouchUserLogin(id)
}

// DeleteUser removes a user by id.
func DeleteUser(id int64) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.DeleteUser(id)
}

// CountUsers returns the total number of dashboard users.
func CountUsers() (int, error) {
	if err := Init(); err != nil {
		return 0, err
	}
	return dbInstance.CountUsers()
}

// CountAdmins returns the number of enabled admin users (used to block removing
// the last admin, which would lock everyone out of user management).
func CountAdmins() (int, error) {
	if err := Init(); err != nil {
		return 0, err
	}
	return dbInstance.CountAdmins()
}

// SetUserTokensValidAfter sets a user's session revocation cutoff (unix
// seconds): every token issued before it is rejected. Pass the Go clock's
// time.Now().Unix() — the same clock that stamps token iat — never the DB's.
func SetUserTokensValidAfter(id int64, unix int64) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetUserTokensValidAfter(id, unix)
}

// IsNoRows reports whether err means "no matching row", as opposed to a real
// database failure.
func IsNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows) || errors.Is(err, pgx.ErrNoRows)
}
