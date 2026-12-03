package db

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/logger"
)

// BackupDatabase writes a LOCAL backup file of the database and returns its
// path. It deliberately never uploads anywhere: durable off-box copies go
// through internal/dbbackup, which targets a private R2 bucket. (This function
// used to upload to the public artifact bucket, which left database dumps
// downloadable by anyone with the URL.)
func BackupDatabase() (string, error) {
	dbType := getEnv("DB_TYPE", "postgresql")

	var (
		backupPath string
		err        error
	)
	switch strings.ToLower(dbType) {
	case "sqlite", "sqlite3":
		backupPath, err = backupSQLite()
	case "postgresql", "postgres":
		backupPath, err = backupPostgreSQL()
	default:
		return "", fmt.Errorf("unsupported database type: %s", dbType)
	}
	if err != nil {
		return "", fmt.Errorf("failed to create database backup: %w", err)
	}
	return backupPath, nil
}

// backupSQLite creates a backup of SQLite database
func backupSQLite() (string, error) {
	dbPath := getEnv("DB_HOST", "./bughunt.db")

	// Expand user home directory if path starts with ~
	if strings.HasPrefix(dbPath, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("failed to get home directory: %v", err)
		}
		dbPath = filepath.Join(home, dbPath[2:])
	}

	// Check if database file exists
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return "", fmt.Errorf("database file not found: %s", dbPath)
	}

	// Create backup directory
	backupDir := filepath.Join(filepath.Dir(dbPath), "backups")
	if err := os.MkdirAll(backupDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create backup directory: %w", err)
	}

	// Create backup filename with timestamp
	timestamp := time.Now().Format("20060102-150405")
	backupPath := filepath.Join(backupDir, fmt.Sprintf("bughunt-%s.db", timestamp))

	// Copy database file
	sourceFile, err := os.Open(dbPath)
	if err != nil {
		return "", fmt.Errorf("failed to open database file: %w", err)
	}
	defer sourceFile.Close()

	destFile, err := os.Create(backupPath)
	if err != nil {
		return "", fmt.Errorf("failed to create backup file: %w", err)
	}
	defer destFile.Close()

	_, err = io.Copy(destFile, sourceFile)
	if err != nil {
		return "", fmt.Errorf("failed to copy database file: %w", err)
	}

	logger.GetLogger().Infof("[DB] [ + ]SQLite backup created: %s", backupPath)
	return backupPath, nil
}

// backupPostgreSQL dumps the database with pg_dump (custom format, compressed).
// The connection comes from PostgresConnInfo, so a DB_HOST that is a full
// postgres:// URI (the production form) works — the previous implementation
// passed that URI to `pg_dump -h`, which cannot work.
func backupPostgreSQL() (string, error) {
	ci, err := PostgresConnInfo()
	if err != nil {
		return "", err
	}

	pgDumpPath, err := exec.LookPath("pg_dump")
	if err != nil {
		return "", fmt.Errorf("pg_dump not found. Please install PostgreSQL client tools")
	}

	backupDir := "./backups"
	if err := os.MkdirAll(backupDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create backup directory: %w", err)
	}

	timestamp := time.Now().Format("20060102-150405")
	backupPath := filepath.Join(backupDir, fmt.Sprintf("bughunt-%s.dump", timestamp))

	cmd := exec.Command(pgDumpPath, PGDumpArgs(ci, backupPath)...)
	cmd.Env = PGEnv(ci)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("pg_dump failed: %w (output: %s)", err, TailString(string(output), 800))
	}

	if fi, err := os.Stat(backupPath); err != nil || fi.Size() == 0 {
		return "", fmt.Errorf("backup file was not created")
	}

	logger.GetLogger().Infof("[DB] [ + ]PostgreSQL backup created: %s", backupPath)
	return backupPath, nil
}

// PGDumpArgs builds the pg_dump argument list. The password is NOT included:
// it travels in the environment (PGEnv) so it never shows up in a process list.
// --no-owner/--no-privileges make the dump restorable into a database owned by
// a different role, which is the whole point of moving to a new server.
func PGDumpArgs(ci PGConnInfo, outPath string) []string {
	return []string{
		"--format=custom",
		"--no-owner",
		"--no-privileges",
		"--file=" + outPath,
		"-h", ci.Host,
		"-p", ci.Port,
		"-U", ci.User,
		"-d", ci.Database,
	}
}

// PGRestoreArgs builds the pg_restore argument list. --single-transaction makes
// the restore all-or-nothing: if anything fails the target is left untouched
// rather than half-replaced.
func PGRestoreArgs(ci PGConnInfo, dumpPath string) []string {
	return []string{
		"--clean",
		"--if-exists",
		"--no-owner",
		"--no-privileges",
		"--single-transaction",
		"-h", ci.Host,
		"-p", ci.Port,
		"-U", ci.User,
		"-d", ci.Database,
		dumpPath,
	}
}

// PGEnv returns the process environment plus the libpq variables for ci.
func PGEnv(ci PGConnInfo) []string {
	env := os.Environ()
	env = append(env, "PGPASSWORD="+ci.Password)
	if ci.SSLMode != "" {
		env = append(env, "PGSSLMODE="+ci.SSLMode)
	}
	return env
}

// TailString returns at most the last n bytes of s (for error messages that
// should carry the end of a tool's output, where the actual error is).
func TailString(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
