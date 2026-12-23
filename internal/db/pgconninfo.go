package db

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// postgresDSNFromEnv returns the connection string the app uses for Postgres.
//
// DB_HOST may itself be a full postgres:// URI (the documented production
// form); otherwise the DSN is assembled from DB_HOST/DB_PORT/DB_USER/
// DB_PASSWORD/DB_NAME. DATABASE_URL is the fallback when DB_HOST is unset.
// PostgresDB.Init and PostgresConnInfo both go through here so a backup tool
// can never point at a different database than the app.
func postgresDSNFromEnv() string {
	dbHostEnv := strings.TrimSpace(os.Getenv("DB_HOST"))
	if dbHostEnv == "" {
		dbHostEnv = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	}
	if strings.HasPrefix(dbHostEnv, "postgresql://") || strings.HasPrefix(dbHostEnv, "postgres://") {
		return dbHostEnv
	}
	dbHost := getEnv("DB_HOST", "localhost")
	dbPort := getEnv("DB_PORT", "5432")
	dbUser := getEnv("DB_USER", "autoar")
	dbPass := os.Getenv("DB_PASSWORD")
	dbName := getEnv("DB_NAME", "autoar")
	return fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		dbHost, dbPort, dbUser, dbPass, dbName)
}

// PGConnInfo is the effective Postgres connection split into the pieces that
// libpq command-line tools (pg_dump, pg_restore) take as flags / PG* env vars.
type PGConnInfo struct {
	Host     string
	Port     string
	User     string
	Password string
	Database string
	SSLMode  string
}

// PostgresConnInfo describes the database the app is configured to use.
func PostgresConnInfo() (PGConnInfo, error) {
	if err := CheckType(); err != nil {
		return PGConnInfo{}, err
	}
	return ParsePGConnInfo(postgresDSNFromEnv())
}

// ParsePGConnInfo splits a connection string, in URL or key=value form.
func ParsePGConnInfo(dsn string) (PGConnInfo, error) {
	cfg, err := pgconn.ParseConfig(dsn)
	if err != nil {
		return PGConnInfo{}, fmt.Errorf("parse database connection: %w", err)
	}
	return PGConnInfo{
		Host:     cfg.Host,
		Port:     strconv.Itoa(int(cfg.Port)),
		User:     cfg.User,
		Password: cfg.Password,
		Database: cfg.Database,
		SSLMode:  sslModeFromDSN(dsn),
	}, nil
}

var sslModeKV = regexp.MustCompile(`(?:^|\s)sslmode=([A-Za-z-]+)`)

// sslModeFromDSN extracts sslmode from either DSN form. libpq's own default
// when it is absent is "prefer".
func sslModeFromDSN(dsn string) string {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		if u, err := url.Parse(dsn); err == nil {
			if v := u.Query().Get("sslmode"); v != "" {
				return v
			}
		}
		return "prefer"
	}
	if m := sslModeKV.FindStringSubmatch(dsn); m != nil {
		return m[1]
	}
	return "prefer"
}
