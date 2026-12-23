package db

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// A store starts on a server of any language: "already exists" is told by its code.
func TestAlreadyThereInEveryLanguage(t *testing.T) {
	testDB(t)
	c, err := storeConn()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE things (a TEXT)`,
		`CREATE INDEX things_a ON things(a)`,
		`ALTER TABLE things ADD COLUMN b TEXT`,
		`ALTER TABLE things ADD CONSTRAINT things_check CHECK (a <> '')`,
	} {
		if err := c.exec(q); err != nil {
			t.Fatal(err)
		}
		var answer *pgconn.PgError
		if err := c.exec(q); !errors.As(err, &answer) {
			t.Fatalf("%s, twice: %v", q, err)
		}
		answer.Message = "existiert bereits"
		if !alreadyThere(fmt.Errorf("things: %w", answer)) {
			t.Errorf("%s: %s is not known as already there", q, answer.Code)
		}
	}
	for _, q := range []string{`ALTER TABLE nothing ADD COLUMN b TEXT`, `SELECT 'already exists'::int`} {
		if err := c.exec(q); err == nil || alreadyThere(err) {
			t.Errorf("%s: %v counts as already there", q, err)
		}
	}
}
