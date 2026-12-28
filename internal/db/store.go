package db

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/jackc/pgx/v5/pgconn"
)

// The stores: what does not go through the DB interface writes its SQL here, with ?
// for the placeholders, and makes its tables on first use rather than in InitSchema.

func storeConn() (c pgTriage, err error) {
	if err := Init(); err != nil {
		return c, err
	}
	d, ok := dbInstance.(*PostgresDB)
	if !ok {
		return c, fmt.Errorf("unsupported database backend %T", dbInstance)
	}
	return pgTriage{d}, nil
}

// lazyTables are the tables of one store. They are made once per database: tests
// swap databases.
type lazyTables struct {
	mu sync.Mutex
	on DB // where they are made
}

// open connects to the database and makes the tables with schema, and then with more.
func (l *lazyTables) open(store string, schema []string, more ...func(triageConn) error) (triageConn, error) {
	c, err := storeConn()
	if err != nil {
		return nil, err
	}
	if asNodeWorker.Load() != nil {
		return c, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.on == DB(c.p) {
		return c, nil
	}
	for _, q := range schema {
		if err := c.exec(q); err != nil && !alreadyThere(err) {
			return nil, fmt.Errorf("%s schema: %w", store, err)
		}
	}
	for _, f := range more {
		if err := f(c); err != nil {
			return nil, fmt.Errorf("%s schema: %w", store, err)
		}
	}
	l.on = c.p
	return c, nil
}

// addColumns extends a table from before the columns: CREATE TABLE IF NOT EXISTS does not.
func addColumns(c triageConn, table string, columns ...string) error {
	for _, column := range columns {
		if err := c.exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column); err != nil && !alreadyThere(err) {
			return err
		}
	}
	return nil
}

// widenReal is the statement that makes a REAL column of an older version DOUBLE
// PRECISION: REAL keeps about 7 digits, too few for an amount. The way over text leaves
// 150.55 as it is.
func widenReal(table, column string) string {
	return `DO $$ BEGIN
		IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema()
			AND table_name = '` + table + `' AND column_name = '` + column + `' AND data_type = 'real') THEN
			ALTER TABLE ` + table + ` ALTER COLUMN ` + column + ` TYPE DOUBLE PRECISION USING ` + column + `::text::double precision;
		END IF; END $$`
}

// alreadyThere is the error for a column, a table, an index or another object that exists.
// Its words are in the language of the server (lc_messages), its code is not.
func alreadyThere(err error) bool {
	var e *pgconn.PgError
	return errors.As(err, &e) && slices.Contains([]string{"42701", "42P07", "42710"}, e.Code)
}
