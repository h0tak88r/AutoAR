package db

import (
	"sync"
	"testing"
)

// Scans and a second process set up the schema at the same moment. The view is dropped
// and made anew each time: two that collided there ended a monitoring run with
// "duplicate key value violates unique constraint pg_type_typname_nsp_index".
func TestSchemaSetUpAtTheSameTime(t *testing.T) {
	one := testDB(t)
	two := &PostgresDB{}
	if err := two.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(two.Close)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 5 {
				if err := []*PostgresDB{one, two}[i%2].InitSchema(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if _, err := one.pool.Exec(one.ctx, `SELECT host FROM subdomain_hosts`); err != nil {
		t.Error(err)
	}
}
