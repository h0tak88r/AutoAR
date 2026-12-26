package traffic

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// maxWriteBatch bounds the recordings that one transaction commits.
const maxWriteBatch = 64

// recording is one exchange on its way into the index. Its functions run under
// the write lock, on the goroutine of the recorder that commits the batch, and
// run again when the batch failed.
type recording struct {
	place func()              // names the exchange and puts its blobs in place
	store func(*sql.Tx) error // writes its rows
	turn  chan bool           // true: commit the next batch, false: committed by another
	gen   uint64
	err   error
}

// writeQueue holds the recordings that wait for the next batch. busy is set
// while a recorder commits, or was told to.
type writeQueue struct {
	mu      sync.Mutex
	waiting []*recording
	busy    bool
}

// write commits one exchange and returns the causal generation read after the
// commit, under the write lock. Recorders that arrive while another one commits
// queue up, and the first of them commits for all: nobody waits for a batch to
// fill, and each returns once its own rows are visible.
func (t *Traffic) write(place func(), store func(*sql.Tx) error) (uint64, error) {
	r := &recording{place: place, store: store, turn: make(chan bool, 1)}
	q := &t.writes
	q.mu.Lock()
	q.waiting = append(q.waiting, r)
	lead := !q.busy
	q.busy = true
	q.mu.Unlock()
	if lead || <-r.turn {
		t.writeBatch()
	}
	var p *writePanic
	if errors.As(r.err, &p) {
		panic(p.value)
	}
	return r.gen, r.err
}

// writeBatch commits what is queued, the caller's own recording first, then
// hands the queue to the next recorder.
func (t *Traffic) writeBatch() {
	q := &t.writes
	t.wmu.Lock()
	q.mu.Lock()
	n := min(len(q.waiting), maxWriteBatch)
	batch := slices.Clone(q.waiting[:n])
	q.waiting = slices.Delete(q.waiting, 0, n)
	q.mu.Unlock()

	err := t.commit(batch...)
	for _, r := range batch {
		r.err = err
		if err != nil && len(batch) > 1 {
			r.err = t.commit(r) // one bad exchange must not cost the others
		}
		r.gen = t.causalGen.Load()
	}
	t.wmu.Unlock()

	q.mu.Lock()
	if q.busy = len(q.waiting) > 0; q.busy {
		q.waiting[0].turn <- true
	}
	q.mu.Unlock()
	for _, r := range batch[1:] {
		r.turn <- false
	}
}

// commit writes recordings in one transaction, all or none. A panic becomes an
// error, so that it reaches the recorder it belongs to and no other.
func (t *Traffic) commit(batch ...*recording) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = &writePanic{v}
		}
	}()
	// Blobs are placed before the transaction opens, and the write lock is held
	// until their references are committed: gcBlobs never sees one without the other.
	for _, r := range batch {
		r.place()
	}
	tx, err := t.db.Begin()
	if err != nil {
		return &recordError{"beginning transaction", err}
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	for _, r := range batch {
		if err := r.store(tx); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return &recordError{"committing", err}
	}
	return nil
}

type writePanic struct{ value any }

func (p *writePanic) Error() string { return fmt.Sprintf("panic: %v", p.value) }
