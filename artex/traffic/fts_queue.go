package traffic

import (
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// ftsPendingSchema holds index text that is committed with its exchange but not
// yet in ex_fts. A crash or kill loses nothing: Open queues what is left.
const ftsPendingSchema = `CREATE TABLE IF NOT EXISTS ex_fts_pending (
  rowid   INTEGER PRIMARY KEY,
  id      TEXT NOT NULL,
  content TEXT NOT NULL
);`

// ftsWaitLimit bounds how long a search waits for the indexer, e.g. while a
// backlog left by a crash is being indexed after start. Past it the search runs
// on what is indexed so far.
const ftsWaitLimit = 30 * time.Second

// maxFTSBatch and maxFTSBatchBytes bound one index transaction. It holds the
// write lock, which a proxied response may be waiting for, for a time that grows
// with the text. Batches save the commits of small entries; a page of 64 KiB
// costs so much more than its commit that waiting for several of them only
// delays the proxy.
const (
	maxFTSBatch      = 64
	maxFTSBatchBytes = 64 << 10
)

type ftsJob struct {
	rowid int64
	id    string
	size  int // bytes of the pending text
}

// ftsQueue writes the full-text index on one background goroutine. Trigram
// indexing is almost all of the cost of recording a large text body, and the
// proxy records before it replies, so inline indexing held the client for it.
// The text waits in ex_fts_pending, so jobs are only (rowid, id, size). ftsFilter
// calls wait, so a search still sees every exchange recorded before it.
type ftsQueue struct {
	t      *Traffic
	mu     sync.Mutex
	cond   *sync.Cond
	jobs   []ftsJob
	queued int64
	done   int64
	closed bool
	exited chan struct{}
}

func newFTSQueue(t *Traffic) *ftsQueue {
	q := &ftsQueue{t: t, exited: make(chan struct{})}
	q.cond = sync.NewCond(&q.mu)
	go q.run()
	return q
}

// resume queues the entries a previous process committed but never indexed.
func (q *ftsQueue) resume() {
	rows, err := q.t.db.Query(`SELECT rowid, id, octet_length(content) FROM ex_fts_pending ORDER BY rowid`)
	if err != nil {
		slog.Error("[traffic] failed to read pending full-text entries", "err", err)
		return
	}
	var jobs []ftsJob
	for rows.Next() {
		var j ftsJob
		if err := rows.Scan(&j.rowid, &j.id, &j.size); err == nil {
			jobs = append(jobs, j)
		}
	}
	rows.Close()
	if len(jobs) > 0 {
		slog.Info("[traffic] indexing exchanges left unindexed by the last run", "count", len(jobs))
	}
	for _, j := range jobs {
		q.add(j)
	}
}

func (q *ftsQueue) add(j ftsJob) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return // still in ex_fts_pending; the next Open indexes it
	}
	q.jobs = append(q.jobs, j)
	q.queued++
	q.cond.Broadcast()
}

// wait returns once every job queued before the call has been indexed, the
// queue is closed, or ftsWaitLimit has passed.
func (q *ftsQueue) wait() {
	q.mu.Lock()
	defer q.mu.Unlock()
	target := q.queued
	if q.done >= target {
		return
	}
	expired := false
	timer := time.AfterFunc(ftsWaitLimit, func() {
		q.mu.Lock()
		expired = true
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	defer timer.Stop()
	for q.done < target && !q.closed && !expired {
		q.cond.Wait()
	}
	if expired {
		slog.Warn("[traffic] search ran before the full-text index caught up", "pending", target-q.done)
	}
}

// close stops the worker after the batch it is writing. Queued entries stay in
// ex_fts_pending, so shutdown time does not grow with the backlog.
func (q *ftsQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
	<-q.exited
}

func (q *ftsQueue) run() {
	defer close(q.exited)
	for {
		q.mu.Lock()
		for len(q.jobs) == 0 && !q.closed {
			q.cond.Wait()
		}
		if q.closed {
			q.mu.Unlock()
			return
		}
		batch := q.take()
		q.mu.Unlock()

		q.index(batch...)

		q.mu.Lock()
		q.done += int64(len(batch))
		q.cond.Broadcast()
		q.mu.Unlock()
	}
}

// take removes the next batch from a queue that is not empty: at least one entry,
// and what else is queued up to the limits. Callers must hold q.mu.
func (q *ftsQueue) take() []ftsJob {
	n, size := 1, q.jobs[0].size
	for n < len(q.jobs) && n < maxFTSBatch && size+q.jobs[n].size <= maxFTSBatchBytes {
		size += q.jobs[n].size
		n++
	}
	batch := q.jobs[:n]
	q.jobs = q.jobs[n:]
	return batch
}

// index moves entries from ex_fts_pending into ex_fts in one transaction. When
// that fails each entry gets its own, so a bad one costs only itself: it stays
// in ex_fts_pending for the next Open.
func (q *ftsQueue) index(jobs ...ftsJob) {
	err := q.indexBatch(jobs)
	if err == nil {
		return
	}
	if len(jobs) == 1 {
		slog.Error("[traffic] failed to write full-text index", "exchange", jobs[0].id, "err", err)
		return
	}
	for _, j := range jobs {
		q.index(j)
	}
}

func (q *ftsQueue) indexBatch(jobs []ftsJob) error {
	q.t.wmu.Lock()
	defer q.t.wmu.Unlock()
	tx, err := q.t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	for _, j := range jobs {
		// The join skips an exchange deleted after it was queued, or whose rowid now
		// belongs to another exchange.
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content)
SELECT p.rowid, p.content FROM ex_fts_pending p JOIN exchanges e ON e.rowid=p.rowid AND e.id=p.id
WHERE p.rowid=? AND p.id=?`, j.rowid, j.id); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM ex_fts_pending WHERE rowid=? AND id=?`, j.rowid, j.id); err != nil {
			return fmt.Errorf("clear pending entry: %w", err)
		}
	}
	return tx.Commit()
}
