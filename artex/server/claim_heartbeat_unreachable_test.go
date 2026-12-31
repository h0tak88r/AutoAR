package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// unreachableConnector fails every connection attempt, like a database the
// worker has lost its network path to.
type unreachableConnector struct{ attempts *atomic.Int64 }

func (u unreachableConnector) Connect(context.Context) (driver.Conn, error) {
	u.attempts.Add(1)
	return nil, errors.New("dial tcp: connection refused")
}

func (u unreachableConnector) Driver() driver.Driver { return nil }

// When no heartbeat can be acknowledged (the database is unreachable, not
// rejecting the claim), the claim expires after db.IntentClaimTTL and another
// worker may take the intent over. The run must cancel itself before then
// instead of retrying forever.
func TestClaimHeartbeatCancelsWhenClaimCannotBeRenewed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int64
		sqlDB := sql.OpenDB(unreachableConnector{&attempts})
		defer sqlDB.Close()
		store := (&db.DB{DB: sqlDB}).Exploration(1)

		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		stop := startClaimHeartbeat(store, db.IntentClaimHeartbeatInterval, "work#1", 1, "token-1", time.Now(), cancel)
		defer stop()

		// Still running while the claim is valid.
		time.Sleep(db.IntentClaimTTL - 2*db.IntentClaimHeartbeatInterval)
		synctest.Wait()
		if attempts.Load() == 0 {
			t.Fatal("no heartbeat was attempted")
		}
		if ctx.Err() != nil {
			t.Fatalf("run cancelled %v after the claim, while the claim was still valid", db.IntentClaimTTL-2*db.IntentClaimHeartbeatInterval)
		}

		// Cancelled before the claim expires.
		time.Sleep(2*db.IntentClaimHeartbeatInterval - time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatalf("run still going %v after its last acknowledged heartbeat (claim TTL %v)", db.IntentClaimTTL-time.Second, db.IntentClaimTTL)
		}
		if cause := context.Cause(ctx); !errors.Is(cause, agent.AbortWorkClaimLost) {
			t.Fatalf("cancel cause = %v, want %v", cause, agent.AbortWorkClaimLost)
		}
	})
}

// stallingConn acknowledges heartbeats until stall is set; after that every
// statement hangs until release is closed, ignoring its context, like a
// connection whose network path went silent.
type stallingConn struct {
	stall   *atomic.Bool
	release chan struct{}
}

func (c stallingConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported")
}
func (c stallingConn) Close() error              { return nil }
func (c stallingConn) Begin() (driver.Tx, error) { return nil, errors.New("begin not supported") }

func (c stallingConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	if c.stall.Load() {
		<-c.release
		return nil, errors.New("connection reset")
	}
	return driver.RowsAffected(1), nil
}

type stallingConnector struct{ conn stallingConn }

func (s stallingConnector) Connect(context.Context) (driver.Conn, error) { return s.conn, nil }
func (s stallingConnector) Driver() driver.Driver                        { return nil }

// A renewal whose acknowledgment never comes back must not keep the run alive
// past the lease: the claim expires db.IntentClaimTTL after the last
// acknowledged heartbeat whether or not the stalled statement ever returns.
func TestClaimHeartbeatCancelsWhenRenewalStalls(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var stall atomic.Bool
		release := make(chan struct{})
		sqlDB := sql.OpenDB(stallingConnector{stallingConn{&stall, release}})
		defer sqlDB.Close()
		store := (&db.DB{DB: sqlDB}).Exploration(1)

		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		interval := db.IntentClaimHeartbeatInterval
		stop := startClaimHeartbeat(store, interval, "work#1", 1, "token-1", time.Now(), cancel)
		defer func() { close(release); stop() }()

		// The first heartbeat is acknowledged, then the connection stalls.
		time.Sleep(interval)
		synctest.Wait()
		stall.Store(true)

		// Still running while the renewed claim is valid.
		time.Sleep(db.IntentClaimTTL - 2*interval)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Fatalf("run cancelled %v after its last acknowledged heartbeat, while the claim was still valid", db.IntentClaimTTL-2*interval)
		}

		// Cancelled before the claim expires, though the renewal never returns.
		time.Sleep(2*interval - time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatalf("run still going %v after its last acknowledged heartbeat (claim TTL %v) with the renewal stalled", db.IntentClaimTTL-time.Second, db.IntentClaimTTL)
		}
		if cause := context.Cause(ctx); !errors.Is(cause, agent.AbortWorkClaimLost) {
			t.Fatalf("cancel cause = %v, want %v", cause, agent.AbortWorkClaimLost)
		}
	})
}

// The claim statement itself may block before it returns, while the database
// has already stamped the claim. The lease is counted from before the claim was
// sent, so a slow claim must not push the run's cancellation past the expiry.
func TestClaimHeartbeatCountsLeaseFromBeforeSlowClaim(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int64
		sqlDB := sql.OpenDB(unreachableConnector{&attempts})
		defer sqlDB.Close()
		store := (&db.DB{DB: sqlDB}).Exploration(1)

		// The claim was sent here, then took 23s to return.
		claimedAt := time.Now()
		const claimDelay = 23 * time.Second
		time.Sleep(claimDelay)

		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		stop := startClaimHeartbeat(store, db.IntentClaimHeartbeatInterval, "work#1", 1, "token-1", claimedAt, cancel)
		defer stop()

		// Still running while the claim is valid.
		time.Sleep(db.IntentClaimTTL - 2*db.IntentClaimHeartbeatInterval - claimDelay)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Fatalf("run cancelled %v after the claim was sent, while the claim was still valid", db.IntentClaimTTL-2*db.IntentClaimHeartbeatInterval)
		}

		// Cancelled before the claim expires, counting from when it was sent.
		time.Sleep(2*db.IntentClaimHeartbeatInterval - time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatalf("run still going %v after its claim was sent (claim TTL %v, claim took %v)", db.IntentClaimTTL-time.Second, db.IntentClaimTTL, claimDelay)
		}
		if cause := context.Cause(ctx); !errors.Is(cause, agent.AbortWorkClaimLost) {
			t.Fatalf("cancel cause = %v, want %v", cause, agent.AbortWorkClaimLost)
		}
	})
}
