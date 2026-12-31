package intercept

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type blockingContextStore struct {
	mu       sync.Mutex
	blockOn  string
	entered  chan struct{}
	release  chan struct{}
	rules    []db.AssetInterceptRule
	allows   []db.AssetInterceptRule
	pins     []*db.TargetPin
	exempt   []db.TargetExemption
	grants   []db.ScopeEgress
	ctxCalls []string
}

func (s *blockingContextStore) wait(ctx context.Context, method string) error {
	s.mu.Lock()
	s.ctxCalls = append(s.ctxCalls, method)
	block := s.blockOn == method
	s.mu.Unlock()
	if !block {
		return nil
	}
	select {
	case <-s.entered:
	default:
		close(s.entered)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.release:
		return errors.New("test safety release")
	}
}

func (s *blockingContextStore) Hunt(scope db.TargetScopeRef) (int64, error) { return scope.TaskID, nil }

func (s *blockingContextStore) BlockRules(db.TargetScopeRef) ([]db.AssetInterceptRule, error) {
	return nil, errors.New("unexpected non-context BlockRules call")
}
func (s *blockingContextStore) TaskAllowRules(db.TargetScopeRef) ([]db.AssetInterceptRule, error) {
	return nil, errors.New("unexpected non-context TaskAllowRules call")
}
func (s *blockingContextStore) ScopePins(db.TargetScopeRef) ([]*db.TargetPin, error) {
	return nil, errors.New("unexpected non-context ScopePins call")
}
func (s *blockingContextStore) EgressGrants(db.TargetScopeRef) ([]db.ScopeEgress, error) {
	return nil, errors.New("unexpected non-context EgressGrants call")
}
func (s *blockingContextStore) Exemptions() ([]db.TargetExemption, string, error) {
	return nil, "", errors.New("unexpected non-context Exemptions call")
}
func (s *blockingContextStore) LogDecision(db.TargetDecision) error {
	return errors.New("unexpected non-context LogDecision call")
}

func (s *blockingContextStore) BlockRulesContext(ctx context.Context, _ db.TargetScopeRef) ([]db.AssetInterceptRule, error) {
	if err := s.wait(ctx, "BlockRules"); err != nil {
		return nil, err
	}
	return s.rules, nil
}

func (s *blockingContextStore) TaskAllowRulesContext(ctx context.Context, _ db.TargetScopeRef) ([]db.AssetInterceptRule, error) {
	if err := s.wait(ctx, "TaskAllowRules"); err != nil {
		return nil, err
	}
	return s.allows, nil
}

func (s *blockingContextStore) ScopePinsContext(ctx context.Context, _ db.TargetScopeRef) ([]*db.TargetPin, error) {
	if err := s.wait(ctx, "ScopePins"); err != nil {
		return nil, err
	}
	return s.pins, nil
}

func (s *blockingContextStore) EgressGrantsContext(ctx context.Context, _ db.TargetScopeRef) ([]db.ScopeEgress, error) {
	if err := s.wait(ctx, "EgressGrants"); err != nil {
		return nil, err
	}
	return s.grants, nil
}

func (s *blockingContextStore) ExemptionsContext(ctx context.Context) ([]db.TargetExemption, string, error) {
	if err := s.wait(ctx, "Exemptions"); err != nil {
		return nil, "", err
	}
	return s.exempt, "digest", nil
}

func (s *blockingContextStore) LogDecisionContext(ctx context.Context, _ db.TargetDecision) error {
	return s.wait(ctx, "LogDecision")
}

func TestTargetGateContextStoreCancellation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		blockOn string
		grants  []db.ScopeEgress
		pins    []*db.TargetPin
	}{
		{name: "BlockRules", blockOn: "BlockRules"},
		{name: "Exemptions", blockOn: "Exemptions"},
		{name: "EgressGrants", blockOn: "EgressGrants"},
		{name: "ScopePins", blockOn: "ScopePins"},
		{
			name:    "LogDecision",
			blockOn: "LogDecision",
			grants:  []db.ScopeEgress{{Kind: "domain", Value: "allowed.example"}},
		},
	}

	for _, tc := range cases {
		t.Run("PinnedDialerVia/"+tc.name, func(t *testing.T) {
			st := &blockingContextStore{
				blockOn: tc.blockOn,
				entered: make(chan struct{}),
				release: make(chan struct{}),
				grants:  tc.grants,
				pins:    tc.pins,
			}
			t.Cleanup(func() { close(st.release) })

			res := newFakeResolver()
			res.set("allowed.example", "203.0.113.7")
			ic := &Interceptor{pending: newPendingManager(), targets: st, resolve: newResolveCache(res), dial: baseDial}
			scope := TargetScope{TaskID: "42", Enabled: func() bool { return true }, Interceptor: ic}

			dialCtx, cancel := context.WithCancel(WithTargetScope(context.Background(), scope))
			var opened bool
			dial := PinnedDialerVia("Browser", true, func(context.Context, string, string) (net.Conn, error) {
				opened = true
				c, p := net.Pipe()
				_ = p.Close()
				return c, nil
			})

			errCh := make(chan error, 1)
			go func() {
				_, err := dial(dialCtx, "tcp", "allowed.example:443")
				errCh <- err
			}()

			select {
			case <-st.entered:
			case err := <-errCh:
				t.Fatalf("dial returned before reaching %s: %v", tc.blockOn, err)
			case <-time.After(2 * time.Second):
				t.Fatalf("dial never reached %s", tc.blockOn)
			}

			cancel()

			select {
			case err := <-errCh:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("%s canceled dial err = %v, want context.Canceled", tc.name, err)
				}
				if code, blocked := IsTargetBlocked(err); !blocked || code != TargetGateUnavailable {
					t.Fatalf("%s IsTargetBlocked = (%q, %v), want (%q, true)", tc.name, code, blocked, TargetGateUnavailable)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("%s did not observe context cancellation", tc.name)
			}
			if opened {
				t.Fatalf("%s dialed upstream after cancellation", tc.name)
			}
		})
	}

	t.Run("DerivedExemptionsContext", func(t *testing.T) {
		st := &blockingContextStore{entered: make(chan struct{}), release: make(chan struct{})}
		t.Cleanup(func() { close(st.release) })
		res := newFakeResolver()
		res.set("allowed.example", "203.0.113.7")
		ic := &Interceptor{pending: newPendingManager(), targets: st, resolve: newResolveCache(res), dial: baseDial}
		entered := make(chan struct{})
		ic.SetDerivedExemptionsContext(func(ctx context.Context) []string {
			close(entered)
			select {
			case <-ctx.Done():
				return nil
			case <-st.release:
				return nil
			}
		})
		scope := TargetScope{TaskID: "42", Enabled: func() bool { return true }, Interceptor: ic}
		dialCtx, cancel := context.WithCancel(WithTargetScope(context.Background(), scope))
		var opened bool
		dial := PinnedDialerVia("Browser", true, func(context.Context, string, string) (net.Conn, error) {
			opened = true
			return nil, errors.New("unexpected")
		})
		errCh := make(chan error, 1)
		go func() {
			_, err := dial(dialCtx, "tcp", "allowed.example:443")
			errCh <- err
		}()
		select {
		case <-entered:
		case err := <-errCh:
			t.Fatalf("dial returned before DerivedExemptionsContext: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("dial never reached DerivedExemptionsContext")
		}
		cancel()
		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("DerivedExemptionsContext canceled dial err = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("DerivedExemptionsContext did not observe cancellation")
		}
		if opened {
			t.Fatal("DerivedExemptionsContext dialed upstream after cancellation")
		}
	})

	t.Run("DialSOCKS5_unscoped_BlockRules", func(t *testing.T) {
		st := &blockingContextStore{blockOn: "BlockRules", entered: make(chan struct{}), release: make(chan struct{})}
		t.Cleanup(func() { close(st.release) })
		ic := &Interceptor{pending: newPendingManager(), targets: st, resolve: newResolveCache(newFakeResolver()), dial: baseDial}
		dialCtx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := ic.DialSOCKS5(dialCtx, "tcp", "203.0.113.7:443")
			errCh <- err
		}()
		select {
		case <-st.entered:
		case err := <-errCh:
			t.Fatalf("DialSOCKS5 returned before BlockRules: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("DialSOCKS5 never reached BlockRules")
		}
		cancel()
		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("DialSOCKS5 canceled err = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("DialSOCKS5 did not observe cancellation")
		}
	})

	for _, method := range []string{"BlockRules", "Exemptions", "EgressGrants", "ScopePins"} {
		t.Run("LookupAllowed/"+method, func(t *testing.T) {
			st := &blockingContextStore{blockOn: method, entered: make(chan struct{}), release: make(chan struct{})}
			t.Cleanup(func() { close(st.release) })
			ic := &Interceptor{pending: newPendingManager(), targets: st, resolve: newResolveCache(newFakeResolver()), dial: baseDial}
			scope := TargetScope{TaskID: "42", Enabled: func() bool { return true }, Interceptor: ic}
			ctx, cancel := context.WithCancel(WithTargetScope(context.Background(), scope))
			errCh := make(chan error, 1)
			go func() {
				errCh <- LookupAllowed(ctx, "allowed.example")
			}()
			select {
			case <-st.entered:
			case err := <-errCh:
				t.Fatalf("LookupAllowed returned before %s: %v", method, err)
			case <-time.After(2 * time.Second):
				t.Fatalf("LookupAllowed never reached %s", method)
			}
			cancel()
			select {
			case err := <-errCh:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("LookupAllowed %s canceled err = %v, want context.Canceled", method, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("LookupAllowed %s did not observe cancellation", method)
			}
		})
	}

	t.Run("runtimeEgressMayOwnCall_TaskAllowRules", func(t *testing.T) {
		st := &blockingContextStore{blockOn: "TaskAllowRules", entered: make(chan struct{}), release: make(chan struct{})}
		t.Cleanup(func() { close(st.release) })
		ic := &Interceptor{pending: newPendingManager(), targets: st, resolve: newResolveCache(newFakeResolver()), dial: baseDial}
		scope := TargetScope{TaskID: "42", Enabled: func() bool { return true }, Interceptor: ic}
		ctx, cancel := context.WithCancel(WithRuntimeEgress(context.Background()))
		resCh := make(chan TargetResult, 1)
		go func() {
			_, res := ic.CheckTargets(ctx, scope, "Bash", []byte(`{"command":"curl https://allowed.example"}`))
			resCh <- res
		}()
		select {
		case <-st.entered:
		case res := <-resCh:
			t.Fatalf("CheckTargets returned before TaskAllowRules: %+v", res)
		case <-time.After(2 * time.Second):
			t.Fatal("CheckTargets never reached TaskAllowRules")
		}
		cancel()
		select {
		case res := <-resCh:
			if res.Code != TargetGateUnavailable {
				t.Fatalf("CheckTargets canceled res = %+v, want %s", res, TargetGateUnavailable)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("CheckTargets did not observe cancellation in TaskAllowRules")
		}
	})
}

type cancelTestSQLConnector struct {
	onBegin func(ctx context.Context) (driver.Tx, error)
}

func (c *cancelTestSQLConnector) Connect(context.Context) (driver.Conn, error) {
	return &cancelTestSQLConn{onBegin: c.onBegin}, nil
}

func (c *cancelTestSQLConnector) Driver() driver.Driver { return nil }

type cancelTestSQLConn struct {
	onBegin func(ctx context.Context) (driver.Tx, error)
}

func (c *cancelTestSQLConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *cancelTestSQLConn) Close() error                        { return nil }
func (c *cancelTestSQLConn) Begin() (driver.Tx, error)           { return nil, errors.New("non-context Begin") }
func (c *cancelTestSQLConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	return c.onBegin(ctx)
}

func TestCloseTargetRequestsContextHonorsCancellation(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	sqlDB := sql.OpenDB(&cancelTestSQLConnector{
		onBegin: func(ctx context.Context) (driver.Tx, error) {
			close(entered)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return nil, errors.New("test safety release")
			}
		},
	})
	t.Cleanup(func() { _ = sqlDB.Close() })

	ic := New(&db.DB{DB: sqlDB})
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ic.CloseTargetRequestsContext(ctx, db.TargetScopeRef{TaskID: 42}, db.TargetGateDisabledReason)
	}()

	select {
	case <-entered:
	case err := <-errCh:
		t.Fatalf("CloseTargetRequestsContext returned before BeginTx: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("CloseTargetRequestsContext never reached BeginTx")
	}

	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("CloseTargetRequestsContext err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CloseTargetRequestsContext did not observe cancellation")
	}
}
