package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
)

// execErrBackend is a backend whose Exec fails with a given error.
type execErrBackend struct {
	*fakeBackend
	err error
}

func (b *execErrBackend) Exec(context.Context, string, ExecRequest) (ExecResponse, error) {
	return ExecResponse{}, b.err
}

// A worker replaced under a command crosses the runner API as its own error:
// the panel must not read it as a runner outage, which pauses the whole task.
// Any other backend failure still does.
func TestWorkerReplacedCrossesTheRunnerAPIAsItsOwnError(t *testing.T) {
	backend := &execErrBackend{fakeBackend: newFakeBackend()}
	rs, err := NewRunnerServer("super-runner-tok", "test-v1", backend)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	client := NewClient(srv.URL, "super-runner-tok")
	req := ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}

	backend.err = fmt.Errorf("%w: %w", ErrWorkerReplaced, fmt.Errorf("%w: cannot prove exec completed (HTTP 404)", ErrNotFound))
	_, err = client.Exec(context.Background(), "7", req)
	if !errors.Is(err, ErrWorkerReplaced) || IsUnavailable(err) || errors.Is(err, ErrNotFound) {
		t.Fatalf("replaced worker reached the panel as %v, want ErrWorkerReplaced only", err)
	}

	backend.err = errors.New("cannot prove exec completed (HTTP 500)")
	_, err = client.Exec(context.Background(), "7", req)
	if !IsUnavailable(err) || errors.Is(err, ErrWorkerReplaced) {
		t.Fatalf("an unexplained backend failure reached the panel as %v, want a runner outage", err)
	}
}
