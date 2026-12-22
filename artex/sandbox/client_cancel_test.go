package sandbox

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientCancellationIsNotRunnerUnavailable(t *testing.T) {
	for _, stage := range []string{"headers", "body"} {
		for _, reason := range []string{"cancel", "deadline"} {
			t.Run(stage+"/"+reason, func(t *testing.T) {
				entered := make(chan struct{})
				release := make(chan struct{})
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					if stage == "body" {
						w.WriteHeader(http.StatusOK)
						w.(http.Flusher).Flush()
					}
					close(entered)
					<-release
				}))
				defer srv.Close()
				defer close(release)
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				defer cancel()
				want := context.DeadlineExceeded
				if reason == "cancel" {
					want = context.Canceled
					go func() {
						select {
						case <-entered:
							cancel()
						case <-ctx.Done():
						}
					}()
				}
				_, err := NewClient(srv.URL, "").Exec(ctx, "1", ExecRequest{Argv: []string{"true"}})
				if !errors.Is(err, want) || IsUnavailable(err) {
					t.Fatalf("Exec error = %v, want %v without unavailability", err, want)
				}
			})
		}
	}
}

type cancelTestTransport func(*http.Request) (*http.Response, error)

func (f cancelTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type failedRunnerBody struct{}

func (failedRunnerBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (failedRunnerBody) Close() error             { return nil }

func TestClientLiveContextFailuresRemainUnavailable(t *testing.T) {
	for _, stage := range []string{"transport", "body", "http"} {
		t.Run(stage, func(t *testing.T) {
			c := NewClient("http://runner.invalid", "")
			c.http.Transport = cancelTestTransport(func(*http.Request) (*http.Response, error) {
				if stage == "transport" {
					return nil, context.DeadlineExceeded
				}
				if stage == "body" {
					return &http.Response{StatusCode: 200, Body: failedRunnerBody{}}, nil
				}
				return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
			})
			_, err := c.Exec(context.Background(), "1", ExecRequest{Argv: []string{"true"}})
			if !IsUnavailable(err) {
				t.Fatalf("Exec error = %v, want unavailability", err)
			}
		})
	}
}
