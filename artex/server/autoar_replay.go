package server

import (
	"context"
	"net/http"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
)

// The replay of a proof (finding_poc.go) dials past the recording proxy. Behind the scope
// guard each of its requests is asked for like one of RawHTTP: the scope, what it deletes,
// what the program demands and the rate.

type replayAskKey struct{}

type replayAsk func(ctx context.Context, method, url string, h http.Header, body []byte) error

// guardedReplay returns the scope of the hunt whose proof is replayed, and a context with
// the question for each request. A person asks for a replay, mostly when the hunt is over,
// so it does not matter whether the hunt runs.
func (s *Server) guardedReplay(ctx context.Context, hunt int64) (context.Context, *sandbox.EgressPolicy, error) {
	o := scopeguard.Owner{TaskID: hunt}
	p, err := s.scopeOf(o, s.neverAddrs())
	if err != nil {
		return ctx, nil, err
	}
	ask := replayAsk(func(ctx context.Context, method, url string, h http.Header, body []byte) error {
		return s.checkRaw(ctx, o, p, method, url, h, body, 1)
	})
	return context.WithValue(ctx, replayAskKey{}, ask), p, nil
}

// askReplay asks for one request of a replay and puts on it what the program demands. An
// error means: do not send it.
func askReplay(req *http.Request, body []byte) error {
	ask, ok := req.Context().Value(replayAskKey{}).(replayAsk)
	if !ok {
		return nil
	}
	return ask(req.Context(), req.Method, req.URL.String(), req.Header, body)
}
