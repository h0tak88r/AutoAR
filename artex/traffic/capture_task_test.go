package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestPinUpstreamTaskAttributesPinnedRoute(t *testing.T) {
	tr := &Traffic{}
	tr.pinLegOnce.Do(func() { tr.pinLegAddr = "127.0.0.1:1" })
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43189}
	tr.conns.Store(connKey(local.String()), "connection-id")

	release, err := tr.PinUpstream(context.Background(), local, "42",
		func(context.Context, string, string, DialFunc) (net.Conn, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	raw, ok := tr.pinned.Load(connKey(local.String()))
	if !ok {
		t.Fatal("pinned route was not registered")
	}
	if got := raw.(*upstreamRoute).taskID; got != "42" {
		t.Fatalf("pinned route task id = %q, want 42", got)
	}
}

func TestFingerprintPinReportsRecorderOriginFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		err        error
		wantReport bool
	}{
		{name: "origin failure", err: errors.New("origin closed before response headers"), wantReport: true},
		{name: "client cancellation", err: fmt.Errorf("request stopped: %w", context.Canceled)},
		{name: "client deadline", err: fmt.Errorf("request stopped: %w", context.DeadlineExceeded)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan error, 1)
			id := uuid.New()
			tr := &Traffic{}
			tr.routes.Store(id, &upstreamRoute{bypassRewrites: true, reportOriginFailure: func(err error) { got <- err }})
			f := &mproxy.Flow{ConnContext: &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{Id: id}}}
			tr.rememberFingerprintFlow(f)

			(&sink{t: tr}).RequestError(f, tc.err)
			select {
			case err := <-got:
				if !tc.wantReport {
					t.Fatalf("reported client-side cancellation as origin failure: %v", err)
				}
				if !errors.Is(err, tc.err) {
					t.Fatalf("reported origin failure = %v, want %v", err, tc.err)
				}
			default:
				if tc.wantReport {
					t.Fatal("fingerprint pin did not report recorder origin failure")
				}
			}
		})
	}
}

func TestFingerprintStreamFailureClosesDownstream(t *testing.T) {
	want := errors.New("origin body failed")
	reported := make(chan error, 1)
	downstream, client := net.Pipe()
	defer client.Close()

	f := &mproxy.Flow{
		Id: uuid.New(),
		ConnContext: &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{
			Conn: downstream,
		}},
	}
	tr := &Traffic{}
	tr.fingerprintFlows.Store(keyOf(f), &upstreamRoute{reportOriginFailure: func(err error) {
		reported <- err
	}})
	r := &fingerprintResponseReader{s: &sink{t: tr}, f: f}
	r.fail(want)

	select {
	case got := <-reported:
		if !errors.Is(got, want) {
			t.Fatalf("reported origin failure = %v, want %v", got, want)
		}
	default:
		t.Fatal("stream failure was not reported")
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("downstream remained open after stream failure: %v", err)
	}
}
