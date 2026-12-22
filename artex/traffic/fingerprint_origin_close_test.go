package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func fingerprintFlowForTest(t *testing.T, tr *Traffic, ctx context.Context) (*mproxy.Flow, *error) {
	t.Helper()
	var reported error
	route := &upstreamRoute{bypassRewrites: true, reportOriginFailure: func(err error) { reported = err }}
	f := &mproxy.Flow{Id: uuid.New(), ConnContext: &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{Id: uuid.New()}}}
	tr.routes.Store(f.ConnContext.ClientConn.Id, route)
	tr.fingerprintFlows.Store(keyOf(f), route)
	tr.fingerprintReqs.Store(f.ConnContext.ClientConn.Id, ctx)
	return f, &reported
}

func TestFingerprintOriginCloseIsReportedAsOriginFailure(t *testing.T) {
	tr := &Traffic{}
	f, reported := fingerprintFlowForTest(t, tr, context.Background())
	(&sink{t: tr}).ServerDisconnected(f.ConnContext)
	tr.reportFingerprintOriginFailure(f, fmt.Errorf("Get %q: %w", "http://127.0.0.1:1/", context.Canceled))
	if !errors.Is(*reported, io.ErrUnexpectedEOF) {
		t.Fatalf("reported origin failure = %v, want the origin close", *reported)
	}
}

func TestFingerprintClientCancelIsNotReported(t *testing.T) {
	tr := &Traffic{}
	ctx, cancel := context.WithCancel(context.Background())
	f, reported := fingerprintFlowForTest(t, tr, ctx)
	cancel()
	(&sink{t: tr}).ServerDisconnected(f.ConnContext)
	tr.reportFingerprintOriginFailure(f, fmt.Errorf("Get %q: %w", "http://127.0.0.1:1/", context.Canceled))
	if *reported != nil {
		t.Fatalf("a request the client canceled was reported as an origin failure: %v", *reported)
	}
}

func TestFingerprintOriginCloseIsForgottenWithTheConnection(t *testing.T) {
	tr := &Traffic{}
	f, reported := fingerprintFlowForTest(t, tr, context.Background())
	(&sink{t: tr}).ServerDisconnected(f.ConnContext)
	tr.connClosed(f.ConnContext.ClientConn)
	tr.fingerprintFlows.Store(keyOf(f), &upstreamRoute{bypassRewrites: true, reportOriginFailure: func(err error) { *reported = err }})
	tr.reportFingerprintOriginFailure(f, context.Canceled)
	if *reported != nil {
		t.Fatalf("an origin close outlived its client connection: %v", *reported)
	}
}
