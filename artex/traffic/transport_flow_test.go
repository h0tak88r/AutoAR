package traffic

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestProxyTransportErrorsReachTransportObserverBeforeForget(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	s := tr.proxy.Addons[0].(*sink)
	got := make(chan Observed, 4)
	tr.AddTransportObserver(func(o Observed) { got <- o })

	cc := &mproxy.ClientConn{Id: uuid.New()}
	tr.routes.Store(cc.Id, &upstreamRoute{taskID: "42", chained: true})
	u, _ := url.Parse("https://app.example.test:8443/users/17?x=1")
	flow := &mproxy.Flow{
		Id:          uuid.New(),
		ConnContext: &mproxy.ConnContext{ClientConn: cc},
		Request:     &mproxy.Request{Method: http.MethodGet, URL: u, Header: http.Header{}},
	}
	s.Requestheaders(flow)
	s.RequestError(flow, errors.New("connection refused"))
	select {
	case o := <-got:
		if o.TaskID != "42" || o.Host != "app.example.test:8443" || o.Method != http.MethodGet ||
			o.Template != "/users/{id}" || o.Status != http.StatusBadGateway || !o.Transport || o.Source != "proxy" {
			t.Fatalf("RequestError observation = %+v", o)
		}
	default:
		t.Fatal("RequestError did not notify transport observers")
	}
	if _, leaked := tr.flowTasks.Load(keyOf(flow)); leaked {
		t.Fatal("RequestError leaked flowTasks")
	}

	// CONNECT failures never pass Requestheaders' rememberFlowTask, so they rely
	// on the live route attribution and must also report before forget.
	connFlow := &mproxy.Flow{
		Id:          uuid.New(),
		ConnContext: &mproxy.ConnContext{ClientConn: cc},
		Request:     &mproxy.Request{Method: http.MethodConnect, URL: &url.URL{Host: "app.example.test:8443"}, Header: http.Header{}},
	}
	s.HTTPConnectError(connFlow, errors.New("dial tcp: refused"))
	select {
	case o := <-got:
		if o.TaskID != "42" || o.Host != "app.example.test:8443" || o.Method != http.MethodConnect ||
			o.Status != http.StatusBadGateway || !o.Transport || o.Source != "proxy" {
			t.Fatalf("HTTPConnectError observation = %+v", o)
		}
	default:
		t.Fatal("HTTPConnectError did not notify transport observers")
	}
	if _, leaked := tr.flowTasks.Load(keyOf(connFlow)); leaked {
		t.Fatal("HTTPConnectError leaked flowTasks")
	}
}

type probeTransportTestNetAddr string

func (a probeTransportTestNetAddr) Network() string { return "tcp" }
func (a probeTransportTestNetAddr) String() string  { return string(a) }

type probeTransportRemoteConn struct {
	net.Conn
	remote net.Addr
}

func (c probeTransportRemoteConn) RemoteAddr() net.Addr { return c.remote }

func TestProxyTransportErrorsFilterClientIOAndReport407(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	s := tr.proxy.Addons[0].(*sink)
	got := make(chan Observed, 4)
	tr.AddTransportObserver(func(o Observed) { got <- o })

	clientAddr := probeTransportTestNetAddr("127.0.0.1:51000")
	cc := &mproxy.ClientConn{Id: uuid.New(), Conn: probeTransportRemoteConn{remote: clientAddr}}
	tr.routes.Store(cc.Id, &upstreamRoute{taskID: "42", chained: true})
	u, _ := url.Parse("https://app.example.test:8443/users/17")
	newFlow := func(method string) *mproxy.Flow {
		return &mproxy.Flow{
			Id:          uuid.New(),
			ConnContext: &mproxy.ConnContext{ClientConn: cc},
			Request:     &mproxy.Request{Method: method, URL: u, Header: http.Header{}},
		}
	}

	// Client request-body read failure: not an upstream failure, but flowTasks is released.
	bodyFlow := newFlow(http.MethodPost)
	s.Requestheaders(bodyFlow)
	s.RequestError(bodyFlow, io.ErrUnexpectedEOF)
	select {
	case o := <-got:
		t.Fatalf("client request-body read failure reported: %+v", o)
	default:
	}
	if _, leaked := tr.flowTasks.Load(keyOf(bodyFlow)); leaked {
		t.Fatal("client body failure leaked flowTasks")
	}

	// Client-side write failure while sending 200 Connection Established: ignored.
	writeFlow := &mproxy.Flow{
		Id:          uuid.New(),
		ConnContext: &mproxy.ConnContext{ClientConn: cc},
		Request:     &mproxy.Request{Method: http.MethodConnect, URL: &url.URL{Host: "app.example.test:8443"}, Header: http.Header{}},
	}
	s.HTTPConnectError(writeFlow, &net.OpError{Op: "write", Net: "tcp", Addr: clientAddr, Err: errors.New("broken pipe")})
	select {
	case o := <-got:
		t.Fatalf("client CONNECT write failure reported: %+v", o)
	default:
	}

	// Upstream CONNECT write failure through the egress proxy has the same
	// net.OpError write shape but the proxy's address; it must be reported.
	upstreamFlow := &mproxy.Flow{
		Id:          uuid.New(),
		ConnContext: &mproxy.ConnContext{ClientConn: cc},
		Request:     &mproxy.Request{Method: http.MethodConnect, URL: &url.URL{Host: "app.example.test:8443"}, Header: http.Header{}},
	}
	s.HTTPConnectError(upstreamFlow, &net.OpError{Op: "write", Net: "tcp", Addr: probeTransportTestNetAddr("203.0.113.10:3128"), Err: errors.New("connection reset")})
	select {
	case o := <-got:
		if o.TaskID != "42" || o.Status != http.StatusBadGateway || !o.Transport || o.Source != "proxy" {
			t.Fatalf("upstream CONNECT write failure observation = %+v", o)
		}
	default:
		t.Fatal("upstream CONNECT write failure was dropped")
	}

	// An upstream read reset before response headers is an upstream failure, not a
	// client request-body read failure.
	upstreamReadFlow := newFlow(http.MethodGet)
	s.Requestheaders(upstreamReadFlow)
	s.RequestError(upstreamReadFlow, &net.OpError{Op: "read", Net: "tcp", Addr: probeTransportTestNetAddr("203.0.113.10:443"), Err: errors.New("connection reset")})
	select {
	case o := <-got:
		if o.TaskID != "42" || o.Status != http.StatusBadGateway || !o.Transport {
			t.Fatalf("upstream read failure observation = %+v", o)
		}
	default:
		t.Fatal("upstream read failure was dropped")
	}

	// A client request-body read error on a reused connection (ServerConn set)
	// still carries the client address and remains excluded.
	reusedFlow := &mproxy.Flow{
		Id:          uuid.New(),
		ConnContext: &mproxy.ConnContext{ClientConn: cc, ServerConn: &mproxy.ServerConn{}},
		Request:     &mproxy.Request{Method: http.MethodPost, URL: u, Header: http.Header{}},
	}
	s.Requestheaders(reusedFlow)
	s.RequestError(reusedFlow, &net.OpError{Op: "read", Net: "tcp", Addr: clientAddr, Err: errors.New("client reset")})
	select {
	case o := <-got:
		t.Fatalf("reused-connection client body read failure reported: %+v", o)
	default:
	}

	// Egress proxy authentication failure is reported with status 407.
	authFlow := newFlow(http.MethodGet)
	s.Requestheaders(authFlow)
	s.RequestError(authFlow, errors.New("Proxy Authentication Required"))
	select {
	case o := <-got:
		if o.TaskID != "42" || o.Status != http.StatusProxyAuthRequired || !o.Transport {
			t.Fatalf("407 observation = %+v", o)
		}
	default:
		t.Fatal("407 upstream failure was not reported")
	}
}
