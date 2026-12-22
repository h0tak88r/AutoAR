package traffic

import (
	"sync"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// lastAnswer keeps a client connected until it has the last answer. When a server
// closes after an answer without a body, a redirect for example, the library ends
// the TLS connection of the client too, unless it already knows that this answer
// is the last one. It often learns that a moment too late, and the client sees a
// closed connection instead of the answer.
type lastAnswer struct {
	mproxy.BaseAddon
	open sync.Map // ClientConn.Id -> chan struct{}, closed once the answer or an error is known
}

// lastAnswerWait bounds the wait for an answer that does not come.
const lastAnswerWait = time.Second

func (a *lastAnswer) Requestheaders(f *mproxy.Flow) {
	if c := flowClientConn(f); c != nil {
		a.open.Store(c.Id, make(chan struct{}))
	}
}

func (a *lastAnswer) Responseheaders(f *mproxy.Flow) { a.known(f) }

func (a *lastAnswer) RequestError(f *mproxy.Flow, _ error) { a.known(f) }

func (a *lastAnswer) known(f *mproxy.Flow) {
	if c := flowClientConn(f); c != nil {
		if ch, ok := a.open.LoadAndDelete(c.Id); ok {
			close(ch.(chan struct{}))
		}
	}
}

// ServerDisconnected runs before the library decides on the client's connection.
func (a *lastAnswer) ServerDisconnected(cc *mproxy.ConnContext) {
	if cc == nil || cc.ClientConn == nil || !cc.ClientConn.Tls {
		return
	}
	if ch, ok := a.open.Load(cc.ClientConn.Id); ok {
		select {
		case <-ch.(chan struct{}):
		case <-time.After(lastAnswerWait):
		}
	}
}

func (a *lastAnswer) ClientDisconnected(c *mproxy.ClientConn) { a.open.Delete(c.Id) }
