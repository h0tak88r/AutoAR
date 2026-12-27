package traffic

import (
	"fmt"
	"regexp"
	"strings"
)

// Which exchanges a command recorded. Without it an agent has to search the recorded traffic
// for the request it just sent, to read it whole or to name it as evidence.

const (
	ownListed   = 10
	ownPathSize = 120
	ownHead     = "[recorded requests of this command: id for traffic_get, method, path, status]"
)

var ownNoteRe = regexp.MustCompile(`(?m)\n*` + regexp.QuoteMeta(ownHead) + `(?:\n\S+ \S+ \S[^\n]* \d+$)+(?:\nand \d+ more, the last is \S+$)?`)

// WithoutOwnRequests is the result of a command without them. They are new each time, so what
// compares two results to find a loop has to leave them out.
func WithoutOwnRequests(result string) string { return ownNoteRe.ReplaceAllString(result, "") }

type ownExchange struct {
	id, method, host, path string
	status                 int
}

// ownExchanges are those of one command: the first few, how many there are, and the last one.
type ownExchanges struct {
	first []ownExchange
	last  ownExchange
	count int
}

// TellOwnRequests makes the result of a command name the exchanges recorded for it.
func (g *BashLoopGuard) TellOwnRequests() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.tellOwn = true
	g.mu.Unlock()
}

// addOwn notes that the exchange id was recorded for an active call.
func (g *BashLoopGuard) addOwn(id, taskID, callToken string, rq requestView, status int) {
	if g == nil || id == "" || rq.url == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	call := g.calls[taskID][callToken]
	if call == nil || !g.tellOwn {
		return
	}
	x := ownExchange{id: id, method: rq.method, host: rq.url.Host, path: rq.url.RequestURI(), status: status}
	if call.own.count++; len(call.own.first) < ownListed {
		call.own.first = append(call.own.first, x)
	}
	call.own.last = x
}

// note is what the result of the command says about them, "" when there are none.
func (o ownExchanges) note() string {
	if o.count == 0 {
		return ""
	}
	hosts := map[string]bool{}
	for _, x := range o.first {
		hosts[x.host] = true
	}
	var b strings.Builder
	b.WriteString(ownHead)
	for _, x := range o.first {
		path := x.path
		if len(hosts) > 1 {
			path = x.host + path
		}
		if r := []rune(path); len(r) > ownPathSize {
			path = string(r[:ownPathSize]) + "…"
		}
		fmt.Fprintf(&b, "\n%s %s %s %d", x.id, x.method, path, x.status)
	}
	if more := o.count - len(o.first); more > 0 {
		fmt.Fprintf(&b, "\nand %d more, the last is %s", more, o.last.id)
	}
	return b.String()
}
