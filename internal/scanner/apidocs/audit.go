package apidocs

// The audit that somebody starts with addresses of their own (POST
// /scan/swagger). The automatic one in apidocs.go does the same with what
// nuclei finds, more narrowly: only on the host that the document is on.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

// MaxRequests is the most that one scan sends to test operations.
const MaxRequests = 5000

// Options say what to test.
type Options struct {
	URLs    []string                         // documents, or the pages that show them
	Changes bool                             // also send POST, PUT, PATCH and DELETE
	Scope   func(host string) string         // in, out, paused, or unknown for a host that no program lists
	Log     func(format string, args ...any) // for the log of the scan
	Done    func(Document)                   // hears of each document that has been tested
}

// Document is the result for one Swagger or OpenAPI document.
type Document struct {
	URL     string     `json:"url"`  // as given
	Spec    string     `json:"spec"` // where the document is
	Title   string     `json:"title,omitempty"`
	Version string     `json:"version,omitempty"`
	Base    string     `json:"base"`     // where the operations were sent
	Listed  int        `json:"listed"`   // operations in the document
	NotSent int        `json:"not_sent"` // those that change something
	Rows    []Endpoint `json:"-"`
}

// Open returns the operations that gave something without a login, the most
// telling first.
func (d Document) Open() []Endpoint {
	var out []Endpoint
	for rank := range len(Severities) {
		for _, r := range d.Rows {
			if r.Open && r.Severity() == Severities[rank] {
				out = append(out, r)
			}
		}
	}
	return out
}

// Severities of an open operation, highest first.
var Severities = []string{"high", "medium", "low", "info"}

// Severity grades an open operation by what was seen: a refusal that a header
// lifts, an operation that is open although its document asks for a login, an
// answer with private fields, or just an open one.
func (e Endpoint) Severity() string {
	switch {
	case e.Bypassed:
		return "high"
	case e.Login:
		return "medium"
	case e.Private:
		return "low"
	}
	return "info"
}

// Finding says in a few words what is wrong with an open operation.
func (e Endpoint) Finding() string {
	switch {
	case e.Bypassed:
		return "Login bypassed with a header (" + e.BypassVia + ")"
	case e.Login:
		return "Documented as needing a login, answers without one"
	case e.Private:
		return "Private-looking data without a login"
	}
	return "Answers without a login"
}

// Audit tests the documents one after the other. It returns an error only when
// not one of the addresses led to a document that could be tested.
func Audit(ctx context.Context, o Options) ([]Document, error) {
	return newAuditor(utils.NewPublicHTTPClientInsecureTLS(requestTimeout)).audit(ctx, o)
}

// AuditWith is Audit with a client that may go anywhere, for a test against a
// server on this machine.
func AuditWith(ctx context.Context, client *http.Client, o Options) ([]Document, error) {
	a := newAuditor(client)
	a.public, a.pause = func(string) error { return nil }, 0
	return a.audit(ctx, o)
}

func (a *auditor) audit(ctx context.Context, o Options) ([]Document, error) {
	a.logf, a.left, a.sample, a.wide = o.Log, MaxRequests, 2000, true
	refused := func(host string) bool {
		s := o.Scope(host)
		return s == "out" || s == "paused"
	}
	a.mayRead = func(host string) bool { return !refused(host) }

	var docs []Document
	var problems []string
	read := map[string]bool{}
	for _, raw := range o.URLs {
		if ctx.Err() != nil {
			break
		}
		given, err := url.Parse(raw)
		if err != nil {
			problems = append(problems, raw+": "+err.Error())
			continue
		}
		if refused(given.Hostname()) {
			a.logf("[WARN] %s is left out: its host is out of scope, or its program is paused", raw)
			problems = append(problems, raw+": its host is out of scope, or its program is paused")
			continue
		}
		root := utils.RootDomain(given.Hostname())
		a.mayAsk = func(host string) bool {
			return !refused(host) && (utils.RootDomain(host) == root || o.Scope(host) == "in")
		}
		a.logf("[INFO] Reading %s", raw)
		sources, err := a.discover(ctx, raw)
		if err != nil {
			a.logf("[WARN] %s: %v", raw, err)
			problems = append(problems, raw+": "+err.Error())
			continue
		}
		for _, src := range sources {
			if ctx.Err() != nil {
				break
			}
			if read[src.URL] {
				continue
			}
			read[src.URL] = true
			base, err := a.base(src.URL, src.Doc.Servers)
			if err != nil {
				a.logf("[WARN] %s is left out: %v", src.URL, err)
				problems = append(problems, src.URL+": "+err.Error())
				continue
			}
			ops, notSent := filterMethods(src.Doc.Paths, o.Changes)
			d := Document{URL: raw, Spec: src.URL, Title: src.Doc.Title, Version: src.Doc.Version, Base: base, Listed: len(src.Doc.Paths), NotSent: notSent}
			a.logf("[INFO] %s lists %d operation(s); testing %d at %s", src.URL, d.Listed, len(ops), base)
			if notSent > 0 {
				a.logf("[INFO] %d that can change data (POST, PUT, PATCH, DELETE) are not sent: the scan was started without them", notSent)
			}
			d.Rows = a.test(ctx, src.URL, base, ops)
			a.logf("[INFO] %s: %d answered, %d open without a login", src.URL, len(d.Rows), len(d.Open()))
			docs = append(docs, d)
			if o.Done != nil {
				o.Done(d)
			}
			if a.left <= 0 {
				a.logf("[WARN] Stopped after %d requests: the rest is not tested", MaxRequests)
				return docs, nil
			}
		}
	}
	if len(docs) == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if len(problems) == 0 {
			return nil, errors.New("no address was given")
		}
		return nil, fmt.Errorf("nothing could be tested: %s", strings.Join(problems, "; "))
	}
	return docs, ctx.Err()
}
