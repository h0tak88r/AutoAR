package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/wire"
)

// RawHTTP and RaceHTTP dial past the recording proxy, which checks what every other
// request deletes, adds what the program demands of each one and keeps the rate. With
// the scope guard on it is asked for the same before one of them sends anything.
type guardedWire struct{ actool.CoreTool }

func (t guardedWire) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if g := networkGuard.Load(); g != nil {
		checked, err := g.checkWire(ctx, t.Name(), in)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		in = checked
	}
	return t.CoreTool.Call(ctx, in, tc)
}

// wireAsk is one request of a call and how often the call sends it.
type wireAsk struct {
	in    *rawHTTPInput
	times int
	host  string // the Host header the tool writes over its own, or ""
}

// checkWire asks Send for every request of a call and returns the input with the
// headers Send put on them.
func (g *NetworkGuard) checkWire(ctx context.Context, tool string, raw json.RawMessage) (json.RawMessage, error) {
	var asks []wireAsk
	var call any
	origin := ""
	if tool == "RaceHTTP" {
		in := &raceHTTPInput{}
		if err := json.Unmarshal(raw, in); err != nil {
			return nil, fmt.Errorf("invalid %s input: %w", tool, err)
		}
		call = in
		rounds := max(in.Rounds, 1)
		for i := range in.Requests {
			asks = append(asks, wireAsk{in: &in.Requests[i], times: rounds})
		}
		if in.Single != nil {
			asks = append(asks, wireAsk{in: in.Single, times: cmp.Or(in.Count, 2) * rounds}) // the tool's default
		}
		if in.BetweenRounds != nil {
			asks = append(asks, wireAsk{in: in.BetweenRounds, times: rounds - 1})
		}
	} else {
		in := &rawHTTPInput{}
		if err := json.Unmarshal(raw, in); err != nil {
			return nil, fmt.Errorf("invalid %s input: %w", tool, err)
		}
		call = in
		// Which mode a call has is decided as in the tool, which ignores one that holds
		// empty fields only. What it would refuse is refused here, never let through.
		switch p, w := in.DesyncProbe, in.WAFDifferential; {
		case !p.isPlaceholder():
			if p.Carrier == nil || p.Smuggled == nil || p.Follower == nil {
				return nil, errors.New("RawHTTP desync_probe requires carrier, smuggled and follower")
			}
			n := len(p.Variants)
			if n == 0 {
				n = len(wire.DefaultDesyncVariants)
			}
			origin = p.Carrier.URL
			asks = append(asks, wireAsk{in: p.Carrier, times: n}, wireAsk{in: p.Smuggled, times: n, host: strings.TrimSpace(p.SmuggledHost)},
				wireAsk{in: p.Follower, times: n + 1})
		case !w.isPlaceholder():
			if w.BenignBaseline == nil || w.BlockedProbe == nil {
				return nil, errors.New("RawHTTP waf_differential requires benign_baseline and blocked_probe")
			}
			variants, err := wire.CompileWAFDifferential(wire.WAFDifferentialRequest{
				BenignBaseline: w.BenignBaseline.toRequest(), BlockedProbe: w.BlockedProbe.toRequest(), Variants: w.Variants})
			if err != nil {
				return nil, err
			}
			asks = append(asks, wireAsk{in: w.BenignBaseline}, wireAsk{in: w.BlockedProbe})
			// The tool makes the variants of the blocked probe, with the headers it got here.
			for _, v := range variants {
				asks = append(asks, wireAsk{in: &rawHTTPInput{URL: v.Request.URL, RawWire: string(v.Wire)}})
			}
		case rawHTTPRequestsActive(in.Requests):
			for i := range in.Requests {
				asks = append(asks, wireAsk{in: &in.Requests[i]})
			}
		default:
			asks = append(asks, wireAsk{in: in})
		}
	}
	total := 0
	for i := range asks {
		asks[i].times = max(asks[i].times, 1)
		total += asks[i].times
	}
	if total > wire.MaxRaceTotalRequests {
		return nil, fmt.Errorf("%s: one call may send %d requests, these are %d", tool, wire.MaxRaceTotalRequests, total)
	}
	for _, a := range asks {
		if err := g.askWire(ctx, a, origin, total); err != nil {
			return nil, err
		}
	}
	return json.Marshal(call)
}

// askGuard asks for one request that AuthMatrix or a probe tool is about to send, and puts
// the headers on it that Send adds. An answer with an Error means: send nothing.
func (s *authMatrixSender) askGuard(req *wire.RawHTTPRequest) authMatrixAnswer {
	g := networkGuard.Load()
	if g == nil {
		return authMatrixAnswer{}
	}
	in := &rawHTTPInput{Method: req.Method, URL: req.URL, Headers: req.Headers, Body: string(req.Body)}
	if err := g.askWire(s.ctx, wireAsk{in: in, times: 1}, "", 1); err != nil {
		if s.ctx.Err() != nil {
			s.stopped = "time_or_cancel"
		} else if said, ok := s.ctx.Value(guardSaidKey{}).(*guardSaid); ok {
			said.add(err.Error())
		}
		return authMatrixAnswer{Error: "refused_by_guard"}
	}
	req.Headers = in.Headers
	return authMatrixAnswer{}
}

// guardRefuses asks for one more request of a call that guardedWire let through, such as the
// repetition with a renewed session.
func guardRefuses(ctx context.Context, req *wire.RawHTTPRequest) bool {
	return (&authMatrixSender{ctx: ctx, tool: "RawHTTP"}).askGuard(req).Error != ""
}

// guardedProbe is AuthMatrix or a probe tool with what the guard said about the requests it
// refused: the tool itself answers "refused_by_guard" alone, and an agent has to know
// whether to read the object first, to wait or to leave the host.
type guardedProbe struct{ actool.CoreTool }

func (t guardedProbe) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	said := &guardSaid{}
	res, err := t.CoreTool.Call(context.WithValue(ctx, guardSaidKey{}, said), in, tc)
	if len(said.why) > 0 {
		note := "[refused_by_guard]\n" + strings.Join(said.why, "\n")
		if said.more > 0 {
			note += fmt.Sprintf("\nand %d more", said.more)
		}
		res.Content = append(res.Content[:len(res.Content):len(res.Content)], actool.Text(note).Content...)
	}
	return res, err
}

type guardSaidKey struct{}

// guardSaid are the different refusals of one call, the first few of them. The tools send
// one request after the other.
type guardSaid struct {
	why  []string
	more int
}

func (g *guardSaid) add(why string) {
	switch {
	case slices.Contains(g.why, why):
	case len(g.why) == 5:
		g.more++
	default:
		g.why = append(g.why, why)
	}
}

func (g *NetworkGuard) askWire(ctx context.Context, a wireAsk, origin string, total int) error {
	req := a.in.toRequest()
	if strings.TrimSpace(req.URL) == "" {
		req.URL = origin
	}
	req.AllowArbitraryHost = true // Send decides on the host a request names
	head, body, _, err := req.BuildRequest()
	if err != nil {
		return err
	}
	for i, p := range wireRequestsIn(string(head) + string(body)) {
		if i == 0 && a.host != "" {
			p.header.Set("Host", a.host)
		}
		var sent http.Header
		for range a.times {
			sent = p.header.Clone()
			if err := g.Send(ctx, p.method, p.url(req.URL), sent, p.body, total); err != nil {
				return err
			}
		}
		if i == 0 {
			a.in.putHeaders(p.header, sent)
		}
	}
	return nil
}

// wireRequest is a request as a server reads it from raw bytes.
type wireRequest struct {
	method, target string
	header         http.Header
	body           []byte
}

var wireRequestLine = regexp.MustCompile(`(?m)^[!-~]+[ \t]+[!-~]+[ \t]+HTTP/[0-9.]+[ \t]*\r?$`)

// wireRequestsIn returns the request raw starts with, and those hidden in its body: a
// smuggled request is a request too.
func wireRequestsIn(raw string) []wireRequest {
	starts := []int{0}
	for _, m := range wireRequestLine.FindAllStringIndex(raw, -1) {
		if m[0] > 0 {
			starts = append(starts, m[0])
		}
	}
	var out []wireRequest
	for i, start := range starts {
		end := len(raw)
		if i+1 < len(starts) {
			end = starts[i+1]
		}
		line, rest, _ := strings.Cut(raw[start:end], "\n")
		r := wireRequest{header: http.Header{}}
		if f := strings.Fields(line); len(f) > 0 {
			r.method = f[0]
			if len(f) > 1 {
				r.target = f[1]
			}
		}
		for rest != "" {
			line, rest, _ = strings.Cut(rest, "\n")
			if line = strings.TrimRight(line, "\r"); line == "" {
				break
			}
			if name, value, ok := strings.Cut(line, ":"); ok {
				r.header.Add(strings.TrimSpace(name), strings.TrimSpace(value))
			}
		}
		r.body = []byte(rest)
		if strings.Contains(strings.ToLower(strings.Join(r.header["Transfer-Encoding"], ",")), "chunked") {
			if b, _ := io.ReadAll(httputil.NewChunkedReader(strings.NewReader(rest))); len(b) > 0 {
				r.body = b
			}
		}
		out = append(out, r)
	}
	return out
}

// url is the address of the request on the host of origin. A target with a host of its
// own names that one, as a Host header does.
func (r wireRequest) url(origin string) string {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil {
		return origin
	}
	t, err := url.Parse(r.target)
	if strings.HasPrefix(r.target, "//") {
		t, err = url.ParseRequestURI(r.target) // a path with two slashes, no other server
	}
	switch {
	case err != nil:
		t = &url.URL{Path: r.target}
	case t.IsAbs() && t.Host != "":
		r.header.Set("Host", t.Host)
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: t.Path, RawPath: t.RawPath, RawQuery: t.RawQuery}).String()
}

// putHeaders writes on the request what Send changed: before is what it was given.
func (in *rawHTTPInput) putHeaders(before, after http.Header) {
	for _, name := range slices.Sorted(maps.Keys(after)) {
		if slices.Equal(before[name], after[name]) {
			continue
		}
		value := after.Get(name)
		same := func(n string) bool { return strings.EqualFold(strings.TrimSpace(n), name) }
		if in.RawWire == "" {
			in.Headers = append(slices.DeleteFunc(in.Headers, func(h wire.Header) bool { return same(h.Name) }), wire.Header{Name: name, Value: value})
			continue
		}
		first, rest, ok := strings.Cut(in.RawWire, "\n")
		if !ok {
			continue // not even a whole request line
		}
		end := "\n"
		if strings.HasSuffix(first, "\r") {
			end = "\r\n"
		}
		head := first + "\n" + name + ": " + value + end
		for rest != "" {
			line, after, _ := strings.Cut(rest, "\n")
			if strings.TrimRight(line, "\r") == "" {
				break
			}
			if n, _, _ := strings.Cut(line, ":"); !same(n) {
				head += rest[:len(rest)-len(after)]
			}
			rest = after
		}
		in.RawWire = head + rest
	}
}
