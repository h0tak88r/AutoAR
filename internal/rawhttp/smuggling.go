package rawhttp

import (
	"context"
	"time"
)

// Request-smuggling detection probes.
//
// Each probe is a POST whose framing deliberately disagrees with itself so that
// a front-end and a back-end that resolve the message length differently will
// desynchronize. Detection here is differential and timing-based (the classic,
// safe PortSwigger method): a probe that makes the back-end wait for bytes that
// never arrive hangs, so a probe response that times out while the baseline
// returns promptly is the tell. These probes do not smuggle a second victim
// request — they only reveal that desync is possible, which a human then
// confirms. Nothing here is evasion or load generation.

// smuggleTimingThreshold is how much slower than the baseline a (non-timed-out)
// probe must be before it is flagged as suspicious on timing alone.
const smuggleTimingThreshold = 4 * time.Second

// Probe is one compiled smuggling probe.
type Probe struct {
	Name        string
	Class       string // CL.TE | TE.CL | obf-TE | dual-CL | baseline
	Description string
	Signal      string // what a deviation from baseline indicates
	Request     *RawRequest
}

// baselineProbe is a well-formed POST with honest Content-Length framing; every
// other probe is compared against it.
func baselineProbe(host, target string) Probe {
	body := []byte("x=1")
	return Probe{
		Name:        "baseline",
		Class:       "baseline",
		Description: "well-formed POST with a single honest Content-Length",
		Signal:      "reference response for the differential",
		Request: &RawRequest{
			Method: "POST", Target: target,
			Headers: []Header{
				{Name: "Host", Value: host},
				{Name: "Content-Type", Value: "application/x-www-form-urlencoded"},
				{Name: "Content-Length", Value: "3"},
				{Name: "Connection", Value: "close"},
			},
			Body: body,
		},
	}
}

// SmugglingProbes returns the baseline followed by the variant probes, each
// built for the given host and request-target.
func SmugglingProbes(host, target string) []Probe {
	if target == "" {
		target = "/"
	}
	probes := []Probe{baselineProbe(host, target)}

	// CL.TE: front-end honors Content-Length, back-end honors Transfer-Encoding.
	// Content-Length:4 forwards only "1\r\nA"; a back-end reading chunked then
	// waits for the next chunk that never comes.
	probes = append(probes, Probe{
		Name:        "cl.te",
		Class:       "CL.TE",
		Description: "Content-Length + Transfer-Encoding: chunked; CL truncates what the chunked back-end sees",
		Signal:      "probe hangs / times out while baseline is prompt => front-end=CL, back-end=TE desync",
		Request: &RawRequest{
			Method: "POST", Target: target,
			Headers: []Header{
				{Name: "Host", Value: host},
				{Name: "Content-Length", Value: "4"},
				{Name: "Transfer-Encoding", Value: "chunked"},
				{Name: "Connection", Value: "close"},
			},
			Body: []byte("1\r\nA\r\nX"),
		},
	})

	// TE.CL: front-end honors Transfer-Encoding, back-end honors Content-Length.
	// The chunked body terminates at "0\r\n\r\n" for the front-end, but the
	// back-end's Content-Length:6 waits for more bytes.
	probes = append(probes, Probe{
		Name:        "te.cl",
		Class:       "TE.CL",
		Description: "Transfer-Encoding: chunked + Content-Length; chunked ends early but CL back-end waits",
		Signal:      "probe hangs / times out while baseline is prompt => front-end=TE, back-end=CL desync",
		Request: &RawRequest{
			Method: "POST", Target: target,
			Headers: []Header{
				{Name: "Host", Value: host},
				{Name: "Transfer-Encoding", Value: "chunked"},
				{Name: "Content-Length", Value: "6"},
				{Name: "Connection", Value: "close"},
			},
			Body: []byte("0\r\n\r\nX"),
		},
	})

	// Obfuscated Transfer-Encoding: a line one component treats as a valid TE
	// header and the other ignores. Raw lines carry byte oddities the Name/Value
	// form cannot.
	obf := []struct {
		name, line, desc string
	}{
		{"obf-te-space-before-colon", "Transfer-Encoding : chunked", "space before the colon"},
		{"obf-te-tab", "Transfer-Encoding:\tchunked", "tab instead of space after the colon"},
		{"obf-te-leading-value-space", "Transfer-Encoding:  chunked", "doubled leading space in the value"},
		{"obf-te-suffixed", "Transfer-Encoding: chunked\r\nTransfer-Encoding: x", "a second, bogus Transfer-Encoding header"},
	}
	for _, o := range obf {
		probes = append(probes, Probe{
			Name:        o.name,
			Class:       "obf-TE",
			Description: "obfuscated Transfer-Encoding (" + o.desc + ")",
			Signal:      "probe deviates from baseline => one hop parsed the obfuscated TE and the other did not",
			Request: &RawRequest{
				Method: "POST", Target: target,
				Headers: []Header{
					{Name: "Host", Value: host},
					{Name: "Content-Length", Value: "4"},
					{Raw: o.line},
					{Name: "Connection", Value: "close"},
				},
				Body: []byte("1\r\nA\r\nX"),
			},
		})
	}

	// Dual Content-Length: two conflicting Content-Length headers. RFC 7230
	// requires rejection; a hop that instead picks one desyncs against a hop
	// that picks the other.
	probes = append(probes, Probe{
		Name:        "dual-cl",
		Class:       "dual-CL",
		Description: "two conflicting Content-Length headers",
		Signal:      "probe deviates from baseline => hops disagree on which Content-Length wins",
		Request: &RawRequest{
			Method: "POST", Target: target,
			Headers: []Header{
				{Name: "Host", Value: host},
				{Name: "Content-Length", Value: "6"},
				{Name: "Content-Length", Value: "5"},
				{Name: "Connection", Value: "close"},
			},
			Body: []byte("12345"),
		},
	})

	return probes
}

// Outcome is the measured result of sending one probe.
type Outcome struct {
	StatusCode int    `json:"status_code"`
	BodyLen    int    `json:"body_len"`
	HeaderCnt  int    `json:"header_count"`
	ElapsedMs  int64  `json:"elapsed_ms"`
	TimedOut   bool   `json:"timed_out"`
	Err        string `json:"error,omitempty"`
}

func outcomeOf(resp *RawResponse, err error) Outcome {
	if resp == nil {
		o := Outcome{}
		if err != nil {
			o.Err = err.Error()
		}
		return o
	}
	return Outcome{
		StatusCode: resp.StatusCode,
		BodyLen:    len(resp.Body),
		HeaderCnt:  len(resp.Headers),
		ElapsedMs:  resp.Elapsed.Milliseconds(),
		TimedOut:   resp.TimedOut,
		Err:        resp.Err,
	}
}

// Deviation is one probe compared against the baseline.
type Deviation struct {
	Probe       string   `json:"probe"`
	Class       string   `json:"class"`
	Description string   `json:"description"`
	Signal      string   `json:"signal"`
	Baseline    Outcome  `json:"baseline"`
	Variant     Outcome  `json:"variant"`
	StatusDelta int      `json:"status_delta"`
	LenDelta    int      `json:"len_delta"`
	TimeDeltaMs int64    `json:"time_delta_ms"`
	Suspicious  bool     `json:"suspicious"`
	Reasons     []string `json:"reasons,omitempty"`
}

// SmugglingReport is the full differential across every probe.
type SmugglingReport struct {
	Host            string      `json:"host"`
	Target          string      `json:"target"`
	Baseline        Outcome     `json:"baseline"`
	Deviations      []Deviation `json:"deviations"`
	SuspiciousCount int         `json:"suspicious_count"`
	Note            string      `json:"note"`
}

// RunSmugglingProbes sends the baseline once, then every variant, and returns
// the differential report. Each send is a fresh connection.
func (c *Client) RunSmugglingProbes(ctx context.Context) (*SmugglingReport, error) {
	probes := SmugglingProbes(c.host, c.defaultPath)
	if len(probes) == 0 {
		return nil, nil
	}
	baseResp, baseErr := c.Send(ctx, probes[0].Request)
	base := outcomeOf(baseResp, baseErr)

	report := &SmugglingReport{
		Host:     c.host,
		Target:   c.defaultPath,
		Baseline: base,
		Note:     "timing/differential detection only; a flagged probe indicates a possible desync to confirm by hand, not a proven smuggle",
	}
	for _, p := range probes[1:] {
		resp, err := c.Send(ctx, p.Request)
		v := outcomeOf(resp, err)
		dev := compareOutcome(p, base, v)
		if dev.Suspicious {
			report.SuspiciousCount++
		}
		report.Deviations = append(report.Deviations, dev)
	}
	return report, nil
}

// compareOutcome builds a Deviation and decides whether the variant is
// suspicious. A hang that the baseline did not exhibit is the strongest tell;
// a large positive time delta or a differing status/length is weaker corroboration.
func compareOutcome(p Probe, base, variant Outcome) Deviation {
	dev := Deviation{
		Probe:       p.Name,
		Class:       p.Class,
		Description: p.Description,
		Signal:      p.Signal,
		Baseline:    base,
		Variant:     variant,
		StatusDelta: variant.StatusCode - base.StatusCode,
		LenDelta:    variant.BodyLen - base.BodyLen,
		TimeDeltaMs: variant.ElapsedMs - base.ElapsedMs,
	}
	if variant.TimedOut && !base.TimedOut {
		dev.Suspicious = true
		dev.Reasons = append(dev.Reasons, "variant timed out while baseline responded (back-end waiting for bytes => desync)")
	}
	if !variant.TimedOut && !base.TimedOut && dev.TimeDeltaMs >= smuggleTimingThreshold.Milliseconds() {
		dev.Suspicious = true
		dev.Reasons = append(dev.Reasons, "variant far slower than baseline")
	}
	if base.StatusCode != 0 && variant.StatusCode != 0 && variant.StatusCode != base.StatusCode {
		dev.Reasons = append(dev.Reasons, "status differs from baseline")
	}
	return dev
}
