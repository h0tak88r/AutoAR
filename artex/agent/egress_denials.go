package agent

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// EgressDeniedHost is one destination the sandbox egress proxy refused, as the
// host derives it from the task's egress audit log: the host's most recent
// decision was a deny. Approved reports whether the operator-approved scope
// covers the host now, which means the denial predates the approval (or is a
// hard deny of the resolved address) and the host must be tried again.
type EgressDeniedHost struct {
	Host     string
	Port     int    `json:"port,omitempty"`
	LastDeny string // RFC 3339 time of the most recent refusal
	Approved bool
	// Unresolved: the host is in scope but the proxy's DNS lookup found no
	// address (decision resolve_failed), so there is nothing to connect to.
	Unresolved bool
}

// SetEgressDenials wires the source of the egress denials shown to the planner
// each round. nil (the default) shows nothing.
func (p *Planner) SetEgressDenials(fn func(taskID int64) []EgressDeniedHost) { p.egressDenials = fn }

// egressDenialsField is the envelope field of the denied host lines: the host
// names come from commands a worker ran, so they are data.
const egressDenialsField = "egress_denials"

const plannerMaxEgressDenials = 15

func (p *Planner) egressDenialsBlock(taskID int64, env dataEnvelope) string {
	if p == nil || p.egressDenials == nil || taskID <= 0 {
		return ""
	}
	return renderEgressDenials(p.egressDenials(taskID), env)
}

// EgressDenialHost returns the host of an egress audit record in the form the
// planner block shows (lower case, no trailing dot, no brackets), and false
// when it is not a host. The sandbox proxy logs the destination as the worker
// sent it (a SOCKS5 domain is arbitrary bytes, an HTTP Host almost so) and the
// planner reads the block line by line, with the state of each host as the
// first word: only an IP literal or a DNS name (letters, digits, '-' and '_'
// in dot-separated labels) is kept, so no record can add a line or a word of
// its own, such as an approved_now line for an address of its choice.
func EgressDenialHost(raw string) (string, bool) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if len(h) >= 2 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return h, ip.Zone() == ""
	}
	if h == "" || len(h) > 253 {
		return "", false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", false
			}
		}
	}
	return h, true
}

// renderEgressDenials tells the planner which hosts the sandbox proxy refused
// and which of them the operator has approved since, so a refusal recorded
// before an approval is retried instead of being reported as an unreachable
// target. Approved hosts come first.
func renderEgressDenials(hosts []EgressDeniedHost, env dataEnvelope) string {
	if len(hosts) == 0 {
		return ""
	}
	var approved, pending, unresolved []EgressDeniedHost
	for _, h := range hosts {
		// One host, one line: a host that is not a host name is not shown,
		// and a time that is not one is not repeated.
		host, ok := EgressDenialHost(h.Host)
		if !ok {
			continue
		}
		h.Host = host
		if _, err := time.Parse(time.RFC3339, h.LastDeny); err != nil {
			h.LastDeny = "unknown"
		}
		if h.Unresolved {
			unresolved = append(unresolved, h)
		} else if h.Approved {
			approved = append(approved, h)
		} else {
			pending = append(pending, h)
		}
	}
	ordered := append(append(approved, unresolved...), pending...)
	if len(ordered) == 0 {
		return ""
	}
	more := 0
	if len(ordered) > plannerMaxEgressDenials {
		more = len(ordered) - plannerMaxEgressDenials
		ordered = ordered[:plannerMaxEgressDenials]
	}
	lines := make([]string, 0, len(ordered)+1)
	for _, h := range ordered {
		state := "not_approved"
		switch {
		case h.Unresolved:
			state = "no_dns_address"
		case h.Approved:
			state = "approved_now"
		}
		dest := h.Host
		if h.Port > 0 && h.Port <= 65535 {
			if strings.Contains(h.Host, ":") {
				dest = fmt.Sprintf("[%s]:%d", h.Host, h.Port)
			} else {
				dest = fmt.Sprintf("%s:%d", h.Host, h.Port)
			}
		}
		lines = append(lines, fmt.Sprintf("%s %s last_deny=%s", state, dest, h.LastDeny))
	}
	if more > 0 {
		lines = append(lines, fmt.Sprintf("(+%d more)", more))
	}
	var b strings.Builder
	b.WriteString("\n\n[Sandbox egress denials (code-owned)]: the sandbox egress proxy refused the last connection attempt to each host below. A scope refusal (HTTP 403, curl \"CONNECT tunnel failed, response 403\") only means the host was outside the operator-approved scope at that moment: it is not evidence that the host is down, unresolvable or unreachable. ")
	if len(approved) > 0 {
		b.WriteString("Hosts marked approved_now are inside the approved scope now: dispatch work that connects to them again before judging any goal on them, and never record them as unreachable or blocked on the strength of the earlier refusal. ")
	}
	if len(unresolved) > 0 {
		b.WriteString("Hosts marked no_dns_address are in scope, but the proxy's DNS lookup found no address for them (HTTP 502): the name has no public A/AAAA record right now, so do not retry them in a loop; record that fact and work on hosts that resolve. ")
	}
	if len(pending) > 0 {
		b.WriteString("Hosts marked not_approved stay refused until an operator approves them: do independent work meanwhile and do not conclude they are down. ")
	}
	b.WriteString(sandboxDNSNote + "\n")
	b.WriteString(env.wrap(egressDenialsField, strings.Join(lines, "\n")))
	return b.String()
}
