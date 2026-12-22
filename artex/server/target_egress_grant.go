package server

import (
	"database/sql"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// egressGrantErrorLabel is what the decide response shows when the operator
// asked to grant egress and the write failed. The decision rolls back with
// the grant, so the request stays pending. The raw error stays in the log.
const egressGrantErrorLabel = "The approval was not saved because the egress grant could not be written."

const egressGrantReason = "target-gate approval"

type egressScopeEntry struct {
	kind  string
	value string
}

// egressScopeFromTarget is the task scope a pinned target approval may grant.
// A hostname is an exact host. A subdomain or root_domain row would be read
// back as a suffix, so approving a.example.test would also allow names under
// it. PinnedIPs is only the address list the request displayed before the
// click. An address is a single host, the same form an operator scope row uses.
func egressScopeFromTarget(t db.InterceptTarget) []egressScopeEntry {
	if t.Outcome != "pinned" {
		return nil
	}
	var out []egressScopeEntry
	seen := map[string]bool{}
	add := func(kind, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		key := kind + "\x00" + value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, egressScopeEntry{kind: kind, value: value})
	}
	addTarget := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			add("cidr", pfx.Masked().String())
			return
		}
		if ip := net.ParseIP(raw); ip != nil {
			add("ip", ip.String())
			return
		}
		add("exact_host", raw)
	}
	addTarget(t.Host)
	for _, raw := range t.PinnedIPs {
		addTarget(raw)
	}
	return out
}

// grantPinnedTarget writes the egress rows for one pinned target on the same
// transaction that settles the approval. The host is the one the pin stored,
// never a host from the decide body. The status update commits only after this
// returns, so a worker that polls the row cannot pass the gate first.
func (s *Server) grantPinnedTarget(tx *sql.Tx, taskID int64, target db.InterceptTarget) ([]string, error) {
	if taskID <= 0 {
		err := fmt.Errorf("egress grant: target approval is not tied to a task")
		log.Printf("%v", err)
		return nil, err
	}
	as := s.m.Assets()
	if as == nil {
		err := fmt.Errorf("egress grant: asset store not enabled")
		log.Printf("%v", err)
		return nil, err
	}
	as = as.WithTx(tx)
	if agent.NetworkGuarded() {
		// The scope guard follows the name itself. A row for each address its DNS gave
		// would open a private one, on every port, to every command of the hunt.
		target.PinnedIPs = nil
	}
	var granted []string
	seen := map[string]bool{}
	for _, entry := range egressScopeFromTarget(target) {
		key := entry.kind + "\x00" + entry.value
		if seen[key] {
			continue
		}
		seen[key] = true
		if _, err := as.AddOperatorScope(taskID, entry.kind, entry.value, egressGrantReason); err != nil {
			log.Printf("egress grant %s %s: %v", entry.kind, entry.value, err)
			return nil, err
		}
		granted = append(granted, entry.value)
	}
	if len(granted) == 0 {
		err := fmt.Errorf("egress grant: the approval pinned nothing that can be granted")
		log.Printf("%v", err)
		return nil, err
	}
	return granted, nil
}

func egressGrantFields(granted []string, err error) ([]string, string) {
	if granted == nil {
		granted = []string{}
	}
	if err != nil {
		return granted, egressGrantErrorLabel
	}
	return granted, ""
}

func applyEgressGrant(resp map[string]any, granted []string, err error) {
	granted, label := egressGrantFields(granted, err)
	resp["egress_granted"] = granted
	if label != "" {
		resp["egress_error"] = label
	}
}
