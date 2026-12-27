package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// What a duplicate report added to the proof of the finding it repeats.
const (
	BetterProofTraffic   = "proof_traffic"   // the finding had no proof or verification exchange, it has one now
	BetterControlTraffic = "control_traffic" // the finding had no baseline exchange beside its proof, it has one now
)

// betterProofEvidenceRunes bounds the text one duplicate report can add.
const betterProofEvidenceRunes = 8000

var evidenceURLRe = regexp.MustCompile(`https?://[^\s"'<>)\]]+`)

// ImproveFindingProofTx compares the traffic bound to a finding before and
// after a duplicate report handed over its own, and returns what got better.
// When something did, the text of the report is appended to the evidence of the
// finding: what was there stays, first. The caller holds the evidence lock and
// the finding row, and has checked that the finding belongs to its task.
//
// Only bound exchanges count, never what the report says of itself. An exchange
// counts when it is new, has a response, is no callback acknowledgement and went
// to a host the finding already names (its assets, its earlier traffic, the URLs
// of its own text). A finding that was closed (dismissed, resolved or fixed)
// keeps its evidence as it is. The status, the verification state and the
// severity are never written here; the new bindings have already moved
// evidence_version, so an existing report shows as written on older evidence.
func ImproveFindingProofTx(ctx context.Context, tx *sql.Tx, findingID int64, before, after *FindingTraffic, evidence string) ([]string, error) {
	var status, vulnClass, summary, current string
	var nodeID sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT status,vulnclass,summary,evidence,node_id FROM findings WHERE id=$1 FOR UPDATE`, findingID).
		Scan(&status, &vulnClass, &summary, &current, &nodeID); err != nil {
		return nil, err
	}
	if FindingStatusInvalidatesGoal(status) || status == FindingFixed || status == FindingResolved {
		return nil, nil
	}
	hosts, err := findingHostsTx(ctx, tx, findingID, before, summary+"\n"+current)
	if err != nil {
		return nil, err
	}
	better, added := betterProof(before, after, IsCORSFinding(vulnClass), hosts)
	if len(better) == 0 {
		return nil, nil
	}
	merged := mergeBetterEvidence(current, evidence, added, time.Now().UTC())
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET evidence=$2 WHERE id=$1`, findingID, merged); err != nil {
		return nil, err
	}
	if nodeID.Valid {
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=jsonb_set(payload,'{evidence,poc}',to_jsonb($2::text))
			WHERE id=$1 AND jsonb_typeof(payload->'evidence')='object'`, nodeID.Int64, merged); err != nil {
			return nil, err
		}
	}
	return better, nil
}

// betterProof decides from the bindings alone. hosts holds the hosts the
// finding names; an entry with a leading dot covers its subdomains.
func betterProof(before, after *FindingTraffic, cors bool, hosts map[string]bool) ([]string, []FindingTrafficBinding) {
	hadProof, hadControl := false, false
	for _, b := range before.Bindings {
		if qualifyingProof(b, cors, hosts) {
			hadProof = true
		}
		if b.Role == "baseline" && answeredByHost(b.Snapshot, hosts) && !repeatsProof(b, after.Bindings, cors, hosts) {
			hadControl = true
		}
	}
	var better []string
	var added []FindingTrafficBinding
	if !hadProof {
		for _, b := range after.Bindings {
			if !qualifyingProof(b, cors, hosts) {
				continue
			}
			added = append(added, b)
		}
		if len(added) == 0 {
			return nil, nil // A control shows nothing beside a proof that does not count.
		}
		better = append(better, BetterProofTraffic)
	}
	if hadControl {
		return better, added
	}
	for _, b := range after.Bindings {
		if b.Role != "baseline" || !answeredByHost(b.Snapshot, hosts) || repeatsProof(b, after.Bindings, cors, hosts) {
			continue
		}
		return append(better, BetterControlTraffic), append(added, b)
	}
	return better, added
}

func qualifyingProof(b FindingTrafficBinding, cors bool, hosts map[string]bool) bool {
	if !explicitProofTrafficRole(b.Role) || !answeredByHost(b.Snapshot, hosts) {
		return false
	}
	return !cors || ValidateCORSProofHeads(b.Snapshot.ReqHead, b.Snapshot.RespHead) == nil
}

// answeredByHost reports whether the exchange got a real response from one of
// the hosts.
func answeredByHost(s TrafficEvidenceSnapshot, hosts map[string]bool) bool {
	status := ResponseStatus(s.Status, s.RespHead)
	if status == 0 || CallbackReceipt(s.URL, status) {
		return false
	}
	host := evidenceURLHost(s.URL)
	if host == "" {
		return false
	}
	for name := range hosts {
		if host == name || strings.HasPrefix(name, ".") && strings.HasSuffix(host, name) {
			return true
		}
	}
	return false
}

// repeatsProof reports whether a control exchange is the request of a
// qualifying proof sent again, or went to a host no qualifying proof went to:
// neither shows how the target behaves without the payload.
func repeatsProof(control FindingTrafficBinding, all []FindingTrafficBinding, cors bool, hosts map[string]bool) bool {
	sameHost := false
	for _, b := range all {
		if !qualifyingProof(b, cors, hosts) {
			continue
		}
		if b.Snapshot.SourceTrafficID != "" && b.Snapshot.SourceTrafficID == control.Snapshot.SourceTrafficID {
			return true // also an open stream that has grown since it was bound
		}
		if b.Snapshot.Method == control.Snapshot.Method && b.Snapshot.URL == control.Snapshot.URL && b.Snapshot.ReqHash == control.Snapshot.ReqHash &&
			b.Snapshot.ReqHead == control.Snapshot.ReqHead {
			return true
		}
		sameHost = sameHost || evidenceURLHost(b.Snapshot.URL) == evidenceURLHost(control.Snapshot.URL)
	}
	return !sameHost
}

func evidenceURLHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return cleanHostName(u.Hostname())
}

func cleanHostName(host string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
}

// findingHostsTx lists the hosts a finding names: its assets, the traffic bound
// before, and the URLs of its own text.
func findingHostsTx(ctx context.Context, tx *sql.Tx, findingID int64, before *FindingTraffic, text string) (map[string]bool, error) {
	hosts := map[string]bool{}
	add := func(host string) {
		if host = cleanHostName(host); host != "" {
			hosts[host] = true
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.type,COALESCE(a.domain,''),COALESCE(a.ip,''),COALESCE(a.url,''),to_jsonb(a.bound_domains)
		FROM findings f JOIN assets a ON f.asset_ids @> to_jsonb(ARRAY[a.id]) WHERE f.id=$1`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, domain, ip, rawURL string
		var bound []byte
		if err := rows.Scan(&kind, &domain, &ip, &rawURL, &bound); err != nil {
			return nil, err
		}
		add(domain)
		add(ip)
		add(evidenceURLHost(rawURL))
		if domain = cleanHostName(domain); kind == "root_domain" && domain != "" {
			hosts["."+domain] = true
		}
		var names []string
		if err := json.Unmarshal(bound, &names); err != nil {
			return nil, err
		}
		for _, name := range names {
			add(name)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, b := range before.Bindings {
		add(evidenceURLHost(b.Snapshot.URL))
	}
	for _, raw := range evidenceURLRe.FindAllString(text, -1) {
		add(evidenceURLHost(raw))
	}
	return hosts, nil
}

// mergeBetterEvidence appends the exchanges and the text of the better report.
func mergeBetterEvidence(current, evidence string, added []FindingTrafficBinding, now time.Time) string {
	var b strings.Builder
	if current = strings.TrimSpace(current); current != "" {
		b.WriteString(current + "\n\n")
	}
	fmt.Fprintf(&b, "### Better proof from a later report (%s)\n", now.Format(time.DateOnly))
	for _, item := range added {
		s := item.Snapshot
		fmt.Fprintf(&b, "- %s: %s %s, HTTP %d (traffic %s)\n", item.Role, s.Method, s.URL, ResponseStatus(s.Status, s.RespHead), s.SourceTrafficID)
	}
	evidence = truncateRunes(utf8Clean(evidence), betterProofEvidenceRunes)
	if evidence != "" && !strings.Contains(current, evidence) {
		b.WriteString("\n" + evidence + "\n")
	}
	return strings.TrimSpace(b.String())
}
