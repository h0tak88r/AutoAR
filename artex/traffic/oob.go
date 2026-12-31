package traffic

import (
	"fmt"
	"net"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/oob"
)

// SetOOBStore installs the task-scoped OOB probe store. Passing nil disables
// outgoing OOB token correlation and callback passive signals.
func (t *Traffic) SetOOBStore(store *oob.Store) {
	if t == nil {
		return
	}
	t.oob.Store(store)
}

func truncateOOBRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

func splitOOBAuthority(raw string) (host, port string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(strings.TrimSuffix(h, ".")), p
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(raw, "[]"), ".")), ""
}

func oobHostMatches(hostName, originHost string, includeSub bool, port string) bool {
	oh, op := splitOOBAuthority(originHost)
	if oh == "" {
		return false
	}
	if port != "" && op != "" && op != port {
		return false
	}
	if oh == hostName {
		return true
	}
	return includeSub && strings.HasSuffix(oh, "."+hostName)
}

func oobPassiveSignals(st *oob.Store, taskIDs []int64, hostName, port string, includeSub bool, displayHost string) []PassiveSignal {
	if st == nil {
		return nil
	}
	var out []PassiveSignal
	for _, osig := range st.OriginSignals(taskIDs) {
		if osig.OriginExchangeID == "" || !oobHostMatches(hostName, osig.OriginHost, includeSub, port) {
			continue
		}
		method := canonicalMethod(osig.OriginMethod)
		tmpl := strings.TrimSpace(osig.OriginTemplate)
		if tmpl == "" {
			tmpl = "/"
		}
		cleanTmpl := sanitizeSignalTemplate(redactSignalText(tmpl))
		if cleanTmpl == "" {
			cleanTmpl = "/"
		}
		sigHost := displayHost
		if oh, _ := splitOOBAuthority(osig.OriginHost); oh != "" {
			sigHost = oh
		}
		latest := osig.Latest
		path := truncateOOBRunes(latest.CallbackPath, 100)
		if path == "" {
			path = "/[redacted]"
		}
		callbackMethod := truncateOOBRunes(strings.ToUpper(strings.TrimSpace(latest.CallbackMethod)), 16)
		protocol := strings.ToLower(strings.TrimSpace(latest.Protocol))
		if protocol == "" {
			protocol = "http"
		}
		protocol = truncateOOBRunes(protocol, 16)
		qtype := truncateOOBRunes(strings.ToUpper(strings.TrimSpace(latest.QueryType)), 16)
		protoPart := "protocol=" + protocol
		if qtype != "" {
			protoPart += " qtype=" + qtype
		}
		keyTail := osig.OriginExchangeID
		sampleID := osig.OriginExchangeID
		detail := fmt.Sprintf("origin_exchange_id=%s %s callback_method=%s callback_path=%s remote_ip=%s",
			osig.OriginExchangeID, protoPart, callbackMethod, path, latest.RemoteIP)
		if osig.OriginAmbiguous {
			detail = fmt.Sprintf("origin_ambiguous=true %s callback_method=%s callback_path=%s remote_ip=%s",
				protoPart, callbackMethod, path, latest.RemoteIP)
			keyTail = "ambiguous"
			sampleID = ""
		}
		detail = cleanSignalDetail(redactSignalText(detail))
		out = append(out, PassiveSignal{
			Key:      "OOB_INTERACTION_CONFIRMED|" + sigHost + "|" + method + "|" + cleanTmpl + "|" + keyTail,
			Kind:     "OOB_INTERACTION_CONFIRMED",
			Severity: "high",
			Host:     sigHost,
			Method:   method,
			Template: cleanTmpl,
			Context:  "oob",
			Detail:   detail,
			Count:    max(1, osig.Count),
			SampleID: sampleID,
		})
	}
	return out
}
