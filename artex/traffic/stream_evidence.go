package traffic

import (
	"bytes"
	"database/sql"
	"fmt"
	"strings"
)

// streamEvidence gives a cited WebSocket or event stream its messages as bodies: what
// the client sent is the request, what the target sent is the response. The exchange
// itself holds only the handshake, while the index counts the bytes of the messages,
// so without them no finding could cite a stream.
func (t *Traffic) streamEvidence(e *EvidenceExchange) error {
	ctype := strings.ToLower(e.ContentType)
	sse := strings.Contains(ctype, "text/event-stream")
	if !sse && ctype != "websocket" {
		return nil
	}
	rows, err := t.db.Query(`SELECT direction,kind,event,event_id,retry,size,payload,payload_blob FROM stream_messages WHERE exchange_id=? ORDER BY seq`, e.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var sent, got bytes.Buffer
	recorded := false
	for rows.Next() {
		var direction, event, eventID string
		var kind, retry, size int
		var payload []byte
		var blob sql.NullString
		if err := rows.Scan(&direction, &kind, &event, &eventID, &retry, &size, &payload, &blob); err != nil {
			return err
		}
		if blob.String != "" { // payload is only a preview then
			if payload, _, err = t.BlobRange(blob.String, 0, maxStreamPayload); err != nil {
				return err
			}
		}
		recorded = true
		out := &got
		if direction == "c2s" {
			out = &sent
		}
		switch {
		case direction == "meta":
			fmt.Fprintf(out, "[not recorded: %s]\n", payload)
			continue
		case sse:
			if event != "" && event != "message" {
				fmt.Fprintf(out, "event: %s\n", event)
			}
			if eventID != "" {
				fmt.Fprintf(out, "id: %s\n", eventID)
			}
			if retry > 0 {
				fmt.Fprintf(out, "retry: %d\n", retry)
			}
			fmt.Fprintf(out, "data: %s\n", bytes.ReplaceAll(payload, []byte("\n"), []byte("\ndata: ")))
		case kind == wsBinary:
			fmt.Fprintf(out, "hex:%x\n", payload)
		default:
			out.Write(payload)
			out.WriteByte('\n')
		}
		if len(payload) < size {
			fmt.Fprintf(out, "[%d of %d bytes recorded]\n", len(payload), size)
		}
		if sse {
			out.WriteByte('\n')
		}
	}
	if err := rows.Err(); err != nil || !recorded {
		return err
	}
	e.Response, e.RespLen, e.RespHash = &got, int64(got.Len()), ""
	if !sse {
		e.Request, e.ReqLen, e.ReqHash = &sent, int64(sent.Len()), ""
	}
	return nil
}
