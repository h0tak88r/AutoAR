package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"unique"
)

const (
	streamSignalExchanges = 50
	streamSignalMessages  = 200
	streamSignalBytes     = 8 << 20
	streamAPIMaxNames     = 8
	// One message can hold tens of thousands of empty calls, each of which costs
	// far more than its bytes.
	streamAPIMaxBatch = 100
)

// streamRef names a recorded WebSocket or SSE exchange.
type streamRef struct {
	id, method, template, mime string
	status                     int
}

// rowStream is what the messages of an exchange contribute to its row.
type rowStream struct {
	ref     *streamRef // nil for an exchange without messages
	last    int64      // number of the newest message when the planner read them
	waits   int        // passes of the planner since then that had no budget left for it
	signals []unique.Handle[PassiveSignal]
}

// newestStreams returns the first streamSignalExchanges streams of rows.
func newestStreams(rows []*signalRow) []*signalRow {
	var out []*signalRow
	for _, row := range rows {
		if row.stream.ref != nil && len(out) < streamSignalExchanges {
			out = append(out, row)
		}
	}
	return out
}

// streamProtocol is "websocket", "sse", or "" for an exchange without messages.
func streamProtocol(mime string) string {
	switch {
	case mime == "websocket":
		return "websocket"
	case strings.Contains(mime, "text/event-stream"):
		return "sse"
	}
	return ""
}

// scanStreams reads the leads of the messages of streams, newest stream first,
// into their rows. ids and stamp are the state of the streams from before that. ok
// is false when a message could not be read, a condition that can clear, so the
// report is not to be cached. A spent budget is none: the same messages would
// spend it again.
func (t *Traffic) scanStreams(ctx context.Context, streams []*signalRow) (ids []string, stamp int64, ok bool) {
	for _, row := range streams {
		ids = append(ids, row.id)
	}
	stamp, err := t.streamStamp(ctx, ids...)
	budget := streamSignalBytes
	for i, row := range streams {
		if budget == 0 {
			slog.Info("[traffic] stream messages of older streams not scanned", "streams", len(streams)-i)
			break
		}
		signals, readErr := t.streamSignals(ctx, *row.stream.ref, &budget)
		row.stream.signals = signals
		if err == nil {
			err = readErr
		}
		if ctx.Err() != nil {
			return ids, stamp, false
		}
	}
	if err != nil {
		slog.Warn("[traffic] some stream messages could not be scanned", "err", err)
	}
	return ids, stamp, err == nil
}

// streamStamp changes with every message recorded on one of the streams, and
// only with those: a busy stream elsewhere leaves it alone.
func (t *Traffic) streamStamp(ctx context.Context, ids ...string) (sum int64, err error) {
	for _, id := range ids {
		var last int64
		if err := t.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq),0) FROM stream_messages WHERE exchange_id=?`, id).Scan(&last); err != nil {
			return 0, err
		}
		sum += last
	}
	return sum, nil
}

func (t *Traffic) streamsUnchanged(ctx context.Context, cached signalCacheEntry) bool {
	stamp, err := t.streamStamp(ctx, cached.streams...)
	return err == nil && stamp == cached.streamStamp
}

// streamUnescape undoes the JSON escapes that hide the lines and paths of a
// stack trace inside a string.
var streamUnescape = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\"`, `"`, `\/`, `/`)

// A token without a signature ends in a dot, which reSigJWTInline does not match.
var reStreamJWT = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

// streamSignals reads the newest streamSignalMessages messages of one exchange
// and returns their leads. budget is the number of payload bytes left.
//
// Messages are read from the newest back until budget is 0; older ones are then
// left out. A message whose blob cannot be read is skipped, and the first such
// error comes back with the leads of the others.
func (t *Traffic) streamSignals(ctx context.Context, ref streamRef, budget *int) ([]unique.Handle[PassiveSignal], error) {
	rows, err := t.db.QueryContext(ctx, `SELECT seq,direction,kind,payload,COALESCE(payload_blob,'')
FROM stream_messages WHERE exchange_id=? ORDER BY seq DESC LIMIT ?`, ref.id, streamSignalMessages)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	protocol := streamProtocol(ref.mime)
	var signals []unique.Handle[PassiveSignal]
	seen := map[string]bool{}
	// One lead per exchange, as for a response body, however often it repeats.
	emit := func(sig PassiveSignal) {
		if key := sig.Kind + "|" + sig.Param + "|" + sig.Context; !seen[key] {
			seen[key] = true
			signals = append(signals, rowSignal(sig))
		}
	}
	var rpc, graphql streamAPI
	var replied bool // the target sent a message
	var readErr error
	for *budget > 0 && rows.Next() {
		var seq int64
		var direction, blob string
		var kind int
		var payload []byte
		if err := rows.Scan(&seq, &direction, &kind, &payload, &blob); err != nil {
			return signals, err
		}
		if kind == wsBinary {
			continue
		}
		size := min(signalMaxBodyParse, *budget)
		if blob != "" {
			var ok bool
			if payload, ok = t.signalBlobPrefix(blob, "", size); !ok {
				if readErr == nil {
					readErr = fmt.Errorf("message %d of %s: stored payload not readable", seq, ref.id)
				}
				continue
			}
		}
		payload = clipBytes(payload, size)
		*budget -= len(payload)
		if looksBinaryBytes(payload) {
			continue
		}
		replied = replied || direction == "s2c"
		readStreamAPI(payload, direction == "s2c", &rpc, &graphql)
		// What the client sent is no disclosure of the target, and the marker of
		// a reached limit is no message at all.
		if direction != "s2c" {
			continue
		}
		fromMessage := func(sig PassiveSignal) {
			sig.Context = protocol + "_s2c/" + sig.Context
			sig.Detail = fmt.Sprintf("message #%d: %s", seq, sig.Detail)
			emit(sig)
		}
		text := string(payload)
		detectSecretLeaks(ref.id, ref.method, ref.template, text, fromMessage)
		detectErrorDisclosure(ref.id, ref.method, ref.template, ref.status, text, fromMessage)
		if strings.Contains(text, `\`) {
			detectErrorDisclosure(ref.id, ref.method, ref.template, ref.status, streamUnescape.Replace(text), fromMessage)
		}
		if strings.Contains(text, "eyJ") {
			for _, token := range reStreamJWT.FindAllString(text, -1) {
				inspectJWT("server-sent", "message", token, ref.id, ref.method, ref.template, fromMessage)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return signals, err
	}
	for _, api := range []struct {
		streamAPI
		param, name string
	}{{rpc, "json-rpc", "JSON-RPC"}, {graphql, "graphql", "GraphQL"}} {
		// A call that the target only met with other messages was a guess of ours.
		if !api.found || replied && !api.answered {
			continue
		}
		detail := api.name + " API over " + protocol
		if api.failed {
			detail += ", error object seen"
		}
		if len(api.names) > 0 {
			detail += ", operations " + strings.Join(api.names, ", ")
		}
		emit(PassiveSignal{
			Kind: "stream_api", Severity: "medium", Method: ref.method, Template: ref.template,
			Param: api.param, Context: protocol, Detail: detail, SampleID: ref.id,
		})
	}
	return signals, readErr
}

// streamAPI is what the messages of one stream show of an API: the names that
// were called and whether an error came back, never a parameter or a value.
type streamAPI struct {
	found, failed bool
	answered      bool // a message of the target has the form of the API
	names         []string
}

func (a *streamAPI) add(name string) {
	a.found = true
	if reStreamOperation.MatchString(name) && len(a.names) < streamAPIMaxNames && !slices.Contains(a.names, name) {
		a.names = append(a.names, name)
	}
}

var (
	reStreamOperation = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$./:-]{0,63}$`)
	// The word must open a document: a chat text can start with "query" too.
	reStreamGraphQL = regexp.MustCompile(`^\s*(?:query|mutation|subscription)\b\s*([A-Za-z_][A-Za-z0-9_]*)?\s*[({@]`)
)

// Message types that only the two GraphQL subprotocols of WebSocket use. The
// others ("start", "next", "error") are common words in any protocol.
var streamGraphQLTypes = map[string]bool{
	"connection_init": true, "connection_ack": true, "connection_error": true,
	"connection_keep_alive": true, "connection_terminate": true,
}

// readStreamAPI looks for JSON-RPC and GraphQL in one message by the members of
// its JSON object, never by words in its text. received is set for one of the target.
func readStreamAPI(payload []byte, received bool, rpc, graphql *streamAPI) {
	var calls []json.RawMessage
	switch payload = bytes.TrimSpace(payload); {
	case bytes.HasPrefix(payload, []byte("{")):
		calls = []json.RawMessage{payload}
	case bytes.HasPrefix(payload, []byte("[{")): // a JSON-RPC batch
		_ = json.Unmarshal(payload, &calls)
	}
	for _, raw := range calls[:min(len(calls), streamAPIMaxBatch)] {
		var call map[string]json.RawMessage
		if json.Unmarshal(raw, &call) != nil {
			continue
		}
		method := jsonString(call["method"])
		_, versioned := call["jsonrpc"]
		called := versioned || reStreamOperation.MatchString(method) && (call["id"] != nil || call["params"] != nil)
		if called {
			rpc.add(method)
		}
		var errorObject map[string]json.RawMessage
		if json.Unmarshal(call["error"], &errorObject) == nil && errorObject != nil {
			rpc.failed = true
		}

		// The operation is in the message itself or in its payload member.
		operation := call
		var inner map[string]json.RawMessage
		if json.Unmarshal(call["payload"], &inner) == nil && inner != nil {
			operation = inner
		}
		document := reStreamGraphQL.FindStringSubmatch(jsonString(operation["query"]))
		if m := document; m != nil {
			name := m[1]
			if name == "" {
				name = jsonString(operation["operationName"])
			}
			graphql.add(name)
		}
		kind := jsonString(call["type"])
		if streamGraphQLTypes[kind] {
			graphql.found = true
		}
		var graphErrors []json.RawMessage
		if kind == "error" || kind == "connection_error" || json.Unmarshal(operation["errors"], &graphErrors) == nil && len(graphErrors) > 0 {
			graphql.failed = true
		}

		if received {
			_, result := call["result"]
			_, data := operation["data"]
			rpc.answered = rpc.answered || called || call["id"] != nil && (result || errorObject != nil)
			graphql.answered = graphql.answered || document != nil || streamGraphQLTypes[kind] || data || operation["errors"] != nil
		}
	}
}

// jsonString is "" for a member that is missing or no string.
func jsonString(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}
