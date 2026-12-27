package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

func getAs(t *testing.T, ctx context.Context, tr *Traffic, id string) string {
	t.Helper()
	in, _ := json.Marshal(map[string]string{"id": id})
	for _, tool := range tr.Tools() {
		if tool.Name() == "traffic_get" {
			res, err := tool.Call(ctx, in, nil)
			if err != nil || res.IsError {
				t.Fatalf("traffic_get %s: %v %s", id, err, res.Flatten())
			}
			return res.Flatten()
		}
	}
	t.Fatal("no traffic_get")
	return ""
}

var nextPart = regexp.MustCompile(`call traffic_get with id "([^"]+)" to read on`)

// An agent reads a recorded exchange to its end, following what each answer says, and no answer
// is longer than what the library passes on.
func TestTrafficGetReadsAWholeExchange(t *testing.T) {
	var body strings.Builder
	for i := range 4000 {
		fmt.Fprintf(&body, "zeile %04d é\n", i)
	}
	form := "first=1&" + strings.Repeat("padding=xxxxxxxxxxxx&", 900) + "last=THE-END"
	tr, _ := openTraffic(t)
	tr.record(newFlow("shop.example.com", "POST", "/orders", []byte(form), []byte(body.String()), withRespType("text/plain")))
	id := onlyExchangeID(t, tr)

	for name, ctx := range map[string]context.Context{"small": t.Context(), "roomy": WithRoom(t.Context())} {
		first := getAs(t, ctx, tr, id)
		if name == "small" && len(first) > 8000 || name == "roomy" && len(first) < 20000 || len(first) > 29000 {
			t.Errorf("%s: the first answer has %d bytes", name, len(first))
		}
		if strings.Contains(first, "file tree") {
			t.Errorf("%s: the answer points at files the agent cannot read", name)
		}
		request, response, ok := strings.Cut(first, "\n\n=== RESPONSE ===\n")
		if !ok {
			t.Fatalf("%s: %.300s", name, first)
		}
		for side, text := range map[string]string{"request": strings.TrimPrefix(request, "=== REQUEST ===\n"), "response": response} {
			var whole strings.Builder
			calls := 0
			for {
				if !utf8.ValidString(text) {
					t.Fatalf("%s %s: a character is cut in two", name, side)
				}
				at := nextPart.FindStringSubmatch(text)
				if at == nil {
					whole.WriteString(text)
					break
				}
				whole.WriteString(text[:strings.LastIndex(text, "\n... [")])
				if calls++; calls > 20 {
					t.Fatalf("%s %s: no end", name, side)
				}
				part := getAs(t, ctx, tr, at[1])
				if len(part) > 29000 {
					t.Errorf("%s %s: a part has %d bytes", name, side, len(part))
				}
				head, rest, _ := strings.Cut(part, "\n")
				if !strings.HasPrefix(head, "=== "+strings.ToUpper(side)+" === from byte ") {
					t.Errorf("%s %s: a part begins with %q", name, side, head)
				}
				text = rest
			}
			want := body.String()
			if side == "request" {
				want = form
			}
			if !strings.HasSuffix(whole.String(), want) {
				t.Errorf("%s %s: %d bytes in %d further calls are not the recorded ones", name, side, whole.Len(), calls)
			}
		}
	}

	if out := getAs(t, t.Context(), tr, id+"#response@999999"); !strings.Contains(out, "The response has only ") {
		t.Errorf("past the end: %s", out)
	}
	for _, odd := range []string{id + "#response", id + "#body@5", "none#request@5"} {
		in, _ := json.Marshal(map[string]string{"id": odd})
		for _, tool := range tr.Tools() {
			if tool.Name() == "traffic_get" {
				if res, err := tool.Call(t.Context(), in, nil); err != nil || !res.IsError {
					t.Errorf("%s: %v %.200s", odd, err, res.Flatten())
				}
			}
		}
	}
}
