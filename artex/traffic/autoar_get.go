package traffic

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// traffic_get showed the first 2,500 characters of a request and the first 4,000 of its answer,
// and there was no way to the rest of one that is not large enough for a file of its own. Now a
// model with a large window gets more at once, and every agent can read on: the answer names the
// id to ask for, such as "ab12#response@4000".
//
// Norma cuts the answer of any tool at 30,000 characters, so both sides together, and one part,
// stay under that.
const (
	getRequest, getResponse, getRest                = 2500, 4000, 8000
	getRequestRoomy, getResponseRoomy, getRestRoomy = 8000, 16000, 24000
)

type roomKey struct{}

// WithRoom says that the model of this run keeps a long conversation, so an answer may be longer.
func WithRoom(ctx context.Context) context.Context { return context.WithValue(ctx, roomKey{}, true) }

func HasRoom(ctx context.Context) bool {
	room, _ := ctx.Value(roomKey{}).(bool)
	return room
}

// exchangePart is where to read on: a side of an exchange, from a byte of it.
type exchangePart struct {
	side string // "" is the start of both
	from int
}

var exchangePartRe = regexp.MustCompile(`^(.+)#(request|response)@(\d{1,9})$`)

func splitExchangePart(id string) (string, exchangePart) {
	m := exchangePartRe.FindStringSubmatch(strings.TrimSpace(id))
	if m == nil {
		return id, exchangePart{}
	}
	from, _ := strconv.Atoi(m[3])
	return m[1], exchangePart{side: m[2], from: from}
}

// showExchange is the text of an exchange, or of the part of it that was asked for.
func showExchange(ctx context.Context, id string, part exchangePart, req, respTitle, resp string) string {
	request, response, rest := getRequest, getResponse, getRest
	if HasRoom(ctx) {
		request, response, rest = getRequestRoomy, getResponseRoomy, getRestRoomy
	}
	switch part.side {
	case "request":
		return fmt.Sprintf("=== REQUEST === from byte %d\n%s", part.from, showSide(id, part, req, rest))
	case "response":
		return fmt.Sprintf("%s from byte %d\n%s", respTitle, part.from, showSide(id, part, resp, rest))
	}
	return "=== REQUEST ===\n" + showSide(id, exchangePart{side: "request"}, req, request) + "\n\n" +
		respTitle + "\n" + showSide(id, exchangePart{side: "response"}, resp, response)
}

// showSide shows at most max bytes of one side, and says how to read on.
func showSide(id string, part exchangePart, text string, max int) string {
	if part.from == 0 && blobPointerRe.MatchString(text) {
		return clipRaw(text, max) // traffic_blob has the rest
	}
	text = strings.ToValidUTF8(text, "\uFFFD")
	if part.from > 0 && part.from >= len(text) {
		return fmt.Sprintf("The %s has only %d bytes.", part.side, len(text))
	}
	from := part.from
	for from > 0 && !utf8.RuneStart(text[from]) {
		from--
	}
	shown := truncateUTF8([]byte(text[from:]), max)
	next := from + len(shown)
	if next == len(text) {
		return shown
	}
	return shown + fmt.Sprintf("\n... [%d of %d bytes of the %s are left: call traffic_get with id \"%s#%s@%d\" to read on] ...",
		len(text)-next, len(text), part.side, id, part.side, next)
}
