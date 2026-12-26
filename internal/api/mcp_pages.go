package api

// What the MCP tools share that do what a page does: they run the handler behind the
// page's route, so that the tool and the page have one set of checks.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"

	"github.com/gin-gonic/gin"
)

// mcpPageCall is what a page would send. A Body makes it a POST.
type mcpPageCall struct {
	Actor  string     // whose call it is; empty: the role's name in the activity log
	ID     string     // the route's :id
	Params gin.Params // what else the route names
	Query  url.Values
	Body   any
}

// mcpPage runs a page's handler with the rights of role and returns its answer. The locks
// of the route are not on this way: only an admin's tool may call an admin's handler, and
// a scan's handler goes in scanGate. AI calls keep to the providers' chain, for an admin's
// token too: the Claude plan is for what a person starts on a page (brain.WithAdmin).
func mcpPage(role string, h gin.HandlerFunc, in mcpPageCall) (map[string]any, error) {
	method, body := http.MethodGet, io.Reader(nil)
	if in.Body != nil {
		raw, err := json.Marshal(in.Body)
		if err != nil {
			return nil, err
		}
		method, body = http.MethodPost, bytes.NewReader(raw)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(method, "/api/mcp?"+in.Query.Encode(), body)
	c.Request.RemoteAddr = "" // or the activity log names an address nobody has
	c.Params = append(gin.Params{{Key: "id", Value: in.ID}}, in.Params...)
	if in.Actor == "" {
		in.Actor = mcpActorOf(role)
	}
	c.Set("auth_sub", in.Actor)
	c.Set("auth_role", role)
	h(c)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code >= http.StatusMultipleChoices {
		return nil, errors.New(firstNonEmptyStr(mcpStrArg(out["error"]), mcpStrArg(out["message"]), http.StatusText(w.Code)))
	}
	return out, nil
}

// mcpPageText is mcpPage for a tool that hands the answer on as it is.
func mcpPageText(role string, h gin.HandlerFunc, in mcpPageCall) map[string]any {
	out, err := mcpPage(role, h, in)
	if err != nil {
		return mcpHide(role, mcpErr(err))
	}
	return mcpAnswer(role, out)
}

// mcpAnswer is v as text. Passwords, tokens and cookies in it are hidden from a member.
func mcpAnswer(role string, v any) map[string]any {
	return mcpHide(role, mcpText(mcpJSON(v)))
}

// mcpHide hides them in an answer that is written already.
func mcpHide(role string, answer map[string]any) map[string]any {
	content, _ := answer["content"].([]map[string]any)
	if role == mcpRoleAdmin || len(content) == 0 {
		return answer
	}
	hide := memberMask()
	for _, c := range content {
		c["text"] = hideInEvidence(mcpStrArg(c["text"]), hide)
	}
	return answer
}

// mcpPart is the part [from, to) of a list of n that one answer holds. next is the offset
// of the following one, 0 when this is the last.
func mcpPart(n, offset, limit int) (from, to, next int) {
	from = min(max(offset, 0), n)
	to = min(n, from+max(limit, 1))
	if to < n {
		next = to
	}
	return from, to, next
}

// mcpListPart is one answer about a long list: a part of it under name, how long it is, and
// where the next part starts. args may hold limit (default few, at most most) and offset.
func mcpListPart[T any](name string, rows []T, args map[string]any, few, most int) map[string]any {
	from, to, next := mcpPart(len(rows), argInt(args, "offset", 0), min(argInt(args, "limit", few), most))
	out := map[string]any{"total": len(rows), name: append([]T{}, rows[from:to]...)}
	if next > 0 {
		out["next_offset"] = next
	}
	return out
}
