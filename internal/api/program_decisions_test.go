package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// The decisions API must reject a kill without a reason (the reason IS the
// training data), an unknown decision, an unknown reason_code and a bad
// handle — all before touching the DB, so these paths are testable without a
// database. (The accepted path needs a DB and is covered by sqlite runs.)
func TestProgramDecisionValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/programs/decisions", func(c *gin.Context) { apiCreateProgramDecision(c) })

	cases := []struct {
		name string
		body string
	}{
		{"kill without reason", `{"platform":"h1","program":"example","decision":"killed"}`},
		{"refuse without reason", `{"platform":"h1","program":"example","decision":"refused"}`},
		{"unknown decision", `{"platform":"h1","program":"example","decision":"nuked","reason":"x"}`},
		{"unknown reason code", `{"platform":"h1","program":"example","decision":"killed","reason_code":"because","reason":"x"}`},
		{"bad handle", `{"platform":"h1","program":"../me/reports","decision":"killed","reason":"x"}`},
		{"missing platform", `{"program":"example","decision":"killed","reason":"x"}`},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/programs/decisions", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code == 200 {
			t.Fatalf("%s: must be rejected, got 200: %s", tc.name, w.Body.String())
		}
	}
}
