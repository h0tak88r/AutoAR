package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// The decisions API must reject a kill without a reason (the reason IS the
// training data), an unknown decision, an unknown reason_code and a bad
// handle, and store none of them.
func TestProgramDecisionValidation(t *testing.T) {
	withTestDB(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/programs/decisions", func(c *gin.Context) { apiCreateProgramDecision(c) })

	cases := []struct {
		name string
		body string
		want string // part of the answer; "" = accepted
	}{
		{"kill without reason", `{"platform":"h1","program":"example","decision":"killed"}`, "a reason is required for killed"},
		{"refuse without reason", `{"platform":"h1","program":"example","decision":"refused"}`, "a reason is required for refused"},
		{"unknown decision", `{"platform":"h1","program":"example","decision":"nuked","reason":"x"}`, "decision must be one of"},
		{"unknown reason code", `{"platform":"h1","program":"example","decision":"killed","reason_code":"because","reason":"x"}`, "unknown reason_code"},
		{"bad handle", `{"platform":"h1","program":"../me/reports","decision":"killed","reason":"x"}`, "invalid program handle"},
		{"missing platform", `{"program":"example","decision":"killed","reason":"x"}`, "are required"},
		{"kill with reason", `{"platform":"h1","program":"example","decision":"killed","reason":"x"}`, ""},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/programs/decisions", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if (w.Code == 200) != (tc.want == "") || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s: %d %s, want %q", tc.name, w.Code, w.Body.String(), tc.want)
		}
	}
	if stored, err := db.ListAllProgramDecisions(); err != nil || len(stored) != 1 || stored[0].Program != "example" {
		t.Errorf("stored = %+v, %v", stored, err)
	}
}
