package traffic

import (
	"math"
	"strings"
	"testing"
)

// Page multiplies the page number by the size to get the row offset. A page
// large enough to overflow that product wraps it negative, and SQLite reads a
// negative OFFSET as zero, so the caller is served the first page with 200 OK
// while the response echoes the page it asked for.
func TestPageRefusesAnOffsetThatOverflows(t *testing.T) {
	tr := &Traffic{}
	_, _, err := tr.Page(PageQuery{}, math.MaxInt, DefaultPageSize)
	if err == nil {
		t.Fatal("Page(page=MaxInt) = nil error, want it to refuse the offset")
	}
	if !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("Page(page=MaxInt) = %v, want an out-of-range refusal", err)
	}
}
