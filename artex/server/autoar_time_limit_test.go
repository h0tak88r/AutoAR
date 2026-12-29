package server

import "testing"

// The page offers more time only for a hunt that has a time limit, so it has to be told of one.
func TestTaskDTOTellsTheTimeLimit(t *testing.T) {
	for _, limit := range []int{0, 7200} {
		if got := taskDTO(&Task{ID: "1", TimeoutSeconds: limit}, "running").TimeoutSeconds; got != limit {
			t.Errorf("limit %d is told as %d", limit, got)
		}
	}
}
