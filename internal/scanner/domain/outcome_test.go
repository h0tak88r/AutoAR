package domain

import "testing"

func TestWorkflowOutcome(t *testing.T) {
	if err := workflowOutcome("domain_run", "example.com", 19, 0, nil); err != nil {
		t.Fatalf("all passed: %v", err)
	}
	if err := workflowOutcome("domain_run", "example.com", 19, 2, []string{"ffuf", "nuclei"}); err != nil {
		t.Fatalf("some failed must still complete (with warnings): %v", err)
	}
	if err := workflowOutcome("domain_run", "example.com", 3, 3, []string{"a", "b", "c"}); err == nil {
		t.Fatal("every phase failed must fail the scan")
	}
}
