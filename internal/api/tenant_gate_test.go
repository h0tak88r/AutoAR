package api

import (
	"strings"
	"testing"
)

// The global Nuclei sweep is refused on tenant instances at the first line of
// launchGlobalNuclei (before any DB work), and runs normally otherwise.
func TestLaunchGlobalNucleiTenantGate(t *testing.T) {
	t.Setenv("AUTOAR_TENANT", "1")
	if _, _, err := launchGlobalNuclei("cves/x.yaml", "", "test", false, ""); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("tenant: want a 'disabled' refusal, got %v", err)
	}
	// Not a tenant: the gate is passed, so an empty template reaches the normal
	// validation (proving the gate didn't fire).
	t.Setenv("AUTOAR_TENANT", "")
	if _, _, err := launchGlobalNuclei("", "", "test", false, ""); err == nil || !strings.Contains(err.Error(), "template is required") {
		t.Fatalf("non-tenant: want 'template is required', got %v", err)
	}
}
