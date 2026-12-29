package intercept

import "testing"

func TestDeferrableBuiltin(t *testing.T) {
	t.Parallel()
	for name := range deferrableBuiltins {
		if !DeferrableBuiltin(name) {
			t.Errorf("%s is listed but has no effect: it is not in noTargetTools", name)
		}
	}
	for name, want := range map[string]bool{
		"ghidra_status": true,
		"ghidra_acme":   false, // a custom tool may have this name
		"record_fact":   false,
		"Bash":          false,
	} {
		if got := DeferrableBuiltin(name); got != want {
			t.Errorf("DeferrableBuiltin(%s) = %v, want %v", name, got, want)
		}
	}
}
