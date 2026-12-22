package sandbox

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/landlock"
)

// Landlock policy modes handed to artex-exec-wrap by the runner.
const (
	// LandlockEnforce confines worker commands with landlock.WorkerPolicy and
	// degrades to running them unconfined (with a warning on stderr) where the
	// kernel or runtime cannot enforce it. The default: an older host keeps
	// working, and the degradation is visible in the task log.
	LandlockEnforce = "enforce"
	// LandlockRequired is the strict variant: a command that cannot be confined
	// fails closed with exit 126 and a clear message instead of running.
	// ABI 1 and 2 qualify. File truncation control requires ABI 3 or newer.
	LandlockRequired = "required"
	// LandlockOff runs worker commands without the policy.
	LandlockOff = "off"
)

// ParseLandlockMode validates ARTEX_LANDLOCK. Empty means enforce.
func ParseLandlockMode(raw string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(raw)); mode {
	case "", LandlockEnforce:
		return LandlockEnforce, nil
	case LandlockRequired:
		return LandlockRequired, nil
	case LandlockOff:
		return LandlockOff, nil
	default:
		return "", fmt.Errorf("invalid %s=%q (want %q, %q or %q)", EnvLandlockMode, raw, LandlockEnforce, LandlockRequired, LandlockOff)
	}
}

// landlockActive reports whether a result was produced under the policy. Both
// enforcing modes set it; "" (a container that is not a worker, or a caller
// that predates the policy) and off do not.
func landlockActive(mode string) bool {
	return mode == LandlockEnforce || mode == LandlockRequired
}

// landlockExecFlag is the flag artex-exec-wrap reads before the timeout and the
// argv. The wrapper applies the policy to its own lockdown stage, so the value
// is only read by the runner-built command line and cannot be used to widen an
// existing domain.
func landlockExecFlag(mode string) string {
	if mode == "" {
		mode = LandlockEnforce
	}
	return "--landlock=" + mode
}

// policyDenialRE matches what the kernel, a shell or a language runtime prints
// when a filesystem operation is refused. The hint is only appended to a failed
// command whose output contains one of these, so a successful command and an
// unrelated failure are never annotated.
var policyDenialRE = regexp.MustCompile(`(?i)(permission denied|operation not permitted|read-only file system|\bEACCES\b|\bEPERM\b|\bEROFS\b)`)

// renameDenialRE matches the ABI 1 reparenting refusal.
var renameDenialRE = regexp.MustCompile(`(?i)(invalid cross-device link|\bEXDEV\b|cross-device link)`)

// LandlockDenialHint describes the boundary in one line so the agent (and the
// operator reading the task log) can change the command instead of retrying it.
func LandlockDenialHint() string {
	writable := strings.Join(landlock.WorkerWritableDirs(), ", ")
	return "[sandbox] if this was a local filesystem operation, the worker filesystem policy may have denied it: " +
		"writes are allowed only in " + writable +
		", reads only from the image's system paths plus those directories, and execution only from the image toolchain " +
		"and the agent's own directories. Retrying the same command cannot widen that; change it to work inside /workspace."
}

// LandlockRenameHint explains the one denial that does not look like a
// permission error: on Landlock ABI 1 (Linux 5.13-5.18) the kernel refuses to
// move or link a file between two directories with EXDEV ("Invalid cross-device
// link"), because the REFER right that would allow it does not exist yet. Tools
// that stage a file and rename it into place hit this.
func LandlockRenameHint() string {
	return "[sandbox] if a rename or link between directories failed with 'Invalid cross-device link' (EXDEV), " +
		"the worker filesystem policy may be one explanation: a kernel whose Landlock ABI is below 2 has no REFER right " +
		"(Linux before 5.19), and a rename across filesystems fails the same way. " +
		"Write the file directly at its destination, or copy and remove it, instead of renaming across directories."
}

// ApplyLandlockHint appends the policy boundary to a failed result that carries
// a permission error. The exit code is unchanged: this is a hint for the
// existing fail-and-retry loop, not a new retry mechanism. A truncated stream
// is left alone: its tail, and the error that would identify it, may be gone.
func ApplyLandlockHint(res ExecResponse, mode string) ExecResponse {
	if !landlockActive(mode) || res.ExitCode == 0 || res.TimedOut || res.Truncated {
		return res
	}
	// The wrapper says so when it could not apply the policy and ran the
	// command unconfined, or when it refused to run it at all; a hint about
	// changing the command's filesystem operations would then be wrong.
	if strings.Contains(res.Stderr, landlock.DegradedNotice) || strings.Contains(res.Stderr, landlock.RefusedNotice) {
		return res
	}
	output := res.Stdout + "\n" + res.Stderr
	var hint string
	switch {
	case policyDenialRE.MatchString(output):
		hint = LandlockDenialHint()
	case renameDenialRE.MatchString(output):
		hint = LandlockRenameHint()
	default:
		return res
	}
	if strings.Contains(res.Stderr, hint) {
		return res
	}
	stderr := strings.TrimRight(res.Stderr, "\n")
	if stderr != "" {
		stderr += "\n"
	}
	if len(stderr)+len(hint) > MaxOutputBytes {
		// Keep the declared per-stream cap: the hint is advice, the command's
		// own output is not ours to drop.
		return res
	}
	res.Stderr = stderr + hint
	return res
}
