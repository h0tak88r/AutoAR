package landlock

// Markers for the two ways a caller can fail to get the policy it asked for.
// They are printed by artex-exec-wrap and matched by artex-runner and the
// panel, so they belong with the integration that speaks that protocol rather
// than with the policy model or its system calls. Keep the wording stable.

// DegradedNotice is the marker a host-side wrapper prints when it could not
// apply the policy and started the command without it. The runner looks for it
// to avoid blaming the policy for a command's own permission error, and to
// report the degradation.
const DegradedNotice = "landlock policy not applied"

// RefusedNotice marks a policy or grant failure that prevented startup.
// The runner and panel use it to distinguish a refusal from command output.
const RefusedNotice = "refusing to run the command"
