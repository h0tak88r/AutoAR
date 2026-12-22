//go:build unix && !linux

package server

// enableLocalKillSubreaper is Linux only: PR_SET_CHILD_SUBREAPER and the /proc
// walk behind the local kill switch do not exist on the other unix targets, so
// they keep the previous no-op behavior.
func enableLocalKillSubreaper() {}
