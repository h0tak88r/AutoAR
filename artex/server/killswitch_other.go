//go:build !unix

package server

import "context"

func enableLocalKillSubreaper() {}

func reapOrphans(context.Context) {}

func KillLocalTaskProcesses(_ string, _ ExecPrivilege) error { return nil }
