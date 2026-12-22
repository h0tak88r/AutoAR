//go:build !unix

package server

func enableLocalKillSubreaper() {}

func KillLocalTaskProcesses(_ string, _ ExecPrivilege) error { return nil }
