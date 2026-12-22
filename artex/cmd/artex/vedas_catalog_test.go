package main

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestVEDASOptionsRequireCatalogRoot(t *testing.T) {
	if os.Getenv("ARTEX_TEST_VEDAS_OPTION") == "1" {
		flag.CommandLine = flag.NewFlagSet("artex", flag.ContinueOnError)
		os.Args = []string{"artex", os.Getenv("ARTEX_TEST_VEDAS_ARG")}
		os.Exit(run())
	}
	for _, option := range []string{
		"-vedas-revision=1234567890123456789012345678901234567890",
		"-vedas-query=test",
		"-vedas-offset=0",
		"-vedas-limit=50",
	} {
		t.Run(option, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestVEDASOptionsRequireCatalogRoot$")
			cmd.Env = append(os.Environ(), "ARTEX_TEST_VEDAS_OPTION=1", "ARTEX_TEST_VEDAS_ARG="+option)
			output, err := cmd.CombinedOutput()
			if ctx.Err() != nil || err == nil || !strings.Contains(string(output), "-vedas-catalog-root is required") {
				t.Fatalf("expected missing-root error without server startup, got %v: %s", err, output)
			}
		})
	}
}

func TestVEDASModeRejectsConflictingCLIModes(t *testing.T) {
	if os.Getenv("ARTEX_TEST_VEDAS_CONFLICT") == "1" {
		flag.CommandLine = flag.NewFlagSet("artex", flag.ContinueOnError)
		os.Args = append([]string{"artex"}, strings.Split(os.Getenv("ARTEX_TEST_VEDAS_ARGS"), "\x1f")...)
		os.Exit(run())
	}
	root := t.TempDir()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"vedas_and_export_scope", []string{"-vedas-catalog-root=" + root, "-export-egress-guard-scope"}},
		{"vedas_and_rotate_secrets", []string{"-vedas-catalog-root=" + root, "-rotate-secrets"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestVEDASModeRejectsConflictingCLIModes$")
			cmd.Env = append(os.Environ(), "ARTEX_TEST_VEDAS_CONFLICT=1", "ARTEX_TEST_VEDAS_ARGS="+strings.Join(tc.args, "\x1f"))
			output, err := cmd.CombinedOutput()
			if ctx.Err() != nil || err == nil || !strings.Contains(string(output), "mutually exclusive modes") {
				t.Fatalf("expected mutually exclusive mode error, got %v: %s", err, output)
			}
		})
	}
}
