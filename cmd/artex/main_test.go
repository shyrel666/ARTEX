package main

import (
	"context"
	"os"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

func TestApplyDefaultProcessEnv_RipgrepNoInstall(t *testing.T) {
	const key = "NORMA_RIPGREP_NO_INSTALL"

	t.Run("sets default when unset", func(t *testing.T) {
		orig, had := os.LookupEnv(key)
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(key, orig)
			} else {
				_ = os.Unsetenv(key)
			}
		})
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
		applyDefaultProcessEnv()
		got, ok := os.LookupEnv(key)
		if !ok || got != "1" {
			t.Fatalf("%s = (%q, %v), want (\"1\", true)", key, got, ok)
		}
	})

	t.Run("preserves explicit empty value", func(t *testing.T) {
		t.Setenv(key, "")
		applyDefaultProcessEnv()
		got, ok := os.LookupEnv(key)
		if !ok || got != "" {
			t.Fatalf("%s = (%q, %v), want (\"\", true)", key, got, ok)
		}
	})

	t.Run("preserves explicit non-empty value", func(t *testing.T) {
		t.Setenv(key, "custom")
		applyDefaultProcessEnv()
		if got := os.Getenv(key); got != "custom" {
			t.Fatalf("%s = %q, want \"custom\"", key, got)
		}
	})
}
