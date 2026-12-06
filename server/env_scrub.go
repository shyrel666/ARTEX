package server

import "os"

// secretEnv lists startup-only credentials read from the process environment:
// ARTEX_PG_DSN by NewManager -> db.Open -> config.PostgresDSN, and
// ANTHROPIC_API_KEY / OPENAI_API_KEY by agent.FromEnv inside newServer.
// Verified repo-wide that local-bash, managed jadx-mcp, and other child
// processes do not rely on inheriting these variables.
var secretEnv = []string{"ARTEX_PG_DSN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"}

// ScrubSecretEnv removes secretEnv from the current process environment once
// startup configuration has been loaded so subsequently spawned child processes
// (agent shells, custom tools, MCP stdio servers, managed jadx-mcp) do not
// inherit database credentials or LLM API keys.
func ScrubSecretEnv() {
	for _, k := range secretEnv {
		_ = os.Unsetenv(k)
	}
}

// Option configures Server construction in New. Only the production binary opts
// into WithSecretScrub so multi-server test binaries keep ARTEX_PG_DSN across
// subtests in the same process.
type Option func(*Server)

// WithSecretScrub instructs New to clear ARTEX_PG_DSN, ANTHROPIC_API_KEY, and
// OPENAI_API_KEY immediately after config loading completes and before any
// child-spawning background worker starts.
func WithSecretScrub() Option {
	return func(s *Server) { s.scrubSecrets = true }
}
