// Package codex describes Codex CLI's measured hook capabilities.
package codex

import "github.com/sleepycroc/igy/internal/adapter"

// New registers discovery without installing unimplemented hooks.
func New() adapter.Harness {
	return adapter.Stub{
		DirectoryEnv: "CODEX_HOME", Directory: ".codex", Files: []string{"hooks.json", "config.toml"},
		Capabilities: adapter.Profile{
			Name: "codex", Tier: "basic", Restore: adapter.Hook,
			Limitations: "rollouts keep prompts; stderr and SQLite/WAL can retain real values; " +
				"hook failures can fail open; user notices need the proxy",
		},
	}
}
