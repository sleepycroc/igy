// Package claude describes Claude Code's measured hook capabilities.
package claude

import "github.com/sleepycroc/igy/internal/adapter"

// New registers discovery without installing unimplemented hooks.
func New() adapter.Harness {
	return adapter.Stub{
		DirectoryEnv: "CLAUDE_CONFIG_DIR", Directory: ".claude", Files: []string{"settings.json"},
		Capabilities: adapter.Profile{
			Name: "claude", Tier: "basic", Restore: adapter.Hook,
			Limitations: "session logs keep raw prompts and restored hook stdout; hook failures can fail open",
		},
	}
}
