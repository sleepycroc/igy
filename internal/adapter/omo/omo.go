// Package omo describes omo's measured hook capabilities.
package omo

import "github.com/sleepycroc/igy/internal/adapter"

// New registers discovery without installing unimplemented hooks.
func New() adapter.Harness {
	return adapter.Stub{
		DirectoryEnv: "OMO_CODING_AGENT_DIR", Directory: ".omo/agent", Files: []string{"models.json"},
		Capabilities: adapter.Profile{
			Name: "omo", Tier: "basic", Restore: adapter.Hook,
			Limitations: "live progress exposes restored commands and raw results; malformed replies can fail open",
		},
	}
}
