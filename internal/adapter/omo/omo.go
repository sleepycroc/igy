// Package omo connects omo extension events to the igy hook runtime.
package omo

import "github.com/sleepycroc/igy/internal/adapter"

// New registers discovery without installing unimplemented hooks.
func New() adapter.Harness {
	return adapter.Stub{
		DirectoryEnv: "OMO_CODING_AGENT_DIR", Directory: ".omo/agent", Files: []string{"models.json"},
		Capabilities: adapter.Profile{
			Name: "omo", Tier: "basic", Restore: adapter.Hook, Events: events(),
			Limitations: "requires extensions/igy.js enabled and igy on PATH; input and tool results masked, " +
				"only bash commands restored; handler errors block calls; live progress can expose restored " +
				"commands and raw results; history, tool details and other plugins not protected; " +
				"proxy routes anthropic and openai only; notices via display and tool results",
		},
	}
}
