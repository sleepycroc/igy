// Package claude connects Claude Code's command hooks to the igy runtime.
//
// Measured on Claude Code 2.1.332 (docs/design/hook-capabilities.md): hooks
// cannot rewrite prompts, so prompt storage relies on `igy run claude` and
// the scrub hooks. PreToolUse rewrites execution input, PostToolUse replaces
// the stored tool result, and both channels carry notices.
package claude

import (
	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/wrap"
)

// Harness is Claude Code with the settings file and, where `igy run` works,
// a launcher shim that starts it through the wrapper.
type Harness struct {
	adapter.Stub
}

const (
	settingsFile = "settings.json"
	shimFile     = "igy-bin/claude"
)

// New registers the Claude Code adapter.
func New() adapter.Harness {
	files := []string{settingsFile}
	if wrap.Supported {
		files = append(files, shimFile)
	}
	return Harness{adapter.Stub{
		DirectoryEnv: "CLAUDE_CONFIG_DIR", Directory: ".claude", Files: files,
		Capabilities: adapter.Profile{
			Name: "claude", Tier: "basic", Restore: adapter.Hook, Events: events(),
			Limitations: "prompts are masked only under igy run (typed keystrokes and restored hook output " +
				"stay in the session JSONL until the scrub hooks run); tokens are restored only in Bash, " +
				"Write content and Edit new_string, other tools carrying tokens are denied; " +
				"hook crashes and timeouts block tool calls only on Claude Code 2.1.295 or later",
		},
	}}
}

// Shim returns the launcher path, or "" where the wrapper is unsupported.
func (h Harness) Shim() (string, error) {
	if !wrap.Supported {
		return "", nil
	}
	paths, err := h.ConfigPaths()
	if err != nil {
		return "", err
	}
	return paths[1], nil
}

func events() map[string]adapter.Event {
	return map[string]adapter.Event{
		"UserPromptSubmit": {Flow: adapter.ObservePrompt, Parse: parse("UserPromptSubmit", prompt)},
		"PreToolUse":       {Flow: adapter.PreTool, Parse: parse("PreToolUse", preTool), Block: deny},
		"PostToolUse":      {Flow: adapter.PostTool, Parse: parse("PostToolUse", postTool), Block: withhold},
	}
}
