// Package codex binds Codex command hooks to the shared igy runtime.
package codex

import (
	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/wrap"
)

type harness struct{ adapter.Stub }

// New registers Codex's measured command hooks.
func New() adapter.Harness {
	files := []string{"hooks.json", "config.toml"}
	if wrap.Supported {
		files = append(files, "igy-bin/codex")
	}
	return harness{adapter.Stub{
		DirectoryEnv: "CODEX_HOME", Directory: ".codex", Files: files,
		Capabilities: adapter.Profile{
			Name: "codex", Tier: "basic", Restore: adapter.Hook,
			Events: map[string]adapter.Event{
				"UserPromptSubmit": {Flow: adapter.ObservePrompt, Parse: parse("UserPromptSubmit"), Block: block},
				"PreToolUse":       {Flow: adapter.PreTool, Parse: parse("PreToolUse"), Block: deny},
				"PostToolUse":      {Flow: adapter.PostTool, Parse: parse("PostToolUse"), Block: block},
			},
			Limitations: "requires trusted hooks and the igy provider (OPENAI_API_KEY); " +
				"provider overrides can bypass masking; " +
				"only Bash commands are restored; hook crashes and timeouts can fail open; " +
				"igy run masks pasted and argv prompts; typed input, commands and results remain until scrubbed; " +
				"restored commands and raw tool output can appear on stdout under igy run " +
				"or stderr in direct exec; SQLite/WAL can retain values; " +
				"exec user notices via proxy (mask/token info); restored context via PostToolUse",
		},
	}}
}

func (h harness) Shim() (string, error) {
	if !wrap.Supported {
		return "", nil
	}
	paths, err := h.ConfigPaths()
	if err != nil {
		return "", err
	}
	return paths[len(paths)-1], nil
}
