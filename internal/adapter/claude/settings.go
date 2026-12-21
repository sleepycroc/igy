package claude

import (
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/sleepycroc/igy/internal/adapter"
)

// ErrBaseURL refuses to replace a model endpoint the user already routes to.
var ErrBaseURL = errors.New("claude settings already set env.ANTHROPIC_BASE_URL; " +
	"set it as [proxy] anthropic_base_url in the igy config and remove it from the Claude settings")

const baseURLKey = "ANTHROPIC_BASE_URL"

type handler struct {
	Type      string   `json:"type"`
	Command   string   `json:"command"`
	OnFailure string   `json:"onFailure,omitempty"`
	Args      []string `json:"args"`
	Timeout   int      `json:"timeout"`
}

type group struct {
	Hooks []handler `json:"hooks"`
}

func command(args ...string) handler {
	return handler{Type: "command", Command: "igy", Args: args, Timeout: 30}
}

// installed lists the handlers per event. Scrub runs after each event that
// writes real values to the transcript (D42). Only the PreToolUse handler
// blocks on failure: blocking a prompt, result or stop would not erase data.
func installed() map[string]group {
	scrub := command("scrub", "claude", "--hook")
	pre := command("hook", "claude", "PreToolUse")
	pre.OnFailure = "block"
	return map[string]group{
		"UserPromptSubmit": {[]handler{command("hook", "claude", "UserPromptSubmit"), scrub}},
		"PreToolUse":       {[]handler{pre}},
		"PostToolUse":      {[]handler{command("hook", "claude", "PostToolUse"), scrub}},
		"Stop":             {[]handler{scrub}},
		"SessionEnd":       {[]handler{scrub}},
	}
}

// Configure renders the launcher shim or adds igy's hooks and proxy route to
// the user's settings. Unrelated settings and hooks are kept.
func (h Harness) Configure(f adapter.File, route adapter.Route) ([]byte, error) {
	if filepath.Base(f.Path) == filepath.Base(shimFile) {
		return []byte(shim), nil
	}
	doc := map[string]json.RawMessage{}
	if len(f.Data) != 0 {
		if err := json.Unmarshal(f.Data, &doc); err != nil {
			return nil, err
		}
		if disabled, err := hooksDisabled(f.Data); err != nil || disabled {
			return nil, errors.Join(err, ErrHooksDisabled)
		}
	}
	if err := addHooks(doc); err != nil {
		return nil, err
	}
	if err := setBaseURL(doc, route.BaseURL); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	return append(data, '\n'), err
}

func addHooks(doc map[string]json.RawMessage) error {
	hooks := map[string][]json.RawMessage{}
	if raw, ok := doc["hooks"]; ok {
		if err := json.Unmarshal(raw, &hooks); err != nil {
			return err
		}
	}
	for event, g := range installed() {
		raw, err := json.Marshal(g)
		if err != nil {
			return err
		}
		hooks[event] = append(hooks[event], raw)
	}
	raw, err := json.Marshal(hooks)
	doc["hooks"] = raw
	return err
}

func setBaseURL(doc map[string]json.RawMessage, url string) error {
	env := map[string]json.RawMessage{}
	if raw, ok := doc["env"]; ok {
		if err := json.Unmarshal(raw, &env); err != nil {
			return err
		}
	}
	want, err := json.Marshal(url)
	if err != nil {
		return err
	}
	if current, ok := env[baseURLKey]; ok && string(current) != string(want) {
		return ErrBaseURL
	}
	env[baseURLKey] = want
	raw, err := json.Marshal(env)
	doc["env"] = raw
	return err
}

// shim starts the first other `claude` on PATH through `igy run`, so the
// wrapper masks pasted input and prompt arguments and scrubs at exit.
const shim = `#!/bin/sh
# Installed by igy setup; removed by igy setup --remove.
self=$(cd "$(dirname "$0")" && pwd -P)
set -f
IFS=:
for dir in $PATH; do
  if [ -n "$dir" ] && [ -x "$dir/claude" ] && [ "$(cd "$dir" 2>/dev/null && pwd -P)" != "$self" ]; then
    unset IFS
    exec igy run "$dir/claude" "$@"
  fi
done
echo "igy: no claude executable found on PATH" >&2
exit 127
`
