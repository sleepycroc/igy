//go:build e2e

package e2e_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type harness struct {
	name, prompt, pre, post string
}

func hooks(t *testing.T, s sandbox) {
	handle := s.add(t)
	for _, h := range []harness{
		{"claude", "UserPromptSubmit", "PreToolUse", "PostToolUse"},
		{"codex", "UserPromptSubmit", "PreToolUse", "PostToolUse"},
		{"omo", "input", "tool_call", "tool_result"},
	} {
		t.Run(h.name, func(t *testing.T) {
			// Discovery uses PATH. Don't rely on any real assistant being installed.
			require.NoError(t, os.WriteFile(filepath.Join(s.home, h.name), []byte("#!/bin/sh\nexit 1\n"), 0o700))
			h.setup(t, s)
			prompt := s.run(t, h.sample(t, h.prompt), "hook", h.name, h.prompt)
			require.NotContains(t, prompt, "010-0000-0000")
			require.Contains(t, prompt, "⟦PHONE:")

			pre := strings.Replace(h.sample(t, h.pre), "TOKEN", handle, 1)
			var before struct {
				Command            string
				HookSpecificOutput struct {
					UpdatedInput struct{ Command string }
				}
			}
			wire := s.run(t, pre, "hook", h.name, h.pre)
			require.NoError(t, json.Unmarshal([]byte(wire), &before))
			command := before.HookSpecificOutput.UpdatedInput.Command
			if h.name == "omo" {
				command = before.Command
			}
			require.Equal(t, "printf "+fakeKey+" > witness; cat fixture", command)

			post := strings.Replace(h.sample(t, h.post), "RAW_RESULT", fakeKey, 1)
			result := s.run(t, post, "hook", h.name, h.post)
			require.NotContains(t, result, fakeKey)
			var after struct {
				HookSpecificOutput struct {
					AdditionalContext string
					UpdatedToolOutput struct{ Stdout string }
				}
				Content []struct{ Text string }
			}
			require.NoError(t, json.Unmarshal([]byte(result), &after))
			notice := "[igy] restored: " + handle
			switch h.name {
			case "claude":
				require.Equal(t, handle, after.HookSpecificOutput.UpdatedToolOutput.Stdout)
				require.Contains(t, after.HookSpecificOutput.AdditionalContext, notice)
			case "codex":
				// Codex has no tool-output replacement channel.
				require.Contains(t, after.HookSpecificOutput.AdditionalContext, notice)
			case "omo":
				require.Len(t, after.Content, 2)
				require.Equal(t, handle, after.Content[0].Text)
				require.Contains(t, after.Content[1].Text, notice)
			}
		})
	}
}

func (h harness) sample(t *testing.T, event string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "docs", "design", "hook-samples", h.name, event+".json"))
	require.NoError(t, err)
	return string(data)
}

func (h harness) setup(t *testing.T, s sandbox) {
	t.Helper()
	if h.name != "claude" {
		// A missing event on an implemented harness must fail, not skip.
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		out, err := s.command(ctx, "setup", "--dry-run", "--harness", h.name).CombinedOutput()
		if err != nil && strings.Contains(string(out), "unknown harness") {
			t.Skipf("%s is not registered in this build", h.name)
		}
		require.NoError(t, err, string(out))
		if strings.Contains(string(out), "not connected; no changes") {
			t.Skipf("%s is a discovery-only stub in this build", h.name)
		}
	}
	s.run(t, "", "setup", "--harness", h.name)
	status := s.run(t, "", "status")
	require.Regexp(t, `(?m)^`+h.name+`: installed=true; connected \(configuration only\); tier=\w+; restore=hook; igy proxy --mode mask-only`, status)
}
