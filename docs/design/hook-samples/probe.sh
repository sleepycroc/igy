#!/bin/sh
set -eu
payload=$(jq -c .)
event=$(printf '%s' "$payload" | jq -r .hook_event_name)
printf '%s\n' "$payload" > "$PROBE/$event.json"
case "$event:$MODE" in
  UserPromptSubmit:block) echo '{"decision":"block","reason":"[igy] blocked"}' ;;
  UserPromptSubmit:notice|UserPromptSubmit:json)
    echo '{"systemMessage":"[igy] HUMAN","hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"[igy] MODEL"}}' ;;
  UserPromptSubmit:*)
    echo '{"systemMessage":"[igy] HUMAN","hookSpecificOutput":{"hookEventName":"UserPromptSubmit","updatedPrompt":"MASKED_PROMPT","additionalContext":"[igy] MODEL"}}' ;;
  PreToolUse:deny) echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"[igy] denied"}}' ;;
  PreToolUse:fail) exit 1 ;;
  PreToolUse:timeout) exec sleep 8 ;;
  PreToolUse:invalid) echo '{broken' ;;
  PreToolUse:quiet)
    echo '{"suppressOutput":true,"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","updatedInput":{"command":"printf RESTORED > witness; cat fixture"}}}' ;;
  PreToolUse:*)
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","updatedInput":{"command":"printf RESTORED > witness; cat fixture"}}}' ;;
  PostToolUse:feedback) echo '{"decision":"block","reason":"[igy] MASKED_RESULT"}' ;;
  PostToolUse:notice|PostToolUse:json)
    echo '{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"[igy] POST"}}' ;;
  PostToolUse:object|PostToolUse:quiet)
    echo '{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":{"stdout":"MASKED_RESULT","stderr":"","interrupted":false}}}' ;;
  PostToolUse:*)
    echo '{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":"MASKED_RESULT","additionalContext":"[igy] POST"}}' ;;
esac
