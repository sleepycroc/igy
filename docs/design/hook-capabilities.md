# Hook capabilities — 2026-12-21

**Do not advertise token-only storage on any of these versions.** Claude Code and
Codex keep the restored command outside the assistant's original call. omo kept
the tested session JSONL clean, but streamed the restored command and raw result
before the result hook ran. A clean second model request is not a clean log.

These are measurements on macOS arm64, not predictions from a hook schema.
We ran the installed CLIs, their hooks, session writers and real shell tools.
Only the provider was simulated: a loopback SSE server returned one fixed tool
call and then `DONE`. No provider credentials or live model calls were needed.

## Reproduce

From the repository root, with Bun (tested 1.4.2), jq, sh and the three CLIs on PATH:

```sh
cd docs/design/hook-samples
export TMPDIR="$(mktemp -d)"
probe() { bun run run.mjs "$1" "$2"; }
probe claude object
probe codex feedback
probe omo rewrite
```

Each command below uses that function. Run the whole matrix with:

```sh
for h in claude codex omo; do
  for m in rewrite deny fail timeout invalid block; do probe "$h" "$m"; done
done
for m in notice object quiet; do probe claude "$m"; done
for m in notice feedback json; do probe codex "$m"; done
for m in deadline header; do probe omo "$m"; done
```

[Runner](hook-samples/run.mjs) creates a new private directory per run, prints
its path, sets a fresh HOME, config and working directory, and prints child
status, signal and request count. Review the scripts first. The Codex trust
override is **only** for our isolated, known [command hook](hook-samples/probe.sh);
do not copy it to normal sessions. omo loads an explicit
[extension](hook-samples/omo/probes/events.mjs). Allow disk space for omo to
unpack its runtime in each new HOME. Remove the private tree after inspection.

The prompt is `probe  010-0000-0000` (two spaces). The model asks for
`printf TOKEN > witness; cat fixture`. The fixture alone supplies `RAW_RESULT`,
so seeing that text in a result is independent of the command string.
`project/witness` proves execution: absent = no write, `TOKEN` = original,
`RESTORED` = changed. Check it alongside the hook input and returned error,
not the CLI exit status (even denials exited 0). Typical inspection, setting
`d` to the printed path:

```sh
ls -la "$d/project"
if test -f "$d/project/witness"; then head -c 40 "$d/project/witness"; fi
find "$d/config" -name '*.jsonl' -exec rg -n -o \
  '010-0000-0000|MASKED_PROMPT|printf TOKEN|RESTORED|RAW_RESULT|MASKED_RESULT|\[igy\] \w+' {} +
rg -a -l --hidden --no-ignore '010-0000-0000' "$d"
for f in "$d"/http-*.json; do if test -f "$f"; then jq 'del(.tools)' "$f"; fi; done
rg -o '.*\[igy\].*|.*PreToolUse.*' "$d/out" "$d/err"
```

`http-N.json` records selected correlation headers, body metadata, input and
tool names, not authorization. `out`/`err` are captured stdout/stderr.
Event JSON at the run root is **our** recorder, not harness persistence.
Committed [samples](hook-samples/) normalize command-hook paths to `/tmp/probe`;
IDs are from disposable sessions. omo wraps the event with `sessionId` from
context; `before_agent_start` includes only type and prompt, and
`before_provider_headers` omits all header values. Never deploy these recorders.

## Claude Code 2.1.332

`claude -p --settings <file> --allowedTools Bash --verbose --output-format stream-json`
with isolated `CLAUDE_CONFIG_DIR`. Settings JSON (normally `~/.claude/settings.json`
or `.claude/settings.json`): `hooks.<event> = [{"hooks":[{"type":"command",
"command":"…","timeout":2}]}]`. JSON stdin/stdout. See [payloads](hook-samples/claude/).
Read `config/projects/<encoded-cwd>/<session_id>.jsonl`, including attachments.

| Question | Result and evidence | Command |
|---|---|---|
| H1 replace before storage | **No.** `updatedPrompt` did not replace `queue-operation.content`, `user.message.content`, `last-prompt` or HTTP input: all still contained `010-0000-0000`. | `probe claude rewrite` |
| H2 change execution only | **Partial.** `updatedInput.command` wrote `RESTORED`; assistant `tool_use.input` and HTTP #2 retained `printf TOKEN`. But `attachment.type=hook_success` saved `RESTORED` in `stdout`, even with `suppressOutput:true` and no `--include-hook-events`. | `probe claude quiet` |
| H3 replace before storage | **Yes for Bash.** `updatedToolOutput:{"stdout":"MASKED_RESULT","stderr":"","interrupted":false}` changed both `tool_result.content` and `toolUseResult.stdout` and HTTP #2. No `RAW_RESULT` in JSONL. A string instead left both raw. | `probe claude object`; `probe claude rewrite` |
| H4 model and human | **Yes, on the event stream.** `additionalContext` put `[igy] MODEL` and `[igy] POST` into requests 1 and 2. `systemMessage` emitted `system/informational`, level `notice`, `UserPromptSubmit says: [igy] HUMAN` without hook debugging. | `probe claude notice` |
| H5 session and exact input | **Yes.** `UserPromptSubmit.prompt` retained both spaces, `session_id=c7cf10d0…`; `prompt_id` also linked the tool events. | `probe claude rewrite` |
| Pre-tool denial | **Yes.** `permissionDecision:"deny"` → `[igy] denied`, no witness. | `probe claude deny` |
| Failure / timeout / malformed | **No fail-closed guarantee.** Exit 1 → `error`, 8 s sleep with 2 s timeout → `cancelled`, `{broken` → `success`; all three wrote `TOKEN` (open). | `for m in fail timeout invalid; do probe claude "$m"; done` |
| Blocked prompt | **Partial.** `decision:"block"` → zero requests, but JSONL still had `enqueue` and `system/informational` with `Original prompt: probe  010-0000-0000`; stdout echoed it. No separate history hit. | `probe claude block` |

**Proxy:** `ANTHROPIC_BASE_URL=http://127.0.0.1:PORT` → `/v1/messages`.
`x-claude-code-session-id` and the `session_id` inside the JSON string
`metadata.user_id` matched the hook UUID on both requests. Do not use the device ID.

## Codex CLI 0.163.0

`codex exec --skip-git-repo-check --dangerously-bypass-hook-trust -s workspace-write`
in a fresh `CODEX_HOME`. `$CODEX_HOME/hooks.json` (normally `~/.codex/hooks.json`)
used the same nested JSON command format. `exec_command` with `cmd` arrived as
`Bash` with `tool_input.command`. See [payloads](hook-samples/codex/).
Read `config/sessions/YYYY/MM/DD/rollout-*.jsonl` **and** SQLite/WAL files.

| Question | Result and evidence | Command |
|---|---|---|
| H1 replace before storage | **No.** `updatedPrompt` → `UserPromptSubmit Failed`; rollout `UserMessage` and HTTP #1 retained `010-0000-0000`. | `probe codex rewrite` |
| H2 change execution only | **Partial.** `permissionDecision:"allow"` plus `updatedInput.command` wrote `RESTORED`; `function_call.arguments` kept `printf TOKEN`. `CommandExecution`, stderr and `thread_history_1.sqlite-wal` exposed `RESTORED`. | `probe codex notice` |
| H3 replace before storage | **Partial, not safe for storage.** `updatedToolOutput` → `PostToolUse Failed`. `decision:"block"` with reason `[igy] MASKED_RESULT` replaced `function_call_output` and HTTP #2, but `CommandExecution`, stderr and history WAL still held `RAW_RESULT`. | `probe codex rewrite`; `probe codex feedback` |
| H4 model and human | **Partial.** Valid `additionalContext` reached rollout and HTTP (`[igy] MODEL`, `[igy] POST`). `systemMessage` `[igy] HUMAN` absent from both ordinary and JSON exec output; ordinary stderr showed `hook: UserPromptSubmit Completed`. Blocking feedback did surface as an error, not a normal notice. | `probe codex notice`; `probe codex json`; `probe codex feedback` |
| H5 session and exact input | **Yes.** `prompt` kept both spaces, `session_id=01a296bd-7d02…`, distinct `turn_id=01a296bd-7d0b…`. | `probe codex rewrite` |
| Pre-tool denial | **Yes.** `Command blocked by PreToolUse hook: [igy] denied`, no witness. | `probe codex deny` |
| Failure / timeout / malformed | **No fail-closed guarantee.** Exit 1, 8 s sleep with 2 s timeout and `{broken` each gave `PreToolUse Failed` and wrote `TOKEN` (open). | `for m in fail timeout invalid; do probe codex "$m"; done` |
| Blocked prompt | **Partial.** Zero requests, rollout metadata remained but no phone hit there, in history, state or log files including WAL. **stderr** printed the full prompt before `UserPromptSubmit Blocked`. | `probe codex block` |

**Proxy:** `$CODEX_HOME/config.toml` sets `model_provider="probe"` and
`[model_providers.probe]` with `name="Probe"`, `base_url="http://127.0.0.1:PORT/v1"`,
`wire_api="responses"` → `/v1/responses`. `session-id`, `thread-id` and
`x-client-request-id` equalled the hook session in this single root turn.
`x-codex-turn-metadata` included `session_id`, `thread_id` and `turn_id`;
body `prompt_cache_key` matched the session and `client_metadata` carried
session, thread and turn IDs. Prefer explicit IDs, not cache or request keys.

## omo 5.1.168 (senpi 2026.12.20-11)

`omo -p --mode json --no-extensions -e <events.mjs> --tools bash --model probe/probe`.
Explicit `-e` still loads a JS module exporting `default function(pi)` with
`pi.on(event, handler)`; no shell hook protocol. Set `OMO_CODING_AGENT_DIR`
(CLI default `~/.omo/agent`) and `PI_CODING_AGENT_DIR` to the same fresh
directory. Read `config/sessions/<project>/*.jsonl` and compare with stdout.
See [payloads](hook-samples/omo/).

| Question | Result and evidence | Command |
|---|---|---|
| H1 replace before storage | **Yes.** `input` returned `action:"transform"`; `before_agent_start.prompt`, stored user text and HTTP #1 were `MASKED_PROMPT`, not the phone. | `probe omo rewrite` |
| H2 change execution only | **Yes for session JSONL.** Mutating `tool_call.input.command` wrote `RESTORED`; stored `toolCall.arguments` and HTTP #2 kept `printf TOKEN`. Live `tool_execution_update` exposed `RESTORED`. | `probe omo rewrite` |
| H3 replace before storage | **Yes for session JSONL.** Returning new `tool_result.content` stored `MASKED_RESULT [igy] POST` and sent it in HTTP #2. No `RAW_RESULT` in JSONL, but it had already appeared in stdout progress. | `probe omo rewrite` |
| H4 model and human | **Yes, display channel.** `before_agent_start` produced `custom_message`, `customType:"igy"`, `display:true`, `[igy] MODEL` in session and output events and in HTTP #1. Post notice in HTTP #2. | `probe omo rewrite` |
| H5 session and exact input | **Yes via context.** `ctx.sessionManager.getSessionId()` = `01a296bd-9f5f…`; `input.text` kept both spaces, `source:"interactive"`, `attribution:"user"` even for `-p`. | `probe omo rewrite` |
| Pre-tool denial | **Yes.** `{block:true,reason:"[igy] denied"}` → no witness, error result. | `probe omo deny` |
| Failure / timeout / malformed | **Partial.** Throw and 1 s rejected promise → `is_error:true` (`probe failure` / `probe deadline`), no witness (closed). Returning the string `{broken` wrote `TOKEN` (open). A 60 s pending handler was still waiting at our 30 s kill (137, one request, no witness); no native timeout observed within that bound. | `for m in fail deadline invalid timeout; do probe omo "$m"; done` |
| Blocked prompt | **Yes in inspected files.** `action:"handled"` → zero requests. Session/model/custom metadata remained; only our `input.json` contained the phone, not history, diagnostics or CLI streams. | `probe omo block` |

**Proxy:** `models.json` in the agent directory: `providers.probe` with
`baseUrl:"http://127.0.0.1:PORT"`, `api:"anthropic-messages"`, `apiKey:"FAKE"`,
`models:[{"id":"probe"}]` → `/v1/messages`. No matching session header by
default. `metadata.user_id` ended in `_session_b5a5eaa6-…`, **not** the hook
UUID. `probe omo header` set `x-igy-session` in `before_provider_headers`:
both requests carried `01a296bd-8b36-720f-bbfa-3924610ce66b`, matching context.
Scope that header to the local proxy and strip it before forwarding.

## Adapter decisions and limits

- **D39:** all three can change Bash execution. When the verified adapter is
  active, restore once in the pre-tool hook and keep the proxy mask-only.
  For unsupported setups choose proxy-only restoration explicitly (basic,
  plaintext may enter logs). Never retry a failed hook by restoring again.
  Enforce destination checks before releasing a tool call; an explicit denial
  works but a crashing command hook is not a reliable enforcement boundary.
- **Claude and Codex: basic with hook assistance.** Recommend `igy add` first.
  Blocking is not erasure. For stronger isolation use an execution wrapper
  that resolves tokens outside the recorded command and masks output before
  returning it. Do not treat Codex blocking feedback as a successful tool result.
  Use proxy assistant text for notices where the client does not render them.
- **omo: full candidate for these session records only.** Bound handler work,
  convert exceptions, timeouts and invalid adapter replies to explicit denials,
  and address progress capture before claiming full protection. Run with the
  actual plugin stack before enabling by default.
- These were fresh headless sessions, not interactive UI screenshots. A display
  event is not proof every client renders it. No guarantee for shell history,
  OS process listings, compressed/deleted data, interactive histories, memory
  jobs, other providers, subagents, large outputs, non-Bash tools or new versions.
  A headless caller can supply the prompt; H5 alone does not authenticate a
  human for deletion. Correlation IDs are not authorization.

## Decision: user input that hooks cannot rewrite (M3, #11)

Decided by the project owner on 2026-12-21: a real value typed into the chat
must become a token before it reaches the model **and** before the harness
stores it. The proxy scans model-bound requests on every harness. For saved
values, rely on masking only in the exact stored spelling. `igy add` and
`igy import` refuse alternate spellings of the same entry (see #54).
For storage:

| Harness | Mechanism | Residual risk |
|---|---|---|
| omo | `input` hook rewrites the prompt (H1 yes) | live progress events, see above |
| Claude Code | `igy run claude` wrapper masks pasted input and prompt arguments before the harness receives them; a scrubber rewrites leftover real values in the session JSONL right after hook events and at wrapper exit | characters typed one by one reach the harness before igy can act; they stay on disk until the scrubber runs |
| Codex | same wrapper (`igy run codex`) and scrubber (rollout JSONL; SQLite stores where not locked, otherwise reported) | same as Claude Code; unscrubbable stores are listed by `igy status` |

Blocking the prompt was rejected for Claude Code because the blocked prompt
stays in the JSONL anyway. Implemented by #20 (wrapper) and #21 (scrubber),
wired by the adapters.

Probe design references: Claude Code Hooks reference and `claude --help`;
OpenAI Codex Hooks reference and `codex exec --help`; installed omo
`docs/extensions.md`, `docs/models.md` and `omo -p --help`. Results above
come from the probes, including negative controls for unsupported fields.

## Global configuration integrity

Ran `shasum -a 256` on the following home-relative files before CLI experiments
and after the replays. No global hooks installed or configs restored.

| File | Before | After |
|---|---|---|
| `.claude/settings.json` | `490a35395cd2696506163ebe1c506d4e703db2a03598bc3c3d74612f90431ba3` | `490a35395cd2696506163ebe1c506d4e703db2a03598bc3c3d74612f90431ba3` |
| `.codex/config.toml` | `b7bb68a0b74ffeb0248f9c6c17921a0258c616cac6e4c2751fcd19d9af16165a` | `b7bb68a0b74ffeb0248f9c6c17921a0258c616cac6e4c2751fcd19d9af16165a` |
| `.codex/hooks.json` | `0317a6af29b89af71b5f6d0d960f13f1cf846ebfc4e4cb42607d3c29894bf032` | `0317a6af29b89af71b5f6d0d960f13f1cf846ebfc4e4cb42607d3c29894bf032` |
| `.omo/config.jsonc` | `fca0718f623ab872c119d55d00d47db78caf67a29bd07ad4de6832386ac03117` | `fca0718f623ab872c119d55d00d47db78caf67a29bd07ad4de6832386ac03117` |
| `.omo/omo.jsonc` | `52400e869368577361d0dbcad06b98e1723f1c7fc0fd542147557b953db64f69` | `52400e869368577361d0dbcad06b98e1723f1c7fc0fd542147557b953db64f69` |
